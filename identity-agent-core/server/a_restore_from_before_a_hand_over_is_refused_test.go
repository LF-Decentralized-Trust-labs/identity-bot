package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// handsItsKeysToAnOwner has the machine hand its identity's keys to an
// owner's device, as an ownership hand-over does: a rotation that reveals the
// machine's next key beside the device's and commits to the device's next
// alone, signed by both, then the device's rotation alone. Its witness takes
// both. The identity's key state at its tip then holds one key, the owner's.
func (w *aCheckWorld) handsItsKeysToAnOwner(t *testing.T) {
	t.Helper()
	s := w.machine
	id, err := s.DataStore.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("the machine holds no identity: %v", err)
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := backup.OwnKeyPath{Index: id.DerivationIndex, Salt: id.FoundingSalt}.SigningSeed(root, id.KeyGeneration+1)
	if err != nil {
		t.Fatal(err)
	}
	machine, device := aSigner{next}, signerSeeds(3, 30)
	events, _ := s.DataStore.GetEvents(id.AID)
	tipOf := func(evs []store.EventRecord) map[string]string {
		var body struct {
			D string `json:"d"`
		}
		last := evs[len(evs)-1]
		_ = json.Unmarshal([]byte(last.EventJSON), &body)
		return map[string]string{"s": fmt.Sprintf("%x", last.SequenceNumber), "d": body.D}
	}

	raw1, code, out := prepareRaw(t, s, map[string]any{"aid": id.AID, "t": "rot",
		"k": verkeysOf(machine, device[0]), "kt": "2", "n": digestsOfSigners(t, device[1]), "nt": "1",
		"after": tipOf(events)})
	if code != http.StatusOK {
		t.Fatalf("prepare the hand-over: %d %v", code, out)
	}
	if code, res := commitWith(t, s, raw1, machine.at(t, raw1, 0, 0), device[0].at(t, raw1, 1, -1)); code != http.StatusCreated {
		t.Fatalf("the hand-over: %d %v", code, res)
	}
	events, _ = s.DataStore.GetEvents(id.AID)
	raw2, code, out := prepareRaw(t, s, map[string]any{"aid": id.AID, "t": "rot",
		"k": verkeysOf(device[1]), "kt": "1", "n": digestsOfSigners(t, device[2]), "nt": "1", "after": tipOf(events)})
	if code != http.StatusOK {
		t.Fatalf("prepare the owner's rotation: %d %v", code, out)
	}
	if code, res := commitWith(t, s, raw2, device[1].at(t, raw2, 0, 0)); code != http.StatusCreated {
		t.Fatalf("the owner's rotation: %d %v", code, res)
	}
	held, _ := s.DataStore.GetEvents(id.AID)
	afterAPass(t, "the witness holds the hand-over", func() bool {
		w.founded.witnessOwnLog()
		return len(w.wit.holds(t, id.AID)) == len(held)
	})
}

// An archive made before the machine handed its keys to an owner, whose
// witnessed tip then holds one key (the owner's), is not restored by an
// owner's approval: the machine would hold an identity whose key in force it
// does not hold, and could make no recovery rotation. The key state passes
// the checks a restore that goes live makes of it (one key, witnesses, owned
// by the approver), and the device approves. The machine refuses when it
// reads the witnessed log: the events beyond the archive name keys the
// archive's seed does not make. Nothing is imported, and the fresh machine is
// left exactly as it began.
func TestARestoreFromBeforeAHandOverIsRefusedAndLeavesTheMachineAsItBegan(t *testing.T) {
	w := aCheckOfABackup(t)
	w.handsItsKeysToAnOwner(t)
	w.founded.srv.Close() // the old machine is lost
	seedBefore, err := secureenclave.LoadRootSeed(w.fresh.DataDir)
	if err != nil {
		t.Fatal(err)
	}

	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	state, refusal := w.settledLive(t, id)
	t.Logf("the restore ended %s (%s)", state, refusal)
	if state != restoreStateRefused {
		t.Fatalf("a restore from before a hand-over ended %s (%s)", state, refusal)
	}
	for _, passed := range []string{"no_witnesses", "more_than_one_key", "not_owned"} {
		if refusal == passed {
			t.Fatalf("refused %s, a check the identity's key state passes", refusal)
		}
	}
	if held, err := w.fresh.DataStore.GetIdentity(); err != nil || held != nil {
		t.Fatalf("the fresh machine holds %+v (%v)", held, err)
	}
	seedAfter, err := secureenclave.LoadRootSeed(w.fresh.DataDir)
	if err != nil || !bytes.Equal(seedAfter, seedBefore) {
		t.Fatalf("the fresh machine's root seed is not the one it began with (%v)", err)
	}
	if !secureenclave.ThisMachinesOwnSeedIsStored(w.fresh.DataDir) {
		t.Fatal("the fresh machine's seed is no longer recorded as its own")
	}
	if st := w.proofAnswers(t); st == http.StatusOK {
		t.Fatal("the fresh machine proves the identity's key")
	}
}
