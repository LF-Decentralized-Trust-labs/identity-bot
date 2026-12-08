package server

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// handsItsKeysToAnOwner has the owner hand the identity's keys to their own
// device, as an ownership hand-over does: one rotation that lists no machine
// key, reveals the owner's key and commits to the owner's next pair, signed
// by the owner alone. Its witness takes it. The identity's key state at its
// tip then holds one key, the owner's.
func (w *aCheckWorld) handsItsKeysToAnOwner(t *testing.T) {
	t.Helper()
	s := w.machine
	id, err := s.DataStore.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("the machine holds no identity: %v", err)
	}
	root, err := storedRootSeed(w.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	key, err := ownerKeyAt(root, w.ownerAID, 1)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ownerCommitmentAt(root, w.ownerAID, 2)
	if err != nil {
		t.Fatal(err)
	}
	ks := theOwnersKeyState{Threshold: 1, Owners: []anOwnersPlace{{AID: w.ownerAID,
		Key: iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)), Next: []string{next.Classical, next.PostQuantum}}}}
	keys, kt, n, nt, anchors, err := ks.rotation()
	if err != nil {
		t.Fatal(err)
	}
	committer := s.KeriDriver.(eventCommitter)
	p, err := committer.Prepare(keriengine.PrepareRequest{Name: id.AID, Ilk: "rot", Keys: keys, Kt: kt, Next: n, Nt: nt, Anchors: anchors})
	if err != nil {
		t.Fatalf("prepare the hand-over: %v", err)
	}
	ev, _ := keri.ParseEvent(p.Raw)
	sig, _ := keri.EncodeIndexedSignature(ed25519.Sign(key, p.Raw), keri.SamePlace(0))
	if res, err := s.commitAndNote(committer, id.AID, p.Raw, ev, []string{sig}); err != nil || res.Status != "recorded" {
		t.Fatalf("the hand-over: %+v %v", res, err)
	}
	s.eventSigners.Delete(id.AID)
	if err := s.markHandedOver(id.AID); err != nil {
		t.Fatal(err)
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
// reads the witnessed log, whose events beyond the archive hand the seed's
// keys to the owner's: keys_moved_since_this_backup. Nothing is
// imported, and the fresh machine is left exactly as it began.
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
	if state != restoreStateRefused || refusal != "keys_moved_since_this_backup" {
		t.Fatalf("a restore from before a hand-over ended %s (%s), want refused (keys_moved_since_this_backup)", state, refusal)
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
