package server

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/secureenclave"

	keri "github.com/grapeid/keri-go"
)

// Rule 1 after founding: on a person's device the identity's keys stay the
// ones its stored seed, the seed its person's words make, derives.

// theWordsKey is the signing seed the test phrase derives at generation g.
func theWordsKey(t *testing.T, g int) []byte {
	t.Helper()
	k, err := backup.DerivePairwiseSeed(thePhrasesSeed(t), 0, g)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// commitsARotation prepares a rotation of aid after its event at sn with
// digest d, revealing reveal and committing to the key next is the seed of,
// signs it with reveal, and commits it.
func commitsARotation(t *testing.T, s *CoreServer, aid string, sn int, d string, reveal, next []byte) (int, map[string]any, []byte) {
	t.Helper()
	code, out := call(t, s, s.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"aid": aid, "t": "rot", "k": []string{verkeyOf(reveal)}, "kt": "1",
		"n": []string{digestOfSeed(t, next)}, "nt": "1",
		"after": map[string]string{"s": []string{"0", "1", "2", "3"}[sn], "d": d}})
	if code != http.StatusOK {
		return code, out, nil
	}
	rot := preparedBytes(t, out)
	code, out = call(t, s, s.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(rot), "sigs": []string{appSign(t, reveal, rot, true)}})
	return code, out, rot
}

// A rotation that commits a person's identity to a key their device's seed
// does not derive is refused by its code and is not in the key log. It is the
// first step of leaving the words behind: after it the key in force would
// come from words the stored seed does not match, and the device could write
// no backup its person could open. The identity then rotates to its own next
// key as before, and that rotation committed again is answered and adds
// nothing.
func TestARotationToAKeyTheSeedDoesNotDeriveIsRefusedOnAPersonsDevice(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aid := foundsWithTheWordsKey(t, phone)
	another := bytes.Repeat([]byte{0x33}, 64)
	anothersKey, _ := backup.DerivePairwiseSeed(another, 0, 1)

	code, out, _ := commitsARotation(t, phone, aid, 0, aid, theWordsKey(t, 1), anothersKey)
	if code != http.StatusConflict || out["code"] != foundingproof.Code {
		t.Fatalf("a rotation that commits to another seed's key: %d %v", code, out)
	}
	events, _ := phone.DataStore.GetEvents(aid)
	own, _ := phone.DataStore.GetIdentity()
	if len(events) != 1 || own.KeyGeneration != 0 {
		t.Fatalf("a refused rotation left %d events and generation %d", len(events), own.KeyGeneration)
	}
	if err := phone.keyCanSign(); err != nil {
		t.Fatalf("after a refused rotation the device cannot sign: %v", err)
	}

	// Its own next key, committing to the one after.
	code, out, rot := commitsARotation(t, phone, aid, 0, aid, theWordsKey(t, 1), theWordsKey(t, 2))
	if code != http.StatusCreated {
		t.Fatalf("the identity's own rotation: %d %v", code, out)
	}
	if own, _ := phone.DataStore.GetIdentity(); own.KeyGeneration != 1 {
		t.Fatalf("after its rotation the identity is at generation %d", own.KeyGeneration)
	}
	if err := phone.keyCanSign(); err != nil {
		t.Fatalf("after its own rotation the device cannot sign: %v", err)
	}
	// The same rotation committed again, as after an answer that was lost.
	if code, out := call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(rot),
		"sigs":    []string{appSign(t, theWordsKey(t, 1), rot, true)}}); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("the same rotation committed again: %d %v", code, out)
	}
	if events, _ := phone.DataStore.GetEvents(aid); len(events) != 2 {
		t.Fatalf("the log holds %d events, want the founding and one rotation", len(events))
	}
}

// A founding whose key the stored seed does not make leaves neither the event
// nor a record: the two are kept in one write, behind the proof, or not at
// all. The device then founds with the key its seed does make.
func TestAFoundingTheSeedDoesNotMakeLeavesNeitherAnEventNorARecord(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	another := bytes.Repeat([]byte{0x44}, 64)
	a0, _ := backup.DerivePairwiseSeed(another, 0, 0)
	a1, _ := backup.DerivePairwiseSeed(another, 0, 1)
	k0 := theWordsKey(t, 0)

	for what, c := range map[string]struct{ key, next []byte }{
		// Another seed's key altogether.
		"a founding with another seed's key": {a0, a1},
		// The right key, committing to a next key the seed does not derive:
		// the seed must make the key after this one too.
		"a founding that commits to another seed's next key": {k0, a1},
	} {
		code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
			"t": "icp", "k": []string{verkeyOf(c.key)}, "kt": "1", "n": []string{digestOfSeed(t, c.next)}, "nt": "1"})
		if code != http.StatusOK {
			t.Fatalf("%s: prepare: %d %v", what, code, out)
		}
		icp := preparedBytes(t, out)
		ev, err := keri.ParseEvent(icp)
		if err != nil {
			t.Fatal(err)
		}
		code, out = call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
			"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, c.key, icp, true)}})
		if code != http.StatusConflict || out["code"] != foundingproof.Code {
			t.Fatalf("%s: %d %v", what, code, out)
		}
		if id, _ := phone.DataStore.GetIdentity(); id != nil {
			t.Fatalf("%s recorded %+v", what, id)
		}
		if events, _ := phone.DataStore.GetEvents(ev.Identifier); len(events) != 0 {
			t.Fatalf("%s left %d key events", what, len(events))
		}
		if kel, err := phone.KeriDriver.GetKel(ev.Identifier); err == nil && kel != nil {
			t.Fatalf("%s: the engine serves a key log for it", what)
		}
	}
	phone.waitUntilTheRelayWaits(t)

	foundsWithTheWordsKey(t, phone)
	enrolsFromTheWordsSeed(t, phone)
}

// An Identity Agent with owners is not held to this: its keys are handed to
// its owners' devices by a rotation its machine's seed does not derive the
// keys of, and that is how an owned machine is meant to change hands.
func TestAMachineMayRotateToItsOwnersKeys(t *testing.T) {
	rl := aPhonesWorld(t)
	machine := aStartedMachine(t, rl)
	seed, err := secureenclave.LoadRootSeed(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	k0, _ := backup.DerivePairwiseSeed(seed, 0, 0)
	k1, _ := backup.DerivePairwiseSeed(seed, 0, 1)
	code, out := call(t, machine, machine.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1"})
	if code != http.StatusOK {
		t.Fatalf("prepare: %d %v", code, out)
	}
	icp := preparedBytes(t, out)
	if code, out := call(t, machine, machine.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}}); code != http.StatusCreated {
		t.Fatalf("the machine's founding: %d %v", code, out)
	}
	own, _ := machine.DataStore.GetIdentity()
	if machine.DeviceKind() != devicekind.Machine || own == nil {
		t.Fatalf("not a founded machine: %q %+v", machine.DeviceKind(), own)
	}
	owner := bytes.Repeat([]byte{0x55}, 32)
	if code, out, _ := commitsARotation(t, machine, own.AID, 0, own.AID, k1, owner); code != http.StatusCreated {
		t.Fatalf("a machine's rotation to an owner's key: %d %v", code, out)
	}
}
