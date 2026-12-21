package server

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// A machine restored by its owner's approval names, in the recovery
// rotation, a key the machine it replaces cannot make: the new key comes
// through a salt the restored machine made itself, so the archive's seed
// alone does not make it. So the old machine, still running somewhere,
// finds no key of its own in the rotation once its witnesses hold it, and
// stops signing as the organisation (ADR-087 Amendment 6, rule 10).
func TestTheOldMachineStopsOnceTheOrganisationIsRestoredElsewhere(t *testing.T) {
	w := aCheckOfABackup(t)
	old, restored := w.machine, w.fresh
	was, err := old.DataStore.GetIdentity()
	if err != nil || was == nil {
		t.Fatalf("the old machine holds no identity: %v", err)
	}
	w.restoredByItsOwner(t)
	now, err := restored.DataStore.GetIdentity()
	if err != nil || now == nil {
		t.Fatalf("the restored machine holds no identity: %v", err)
	}
	if now.PublicKey == was.PublicKey {
		t.Fatal("the recovery rotation did not move the organisation's key")
	}

	theOldMachineCannotMake(t, old, now.PublicKey)

	// The old machine reads the log its witnesses hold, which is the
	// restored machine's, and stops.
	all, err := restored.DataStore.GetEvents(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	theWitnessesAreAsked(t, old, func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		return ownLogForVerification(all[len(held):]), nil
	})
	if stopped, err := old.stopSigningWhereTheLogDoesNotListThisMachine(); !stopped || err != nil {
		t.Fatalf("the old machine did not stop: stopped %v (%v)", stopped, err)
	}
	if _, err := old.identitySigningSeed(); !errors.Is(err, errNoLongerListed) {
		t.Fatalf("the old machine still signs as the organisation: %v", err)
	}

	theRestoredMachineSignsWith(t, restored, now.PublicKey)
}

// theOldMachineCannotMake fails t where old, from the archive's seed on its
// own key path, makes key at any generation up to four past its own.
func theOldMachineCannotMake(t *testing.T, old *CoreServer, key string) {
	t.Helper()
	was, err := old.DataStore.GetIdentity()
	if err != nil || was == nil {
		t.Fatalf("the old machine holds no identity: %v", err)
	}
	root, err := storedRootSeed(old.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	for g := 0; g <= was.KeyGeneration+4; g++ {
		seed, err := ownKeyPathOf(was).SigningSeed(root, g)
		if err != nil {
			t.Fatal(err)
		}
		if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) == key {
			t.Fatalf("the old machine makes the restored machine's key at generation %d", g)
		}
	}
}

// theRestoredMachineSignsWith fails t where the restored machine's record does
// not sign with key, or names no next key for a later change of its key.
func theRestoredMachineSignsWith(t *testing.T, restored *CoreServer, key string) {
	t.Helper()
	now, err := restored.DataStore.GetIdentity()
	if err != nil || now == nil || now.PublicKey != key {
		t.Fatalf("the restored machine's record is not at its new key: %+v %v", now, err)
	}
	seed, err := restored.identitySigningSeed()
	if err != nil {
		t.Fatalf("the restored machine does not sign with its new key: %v", err)
	}
	clear(seed)
	if _, err := restored.theMachinesNextKey(now, now.PublicKey); err != nil {
		t.Fatalf("the restored machine names no next key for a later change: %v", err)
	}
	if salt, err := restored.theRestoredMachinesSalt(false); err != nil || salt != nil {
		t.Fatalf("the restored machine still holds the salt apart from its record: %v", err)
	}
}
