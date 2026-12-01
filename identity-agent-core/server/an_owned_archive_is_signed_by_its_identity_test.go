package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/backup"
)

// identityFieldsOf decodes an archive and fails unless it carries the
// identity's fields and its signatures check against the key state the
// machine's own key log holds at kel_sn.
func identityFieldsOf(t *testing.T, s *CoreServer, raw []byte) backup.Manifest {
	t.Helper()
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := arch.Manifest
	if !backup.CarriesTheIdentitysSignature(m) || len(m.IdentitySigs) == 0 {
		t.Fatalf("the archive does not carry its identity's signature: %+v", m)
	}
	if m.Tiers == nil || m.Sections == nil || m.KeySlots == nil {
		t.Fatal("a signed header writes an empty list as null")
	}
	if d, _ := backup.CiphertextDigest(arch.Ciphertext); d != m.CiphertextDigestQB64 {
		t.Fatal("the header's ciphertext digest is not the ciphertext's")
	}
	place, err := s.archiveSigner().KeysAt(m.KelSN)
	if err != nil {
		t.Fatal(err)
	}
	if place.SAID != m.KelSAID {
		t.Fatalf("the archive says the log stood at %s with %s; the log holds %s", m.KelSN, m.KelSAID, place.SAID)
	}
	text, err := backup.ArchiveText(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.VerifyIdentitySigs(text, m.IdentitySigs, place); err != nil {
		t.Fatalf("the identity's signature does not check against its own key log: %v", err)
	}
	return m
}

// A machine founded by an exchange signs, as its own identity, the archive a
// scheduled backup sends its destination, through the real trigger route. The
// signature still checks after the identity rotates, against the key state at
// the place the archive names; the archive made after the rotation names the
// new place; and the owner's phrase still restores the archive, as before.
func TestAnOwnedMachineSignsItsArchivesAsItsIdentity(t *testing.T) {
	m, wit, ownerSeed := aMachineFoundedByExchange(t)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()

	// The copy for the owner's own computer is signed too.
	resetSeenSignatures(t)
	w := httptest.NewRecorder()
	machine.buildRouter().ServeHTTP(w, signedFor(t, aid, "POST", ownersCopyRoute, "", ownerSeed, time.Now()))
	if w.Code != http.StatusOK {
		t.Fatalf("the owner could not take the owners' copy: %d %s", w.Code, w.Body)
	}
	identityFieldsOf(t, machine, w.Body.Bytes())

	first := aScheduledArchive(t, machine, ownerSeed)
	before := identityFieldsOf(t, machine, first)
	if before.KelSN != "0" || before.IdentityAID != aid {
		t.Fatalf("the first archive names %s at %s, want %s at 0", before.IdentityAID, before.KelSN, aid)
	}

	keys, err := machine.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := machine.rotateCarryingTheCommitment(aid, keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	machine.recordOwnRotation(rotated)
	afterAPass(t, "the witness holds the rotation", func() bool {
		machine.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	// The archive made before the rotation still checks, against the keys in
	// force where it says the log stood, and not against the keys now.
	identityFieldsOf(t, machine, first)
	now, _ := machine.archiveSigner().Place()
	text, _ := backup.ArchiveText(before)
	if backup.VerifyIdentitySigs(text, before.IdentitySigs, now) == nil {
		t.Fatal("the archive's signature checks against keys that never signed it")
	}
	second := aScheduledArchive(t, machine, ownerSeed)
	if after := identityFieldsOf(t, machine, second); after.KelSN != "1" {
		t.Fatalf("the archive made after the rotation names place %s, want 1", after.KelSN)
	}

	restored := aFreshMachineKeepingThePool(t)
	if w := restoreThrough(t, restored, second, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("the owner's phrase did not restore a signed archive: %d %s", w.Code, w.Body)
	}
	if got := restored.thisIdentityAgentsIdentifier(); got != aid {
		t.Fatalf("restored as %q, want %q", got, aid)
	}
}
