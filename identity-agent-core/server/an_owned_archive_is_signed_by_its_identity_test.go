package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	if _, err := backup.VerifyIdentitySigs(text, m.IdentitySigs, place); err != nil {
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
	if err := machine.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the rotation", func() bool {
		machine.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	// The archive made before the rotation still checks, against the keys in
	// force where it says the log stood, and not against the keys now.
	identityFieldsOf(t, machine, first)
	now, _ := machine.archiveSigner().Place()
	text, _ := backup.ArchiveText(before)
	if _, err := backup.VerifyIdentitySigs(text, before.IdentitySigs, now); err == nil {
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

// backupStatusOf is the backup status the owner reads, through the route.
func backupStatusOf(t *testing.T, s *CoreServer, aid string, ownerSeed []byte) backup.StatusResponse {
	t.Helper()
	resetSeenSignatures(t)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, signedFor(t, aid, "GET", "/api/backup/status", "", ownerSeed, time.Now()))
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	var st backup.StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// After an ownership ceremony alongside the machine, the owners' keys are in
// the identity's key state with every key required, and the machine still
// signs its archive with its own key alone: the archive is signed, and
// eligible for a restore by an owner's approval.
func TestAfterAnOwnershipCeremonyTheArchiveIsSignedByTheMachinesOwnKey(t *testing.T) {
	w := aCeremonyOfTwoDevices(t, false, false)
	raw, d, _ := w.fetch(t, "tok-a")
	w.sign(t, "tok-a", d, w.a[0].at(t, raw, 1, -1))
	if code, out := w.sign(t, "tok-c", d, w.c[0].at(t, raw, 2, -1)); code != http.StatusCreated || out["applied"] != true {
		t.Fatalf("the ceremony was not applied: %d %v", code, out)
	}
	s := w.s
	place, err := s.archiveSigner().Place()
	if err != nil || len(place.Keys) != 3 {
		t.Fatalf("after the ceremony the key state is %+v (%v), want the machine and two owners", place, err)
	}
	ownerSeed, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	pub, _ := backup.DeriveSealPublicKey(ownerSeed)
	if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}, nil); err != nil {
		t.Fatal(err)
	}
	// The machine's owners are its ceremony's devices; that it has an owner is
	// what the backup is told, as a machine with an owner seal is.
	s.backupService().HasAnOwner = func() bool { return true }
	result, err := s.backupService().ExportForTheOwnersDevice()
	if err != nil {
		t.Fatal(err)
	}
	m := identityFieldsOf(t, s, result.Bytes)
	text, _ := backup.ArchiveText(m)
	signer, err := backup.VerifyIdentitySigs(text, m.IdentitySigs, place)
	if id, _ := s.DataStore.GetIdentity(); err != nil || signer != id.PublicKey || signer != place.Keys[0] {
		t.Fatalf("the archive is not signed by the machine's own key: %q %v", signer, err)
	}
	if result.RecoveryByApproval != backup.RecoveryByApprovalEligible {
		t.Fatalf("after a ceremony the archive is %q", result.RecoveryByApproval)
	}
}

// Where the identity's keys were handed to its owners, the machine holds no
// key in the key state: its archive is written as before, and status says it
// is not eligible for a restore by an owner's approval, and why.
func TestAMachineHoldingNoKeyOfItsIdentitySaysItsArchiveIsNotEligible(t *testing.T) {
	m, _, ownerSeed := aMachineFoundedByExchange(t)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	aScheduledArchive(t, machine, ownerSeed)
	if got := backupStatusOf(t, machine, aid, ownerSeed).RecoveryByApproval; got != backup.RecoveryByApprovalEligible {
		t.Fatalf("a signed archive's status says %q", got)
	}

	id, _ := machine.DataStore.GetIdentity()
	id.HandedOver = true
	if err := machine.DataStore.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
	raw := aScheduledArchive(t, machine, ownerSeed)
	arch, _ := backup.DecodeArchive(raw)
	if backup.CarriesTheIdentitysSignature(arch.Manifest) {
		t.Fatal("a machine holding no key of its identity signed its archive")
	}
	got := backupStatusOf(t, machine, aid, ownerSeed).RecoveryByApproval
	if !strings.HasPrefix(got, "not eligible for recovery by approval: ") || !strings.Contains(got, "holds no key") {
		t.Fatalf("status does not say why the archive is not eligible: %q", got)
	}
}
