package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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
// new place; and the owner's approval still restores the archive.
func TestAnOwnedMachineSignsItsArchivesAsItsIdentity(t *testing.T) {
	var owner *CoreServer
	m, wit, ownerSeed := aMachineFoundedByExchangeWithItsOwner(t, &owner)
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

	theOwnerRotatesTheMachine(t, m, owner)
	afterAPass(t, "the witness holds the rotation", func() bool {
		machine.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	// The archive made before the rotation still checks, against the keys in
	// force where it says the log stood, and not against the keys now.
	identityFieldsOf(t, machine, first)
	now := whereItsLogStands(t, machine)
	text, _ := backup.ArchiveText(before)
	if _, err := backup.VerifyIdentitySigs(text, before.IdentitySigs, now); err == nil {
		t.Fatal("the archive's signature checks against keys that never signed it")
	}
	second := aScheduledArchive(t, machine, ownerSeed)
	if after := identityFieldsOf(t, machine, second); after.KelSN != "1" {
		t.Fatalf("the archive made after the rotation names place %s, want 1", after.KelSN)
	}

	restored := aFreshMachine(t)
	aRestoreByApproval(t, machine, m, owner, ownerSeed, second, restored).restoredByItsOwner(t)
	if got := restored.thisIdentityAgentsIdentifier(); got != aid {
		t.Fatalf("restored as %q, want %q", got, aid)
	}
}

// whereItsLogStands is the key state in force at the last event of s's own
// key log, as its archive signer reads it.
func whereItsLogStands(t *testing.T, s *CoreServer) backup.KeyLogPlace {
	t.Helper()
	events, err := s.DataStore.GetEvents(s.thisIdentityAgentsIdentifier())
	if err != nil || len(events) == 0 {
		t.Fatalf("the Identity Agent holds no key log of its own: %v", err)
	}
	last := 0
	for _, ev := range events {
		last = max(last, ev.SequenceNumber)
	}
	place, err := s.archiveSigner().KeysAt(strconv.FormatInt(int64(last), 16))
	if err != nil {
		t.Fatal(err)
	}
	return place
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

// After an ownership ceremony that keeps the machine, the owners' keys are in
// the identity's key state at weight 0, and the machine still
// signs its archive with its own key alone: the archive is signed, and
// eligible for a restore by an owner's approval.
func TestAfterAnOwnershipCeremonyTheArchiveIsSignedByTheMachinesOwnKey(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	s := o.m.CoreServer
	place := whereItsLogStands(t, s)
	if len(place.Keys) != 3 {
		t.Fatalf("after the ceremony the key state is %+v, want the machine and two owners", place)
	}
	ownerSeed, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	pub, _ := backup.DeriveSealPublicKey(ownerSeed)
	if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}, nil); err != nil {
		t.Fatal(err)
	}
	// The machine's owners are its ceremony's devices; that it has an owner is
	// what the backup is told, as a machine with an owner seal is.
	s.backupService().HasAnOwner = func() bool { return true }
	result, err := s.backupService().ExportForTheOwnersDevice(backup.NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Close()
	var sent bytes.Buffer
	if _, err := result.WriteTo(&sent); err != nil {
		t.Fatal(err)
	}
	m := identityFieldsOf(t, s, sent.Bytes())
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
// key in the key state: it cannot sign an archive as its identity, so it
// writes none, and both the request for one and status say why with a code.
func TestAMachineHoldingNoKeyOfItsIdentityWritesNoArchiveAndSaysWhy(t *testing.T) {
	m, _, ownerSeed := aMachineFoundedByExchange(t)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	aScheduledArchive(t, machine, ownerSeed)
	st := backupStatusOf(t, machine, aid, ownerSeed)
	if st.RecoveryByApproval != backup.RecoveryByApprovalEligible || st.NotBackedUp != nil {
		t.Fatalf("a signed archive's status says %q, not backed up %+v", st.RecoveryByApproval, st.NotBackedUp)
	}

	id, _ := machine.DataStore.GetIdentity()
	id.HandedOver = true
	if err := machine.DataStore.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
	dest := sendsTo(t, machine)
	before := len(readArchives(t, dest))
	resetSeenSignatures(t)
	w := httptest.NewRecorder()
	machine.buildRouter().ServeHTTP(w, signedFor(t, aid, "POST", "/api/backup/trigger", "", ownerSeed, time.Now()))
	var refusal ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &refusal); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusConflict || refusal.Code != backup.CodeCannotSignAsTheIdentity {
		t.Fatalf("a machine holding no key of its identity was answered %d %s", w.Code, w.Body)
	}
	machine.backupService().Scheduler.Wait()
	if got := len(readArchives(t, dest)); got != before {
		t.Fatalf("a machine that cannot sign as its identity sent %d more archive(s)", got-before)
	}
	not := backupStatusOf(t, machine, aid, ownerSeed).NotBackedUp
	if not == nil || not.Code != backup.CodeCannotSignAsTheIdentity {
		t.Fatalf("status does not say why no backup is written: %+v", not)
	}
}
