package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/login"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// anOwnedMachine is an organisation's Identity Agent on a machine: a root seed
// of the machine's own, an identity founded from it, an owner sealed in, the
// owner's key to seal backups to, and one credential. The owner's recovery
// phrase is sealTestMnemonic; the owner signs requests with the seed
// sealTestOwner returns.
func anOwnedMachine(t *testing.T) (s *CoreServer, ownerSeed []byte) {
	t.Helper()
	s = orgWorld(t)
	ownerSeed, _ = sealTestOwner(t, s)
	ownerPhraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := backup.DeriveSealPublicKey(ownerPhraseSeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}); err != nil {
		t.Fatal(err)
	}

	if err := s.DataStore.SaveCredential(store.CredentialRecord{
		SAID: "ECREDENTIALKEPT", IssuerAID: "EISSUEROFTHECREDENTIAL", HolderAID: s.thisIdentityAgentsIdentifier(),
		Status: "issued", Format: "acdc", CredentialType: "membership",
	}); err != nil {
		t.Fatal(err)
	}
	return s, ownerSeed
}

// meetsAContact has s meet a contact through its address, as every contact is
// met: s mints its own pairwise identity for it from its root seed.
func meetsAContact(t *testing.T, s *CoreServer) *store.ContactRecord {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	peer := keriengine.New()
	signer, _ := keri.GenerateSigner(true)
	next, _ := keri.GenerateSigner(true)
	key, _ := signer.PublicKey()
	nextKey, _ := next.PublicKey()
	icp, err := peer.Incept(drivers.InceptionRequest{
		PublicKey: key, NextPublicKey: nextKey, Name: "peer", Sign: signingWith(signer),
	})
	if err != nil {
		t.Fatal(err)
	}
	kel, _ := peer.GetKel("peer")
	srv := aPeerServing(t, icp.AID, key, kel.KEL)
	c, _, err := s.EnsureKeriContact(srv.URL + "/oobi/" + icp.AID)
	if err != nil {
		t.Fatalf("meeting a contact: %v", err)
	}
	if c.RelationshipAID == "" {
		t.Fatal("no pairwise identity was minted for the contact")
	}
	return c
}

// sendsTo has s's schedule send its backups to a folder.
func sendsTo(t *testing.T, s *CoreServer) string {
	t.Helper()
	dest := t.TempDir()
	cfg, _ := s.backupService().LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []backup.Destination{{ID: "d", Type: backup.DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return dest
}

// aScheduledArchive is the newest archive s's schedule sends, asked for by its
// owner.
func aScheduledArchive(t *testing.T, s *CoreServer, ownerSeed []byte) []byte {
	t.Helper()
	dest := sendsTo(t, s)
	target := s.thisIdentityAgentsIdentifier()
	got := scheduledArchivesIn(t, s, s.buildRouter(), func() *http.Request {
		resetSeenSignatures(t)
		return signedFor(t, target, "POST", "/api/backup/trigger", "", ownerSeed, time.Now())
	}, dest)
	return got[len(got)-1]
}

// aFreshMachine is a machine with an empty store, able to hold a root seed.
func aFreshMachine(t *testing.T) *CoreServer {
	t.Helper()
	s := newAuthTestServer(t)
	ds, err := store.NewSQLiteStore(s.DataDir)
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	t.Cleanup(func() { ds.Close() })
	s.DataStore = ds
	s.EventHub = NewEventHub()
	endsItsBackgroundWork(t, s)
	return s
}

// restoreThrough runs a recovery through the routes on s: start, the rotation
// recorded as done, the waiting period passed, then activate. It returns the
// activation's answer.
func restoreThrough(t *testing.T, s *CoreServer, archive []byte, mnemonic string, writer []byte) *httptest.ResponseRecorder {
	t.Helper()
	router := s.buildRouter()
	body, _ := json.Marshal(map[string]any{
		"archive_b64":             base64.StdEncoding.EncodeToString(archive),
		"mnemonic":                mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		return w
	}
	var sess recovery.Session
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	// The rotation a recovery requires is the key holder's to prepare and is
	// not what is under test here.
	s.recoveryService().Rotation.MarkCompleted(sess.ID, recovery.RotationResult{AID: sess.IdentityAID})
	s.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	body, _ = json.Marshal(map[string]any{
		"mnemonic":                mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(body)))
	return w
}

// An owned machine is backed up, restored onto a fresh machine with its
// owner's phrase, backed up again there, and that second archive restores with
// the owner's phrase too. A restore once recorded the machine's own seed as
// one the owner's words reproduce, so every later archive was marked as
// written from recovery words nobody holds, and refused.
func TestARestoredOwnedMachineCanBeBackedUpAndRestoredAgain(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	writer := writerOf(t, machine)
	first := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachine(t)
	if w := restoreThrough(t, restored, first, sealTestMnemonic, writer); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore the machine: %d %s", w.Code, w.Body)
	}
	if secureenclave.SeedCameFromAPhrase(restored.DataDir) {
		t.Fatal("the machine's own seed is recorded as one the owner's words reproduce")
	}

	second := aScheduledArchive(t, restored, ownerSeed)
	again := aFreshMachine(t)
	if w := restoreThrough(t, again, second, sealTestMnemonic, writerOf(t, restored)); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore the restored machine's next archive: %d %s", w.Code, w.Body)
	}
	if got, want := again.thisIdentityAgentsIdentifier(), machine.thisIdentityAgentsIdentifier(); got != want || got == "" {
		t.Fatalf("restored identity %q, want %q", got, want)
	}
}

// An owned machine that has met a contact is backed up and restored with its
// owner's phrase. Its pairwise identities derive from the machine's own seed,
// carried in the archive, and not from the owner's phrase, so the check that
// the restored seed reproduces them must use that seed. It used the phrase's,
// and compared what it derived with the contact's own key rather than this
// machine's pairwise key, so a good archive was refused.
func TestAnOwnedMachineThatHasMetAContactRestoresWithItsOwnersPhrase(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	c := meetsAContact(t, machine)
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachine(t)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore a machine that has met a contact: %d %s", w.Code, w.Body)
	}
	got, err := restored.DataStore.GetContact(c.AID)
	if err != nil || got == nil || got.RelationshipAID != c.RelationshipAID || got.RelationshipIndex != c.RelationshipIndex {
		t.Fatalf("the contact did not come back as it was: %+v %v", got, err)
	}
}

// After an owned machine is restored onto a fresh store with its owner's
// phrase it is the same Identity Agent: the same identifier, signing with the
// restored keys; the same owner, whose signed requests it accepts; its
// credential and contact; and its next scheduled archive is sealed to its
// owners alone and verified at creation.
func TestAnOwnedMachineRestoredOnAFreshStoreIsTheSameIdentityAgent(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	c := meetsAContact(t, machine)
	archive := aScheduledArchive(t, machine, ownerSeed)
	wantSeed, err := machine.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}

	restored := aFreshMachine(t)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore the machine: %d %s", w.Code, w.Body)
	}

	// The same identifier, and it signs with the restored keys.
	aid := restored.thisIdentityAgentsIdentifier()
	if aid == "" || aid != machine.thisIdentityAgentsIdentifier() {
		t.Fatalf("restored as %q, want %q", aid, machine.thisIdentityAgentsIdentifier())
	}
	gotSeed, err := restored.identitySigningSeed()
	if err != nil {
		t.Fatalf("the restored machine cannot sign as its identity: %v", err)
	}
	if !bytes.Equal(gotSeed, wantSeed) {
		t.Fatal("the restored machine signs with a different key")
	}
	identity, _ := restored.DataStore.GetIdentity()
	pub, err := login.DecodeVerkey(identity.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("signed after a restore")
	if !ed25519.Verify(pub, msg, ed25519.Sign(ed25519.NewKeyFromSeed(gotSeed), msg)) {
		t.Fatal("what the restored key signs does not verify under the identity's key")
	}
	if !bytes.Equal(writerOf(t, restored), writerOf(t, machine)) {
		t.Fatal("the restored machine signs its backups with a different key than its owner recorded")
	}

	// The owner seal is intact, and the owner's signed request is accepted.
	before, _ := machine.sealedOwnerAuthority()
	after, err := restored.sealedOwnerAuthority()
	if err != nil || after.AID != before.AID || after.PublicKey != before.PublicKey {
		t.Fatalf("the owner seal did not come back: %+v %v", after, err)
	}
	router := restored.buildRouter()
	resetSeenSignatures(t)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, signedFor(t, aid, "GET", "/api/backup/status", "", ownerSeed, time.Now()))
	if w.Code != http.StatusOK {
		t.Fatalf("the owner's signed request was refused: %d %s", w.Code, w.Body)
	}
	strangerSeed, _ := signingPair(t, 90)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, signedFor(t, aid, "GET", "/api/backup/status", "", strangerSeed, time.Now()))
	if w.Code == http.StatusOK {
		t.Fatal("a request signed by somebody else was accepted as the owner's")
	}

	// The credential and the contact survive.
	if cred, err := restored.DataStore.GetCredential("ECREDENTIALKEPT"); err != nil || cred == nil {
		t.Fatalf("the credential did not survive: %v", err)
	}
	got, err := restored.DataStore.GetContact(c.AID)
	if err != nil || got == nil || got.RelationshipAID != c.RelationshipAID || got.PublicKey != c.PublicKey {
		t.Fatalf("the contact did not survive: %+v %v", got, err)
	}

	// The next scheduled archive is sealed to the owners alone, the machine's
	// seed does not open it, the owner's phrase does, and it was verified at
	// creation.
	next := aScheduledArchive(t, restored, ownerSeed)
	arch, err := backup.DecodeArchive(next)
	if err != nil {
		t.Fatal(err)
	}
	if !backup.OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatalf("the restored machine sent an archive with another way in: %+v", arch.Manifest.KeySlots)
	}
	machineSeed, _ := secureenclave.LoadRootSeed(restored.DataDir)
	if _, _, err := backup.OpenArchive(next, backup.OpenRequest{BIP39Seed: machineSeed}); err == nil {
		t.Fatal("the restored machine's own seed opens what it sent")
	}
	if _, err := recovery.RestoreFromArchive(next, recovery.OpenRequest{
		Mnemonic: sealTestMnemonic, ExpectedWriterKey: writerOf(t, restored),
	}); err != nil {
		t.Fatalf("the owner's phrase does not open the next archive: %v", err)
	}
	st, err := restored.backupService().Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastVerifiedAt == "" || st.VerifiedBy != backup.VerifiedByContentKeyAtCreation {
		t.Fatalf("the next archive was verified at %q by %q", st.LastVerifiedAt, st.VerifiedBy)
	}
}

// otherWords are a valid recovery phrase that is not the owner's.
const otherWords = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"

// theStoreIsEmpty fails unless s holds no identity, no root seed, no contact
// and no credential.
func theStoreIsEmpty(t *testing.T, s *CoreServer) {
	t.Helper()
	if id, _ := s.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an identity was written: %+v", id)
	}
	if _, err := secureenclave.LoadRootSeed(s.DataDir); !errors.Is(err, secureenclave.ErrNoRootSeed) {
		t.Fatalf("a root seed was written: %v", err)
	}
	if cs, _ := s.DataStore.GetContacts(); len(cs) != 0 {
		t.Fatalf("%d contacts were written", len(cs))
	}
	if cr, _ := s.DataStore.GetCredentials(); len(cr) != 0 {
		t.Fatalf("%d credentials were written", len(cr))
	}
}

// A restore with words that are not an owner's is refused, saying the words
// do not open the archive, and the fresh machine is left empty: whether the
// wrong words come at the start or only at the end, after the wait.
func TestAWrongPhraseRestoresNothingOntoAFreshMachine(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	meetsAContact(t, machine)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	atTheStart := aFreshMachine(t)
	w := restoreThrough(t, atTheStart, archive, otherWords, writer)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "archive open failed") {
		t.Fatalf("other words were not refused clearly at the start: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, atTheStart)

	atTheEnd := aFreshMachine(t)
	router := atTheEnd.buildRouter()
	body, _ := json.Marshal(map[string]any{
		"archive_b64":             base64.StdEncoding.EncodeToString(archive),
		"mnemonic":                sealTestMnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	atTheEnd.recoveryService().Rotation.MarkCompleted(sess.ID, recovery.RotationResult{AID: sess.IdentityAID})
	atTheEnd.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	body, _ = json.Marshal(map[string]any{
		"mnemonic":                otherWords,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(body)))
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "those words do not open this archive") {
		t.Fatalf("other words were not refused clearly at the end: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, atTheEnd)
}

// A person's own identity, whose root seed their words produce, is restored
// exactly as before: the seed is recorded as from the phrase, nothing is
// recorded to seal backups to, and the next archive is marked from the words
// and restores with them.
func TestAPersonsOwnIdentityIsRestoredFromTheirPhraseAsBefore(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aFreshMachine(t)
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	person.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(phraseSeed)+`"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("setting the person's root seed: %d %s", w.Code, w.Body)
	}
	key, err := backup.DerivePairwiseSeed(phraseSeed, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := person.DataStore.SaveIdentity(store.IdentityState{
		AID:       "EAPERSONSOWNIDENTITY",
		PublicKey: iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(key).Public().(ed25519.PublicKey)),
	}); err != nil {
		t.Fatal(err)
	}
	person.KeriDriver = keriengine.New()
	c := meetsAContact(t, person)

	archiveOf := func(s *CoreServer) []byte {
		t.Helper()
		dest := sendsTo(t, s)
		got := scheduledArchivesIn(t, s, s.buildRouter(), func() *http.Request {
			return local("POST", "/api/backup/trigger", "")
		}, dest)
		return got[len(got)-1]
	}
	first := archiveOf(person)

	restored := aFreshMachine(t)
	if w := restoreThrough(t, restored, first, sealTestMnemonic, writerOf(t, person)); w.Code != http.StatusOK {
		t.Fatalf("the person could not restore their identity: %d %s", w.Code, w.Body)
	}
	if !secureenclave.SeedCameFromAPhrase(restored.DataDir) {
		t.Fatal("a person's own seed is not recorded as the one their words produce")
	}
	if cfg, _ := restored.backupService().LoadConfig(); len(cfg.SealToPublicKeysB64) != 0 {
		t.Fatalf("a person's own identity was given keys to seal to: %v", cfg.SealToPublicKeysB64)
	}
	if got, _ := restored.DataStore.GetContact(c.AID); got == nil || got.RelationshipAID != c.RelationshipAID {
		t.Fatalf("the contact did not come back: %+v", got)
	}

	second := archiveOf(restored)
	arch, err := backup.DecodeArchive(second)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != backup.WrittenBySeed {
		t.Fatalf("the next archive is marked %q, not from the words", arch.Manifest.WrittenBy)
	}
	again := aFreshMachine(t)
	if w := restoreThrough(t, again, second, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the person could not restore their next archive: %d %s", w.Code, w.Body)
	}
}
