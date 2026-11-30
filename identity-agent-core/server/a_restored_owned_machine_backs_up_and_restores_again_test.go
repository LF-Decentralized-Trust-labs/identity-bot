package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
	"identity-agent-core/recovery"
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
