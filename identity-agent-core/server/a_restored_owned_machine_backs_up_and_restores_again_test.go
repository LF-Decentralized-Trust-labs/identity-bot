package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"identity-agent-core/devicekind"
	"identity-agent-core/volume"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// foundedHere founds s, a machine that holds no identity, by the exchange,
// from a fresh owner's device, and answers its identifier. A machine's
// identity is founded no other way (ADR-087 Amendment 6, rule 11).
func foundedHere(t *testing.T, s *CoreServer) string {
	t.Helper()
	return foundedFrom(t, adoptingOwner(t), servedAsAFoundingMachine(t, s)).MachineAID
}

// foundedOnAPersonsDevice founds s's identity through the founding route, with
// the keys s's root seed derives at index 0, generations 0 and 1, as a
// person's device that holds its own key founds one.
func foundedOnAPersonsDevice(t *testing.T, s *CoreServer) string {
	t.Helper()
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	key := func(gen int) string {
		seed, err := backup.DerivePairwiseSeed(root, 0, gen)
		if err != nil {
			t.Fatal(err)
		}
		return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	body, _ := json.Marshal(map[string]any{"public_key": key(0), "next_public_key": key(1)})
	w := httptest.NewRecorder()
	s.handleInception(w, ownerRequest(http.MethodPost, "/api/inception", bytes.NewReader(body), s))
	if w.Code != http.StatusCreated {
		t.Fatalf("founding: %d %s", w.Code, w.Body)
	}
	var out struct {
		AID string `json:"aid"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.AID
}

// aCoreThatHoldsItsKey is an Identity Agent with a store and an engine that
// signs, before any root seed is given to it.
func aCoreThatHoldsItsKey(t *testing.T) *CoreServer {
	t.Helper()
	aMachineThatMayFound(t)
	s := newAuthTestServer(t)
	ds, err := store.NewSQLiteStore(s.DataDir)
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	t.Cleanup(func() { ds.Close() })
	replaceStore(t, s, ds)
	s.EventHub = NewEventHub()
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	endsItsBackgroundWork(t, s)
	return s
}

// anOwnedMachine is an organisation's Identity Agent on a machine, founded
// by the exchange (aMachineFoundedByExchange): a root seed of the machine's
// own, a founding that lists the machine's key and its owner's, the owner's
// key to seal backups to, and one credential. The owner's recovery phrase is
// sealTestMnemonic; the owner identity signs requests with the seed returned.
func anOwnedMachine(t *testing.T) (s *CoreServer, ownerSeed []byte) {
	t.Helper()
	s, _, _, ownerSeed = anOwnedMachineAndItsOwner(t)
	return s, ownerSeed
}

// anOwnedMachineAndItsOwner is anOwnedMachine that also hands back the
// machine it was founded on and its owner's device, which a restore by the
// owner's approval needs.
func anOwnedMachineAndItsOwner(t *testing.T) (s *CoreServer, m *foundingMachine, owner *CoreServer, ownerSeed []byte) {
	t.Helper()
	m, _, ownerSeed = aMachineFoundedByExchangeWithItsOwner(t, &owner)
	s = m.CoreServer
	if err := s.DataStore.SaveCredential(store.CredentialRecord{
		SAID: "ECREDENTIALKEPT", IssuerAID: "EISSUEROFTHECREDENTIAL", HolderAID: s.thisIdentityAgentsIdentifier(),
		Status: "issued", Format: "acdc", CredentialType: "membership",
	}); err != nil {
		t.Fatal(err)
	}
	return s, m, owner, ownerSeed
}

// restoredByItsOwnerOnto restores archive, made by source, onto fresh by its
// owner's approval through the real routes, and fails unless it goes live.
// m is the machine the identity was founded on while it is still the source,
// nil once the identity has moved on from it.
func restoredByItsOwnerOnto(t *testing.T, source *CoreServer, m *foundingMachine, owner *CoreServer, ownerSeed, archive []byte, fresh *CoreServer) *CoreServer {
	t.Helper()
	aRestoreByApproval(t, source, m, owner, ownerSeed, archive, fresh).restoredByItsOwner(t)
	return fresh
}

// aPersonsOwnIdentity is a person's identity on their own computer: the root
// seed their words produce, given through the route a phone gives it, and an
// identity founded from it.
func aPersonsOwnIdentity(t *testing.T) *CoreServer {
	t.Helper()
	return aPersonsOwnIdentityFrom(t, sealTestMnemonic)
}

// aPersonsOwnIdentityFrom is aPersonsOwnIdentity for the person whose
// recovery words are mnemonic.
func aPersonsOwnIdentityFrom(t *testing.T, mnemonic string) *CoreServer {
	t.Helper()
	s := aCoreThatHoldsItsKey(t)
	s.kind = devicekind.PersonsDevice
	// The root-seed route asks this machine's own key protection, which a
	// test cannot rely on: a container reports hardware it cannot use. It
	// answers as a machine that can protect the seed.
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	phraseSeed, err := backup.MnemonicToBIP39Seed(mnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(phraseSeed)+`"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("setting the person's root seed: %d %s", w.Code, w.Body)
	}
	foundedOnAPersonsDevice(t, s)
	return s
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

// theNewestArchiveIn reads the archive a folder was sent last. A run to the
// destinations hands back no bytes: its archive is never held whole.
func theNewestArchiveIn(t *testing.T, folder string) []byte {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	newest, at := "", time.Time{}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if newest == "" || info.ModTime().After(at) {
			newest, at = e.Name(), info.ModTime()
		}
	}
	if newest == "" {
		t.Fatal("the folder was sent no archive")
	}
	raw, err := os.ReadFile(filepath.Join(folder, newest))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// aScheduledArchive is the newest archive s's schedule sends, asked for by its
// owner.
func aScheduledArchive(t *testing.T, s *CoreServer, ownerSeed []byte) []byte {
	t.Helper()
	return aScheduledArchiveAsOwner(t, s, ownerSeed, "")
}

// aScheduledArchiveAsOwner is aScheduledArchive asked as the owner owner,
// as an identity with several owners asks a request to say.
func aScheduledArchiveAsOwner(t *testing.T, s *CoreServer, ownerSeed []byte, owner string) []byte {
	t.Helper()
	dest := sendsTo(t, s)
	target := s.thisIdentityAgentsIdentifier()
	got := scheduledArchivesIn(t, s, s.buildRouter(), func() *http.Request {
		resetSeenSignatures(t)
		r := signedFor(t, target, "POST", "/api/backup/trigger", "", ownerSeed, time.Now())
		if owner != "" {
			r.Header.Set(headerOwnerAID, owner)
		}
		return r
	}, dest)
	return got[len(got)-1]
}

// aFreshMachine is a new Identity Agent as a machine that waits to be owned
// starts: built by New, with an empty store, on a machine able to hold a root
// seed, and holding the seed it makes for itself the first time it starts.
func aFreshMachine(t *testing.T) *CoreServer {
	t.Helper()
	s := aFreshCoreOfKind(t, devicekind.Machine)
	if err := s.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		t.Fatal(err)
	}
	own, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	theSeedAFreshMachineMade[s] = own
	t.Cleanup(func() { delete(theSeedAFreshMachineMade, s) })
	return s
}

// theSeedAFreshMachineMade is the root seed each fresh machine made for
// itself, so a test can tell that a refused restore left it in place.
var theSeedAFreshMachineMade = map[*CoreServer][]byte{}

// aFreshPersonsDevice is a new Identity Agent as a person's device starts it:
// built by New, with an empty store, holding no root seed.
func aFreshPersonsDevice(t *testing.T) *CoreServer {
	t.Helper()
	return aFreshCoreOfKind(t, devicekind.PersonsDevice)
}

func aFreshCoreOfKind(t *testing.T, kind devicekind.Kind) *CoreServer {
	t.Helper()
	s, err := New(Config{DataDir: t.TempDir(), Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: kind})
	if err != nil {
		t.Skipf("a core could not be started: %v", err)
	}
	t.Cleanup(s.Stop)
	// A core made by New and never started is not waited for by Stop: its
	// background work, a restore's included, is ended and waited for here,
	// before its directory is removed. A test that holds a restore part-way
	// on purpose leaves work that never ends, so this waits without failing.
	t.Cleanup(func() { s.endBackground(backgroundStopWait) })
	return s
}

// restoreThrough runs a recovery on s with exactly the calls a client makes, in
// order: verify, start, read the session, and, once the waiting period has
// passed on s's clock, activate. Nothing is marked by hand. It returns the
// first answer that is not a success, or activate's.
func restoreThrough(t *testing.T, s *CoreServer, archive []byte, mnemonic string) *httptest.ResponseRecorder {
	t.Helper()
	router := s.buildRouter()
	call := func(method, path string, body map[string]any) *httptest.ResponseRecorder {
		raw := ""
		if body != nil {
			b, _ := json.Marshal(body)
			raw = string(b)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, local(method, path, raw))
		return w
	}
	opening := map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": mnemonic}
	finishing := map[string]any{"mnemonic": mnemonic}
	if w := call("POST", "/api/recovery/verify", opening); w.Code != http.StatusOK {
		return w
	}
	w := call("POST", "/api/recovery/start", opening)
	if w.Code != http.StatusCreated {
		return w
	}
	var sess recovery.Session
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if w := call("GET", "/api/recovery/sessions/"+sess.ID, nil); w.Code != http.StatusOK {
		return w
	}
	// The wait, passed on this Identity Agent's clock: the one thing changed
	// here, and only the time.
	s.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	return call("POST", "/api/recovery/sessions/"+sess.ID+"/activate", finishing)
}

// rotatedOnceByTheRestore fails unless after's identity is before's carried
// one recovery rotation further: a signed rotation at the next place,
// revealing the key before's last event committed to, which after now signs
// with and which verifies under the identity's key.
func rotatedOnceByTheRestore(t *testing.T, before, after *CoreServer) {
	t.Helper()
	was, _ := before.DataStore.GetIdentity()
	now, _ := after.DataStore.GetIdentity()
	if now == nil || now.AID != was.AID {
		t.Fatalf("restored %+v, want %s", now, was.AID)
	}
	owners, _ := before.ownersOfOwnIdentity(was.AID)
	if len(owners) == 0 {
		if got := iacrypto.Blake3QB64Must([]byte(now.PublicKey)); got != was.NextKeyDigest {
			t.Fatalf("the key in force %s is not the one the archived identity committed to", now.PublicKey)
		}
	}
	if now.KeyGeneration != was.KeyGeneration+1 {
		t.Fatalf("restored at generation %d, want %d", now.KeyGeneration, was.KeyGeneration+1)
	}
	events, _ := after.DataStore.GetEvents(now.AID)
	wasEvents, _ := before.DataStore.GetEvents(was.AID)
	if len(events) != len(wasEvents)+1 {
		t.Fatalf("%d events after the restore, want %d", len(events), len(wasEvents)+1)
	}
	last := events[len(events)-1]
	if last.EventType != "rot" || last.SequenceNumber != len(wasEvents) || len(last.Signatures) == 0 {
		t.Fatalf("the restore's rotation is not a signed rotation at %d: %+v", len(wasEvents), last)
	}
	if len(owners) > 0 {
		// An organisation's owners name the machine's new key, which signs
		// the rotation with theirs; the machine commits to no next key of its
		// own (ADR-087 Amendment 6, rule 9).
		raw, _ := base64.StdEncoding.DecodeString(last.RawBytesB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil || len(ev.Keys) != len(owners)+1 || ev.Keys[0] != now.PublicKey ||
			len(ev.NextDigest) != 2*len(owners) || len(last.Signatures) != len(owners)+1 {
			t.Fatalf("the restore's rotation is not the one the owners name: %+v %v", ev, err)
		}
	}
	seed, err := after.identitySigningSeed()
	if err != nil {
		t.Fatalf("the restored Identity Agent cannot sign as its identity: %v", err)
	}
	pub, err := login.DecodeVerkey(now.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("signed after a restore")
	if !ed25519.Verify(pub, msg, ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg)) {
		t.Fatal("what the restored key signs does not verify under the identity's key")
	}
}

// An owned machine is backed up, restored onto a fresh machine by its owner's
// approval, backed up again there, and that second archive restores by the
// owner's approval too. The restored machine's seed is its own, never recorded
// as one the owner's words reproduce, so its later archives are not marked as
// written from recovery words nobody holds.
func TestARestoredOwnedMachineCanBeBackedUpAndRestoredAgain(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	first := aScheduledArchive(t, machine, ownerSeed)

	restored := restoredByItsOwnerOnto(t, machine, m, owner, ownerSeed, first, aFreshMachine(t))
	if secureenclave.SeedCameFromAPhrase(restored.DataDir) {
		t.Fatal("the machine's own seed is recorded as one the owner's words reproduce")
	}

	second := aScheduledArchive(t, restored, ownerSeed)
	again := restoredByItsOwnerOnto(t, restored, nil, owner, ownerSeed, second, aFreshMachine(t))
	// The next archive carries the rotated keys: restoring it reveals the
	// key the first restore's rotation committed to.
	rotatedOnceByTheRestore(t, restored, again)
}

// An owned machine that has met a contact is backed up and restored by its
// owner's approval. Its pairwise identities derive from the machine's own
// seed, carried in the archive, and not from the owner's words, so the
// restored machine holds the same pairwise identity for the contact, and a
// good archive is not refused for it. The restore checked that pairwise
// identity with the archive's seed, and says so.
func TestAnOwnedMachineThatHasMetAContactIsRestoredByItsOwner(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	c := meetsAContact(t, machine)
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachine(t)
	w := aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored)
	id := w.aRestoreAwaitingItsOwner(t)
	sess, err := restored.recoveryService().GetSession(recovery.SessionIDFor(id))
	if err != nil || len(sess.PairwiseChecks) != 1 || sess.PairwiseChecks[0].PairwiseAID != c.RelationshipAID ||
		len(sess.PairwiseUnchecked) != 0 {
		t.Fatalf("the restore did not check the contact's pairwise identity: %+v %v", sess, err)
	}
	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatalf("the owner's device did not sign the restore's rotation: %v", err)
	}
	if state, code := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, code)
	}
	got, err := restored.DataStore.GetContact(c.AID)
	if err != nil || got == nil || got.RelationshipAID != c.RelationshipAID || got.RelationshipIndex != c.RelationshipIndex {
		t.Fatalf("the contact did not come back as it was: %+v %v", got, err)
	}
}

// After an owned machine is restored onto a fresh store by its owner's
// approval it is the same Identity Agent: the same identifier, signing with
// the restored keys; the same owner, whose signed requests it accepts; its
// credential and contact; and its next scheduled archive is sealed to its
// owners alone and verified at creation.
func TestAnOwnedMachineRestoredOnAFreshStoreIsTheSameIdentityAgent(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	c := meetsAContact(t, machine)
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachine(t)
	var volumeGivenTo []string
	restored.volumeRecovery = func(keys []string) error { volumeGivenTo = keys; return nil }
	restoredByItsOwnerOnto(t, machine, m, owner, ownerSeed, archive, restored)

	// The owners are given a way back into the encrypted volume, with the
	// restored keys, as adoption gives them one.
	cfg, _ := restored.backupService().LoadConfig()
	var want []string
	for i, k := range cfg.SealToPublicKeysB64 {
		b := ""
		if i < len(cfg.SealToOwnerBytesB64) {
			b = cfg.SealToOwnerBytesB64[i]
		}
		want = append(want, volume.OwnerArg(k, b))
	}
	if len(volumeGivenTo) == 0 || strings.Join(volumeGivenTo, ",") != strings.Join(want, ",") {
		t.Fatalf("the volume was given to %v, want %v", volumeGivenTo, want)
	}
	// What the restore could not bring back is said in status, until it is
	// given again.
	if st, _ := restored.backupService().Status(); strings.Join(st.SetAgainAfterRestore, ",") !=
		backup.SetAgainDestinations+","+backup.SetAgainSchedule {
		t.Fatalf("status says %v must be set again", st.SetAgainAfterRestore)
	}

	// The same identifier, rotated once by the restore, and it signs with
	// the key the rotation revealed.
	aid := restored.thisIdentityAgentsIdentifier()
	if aid == "" || aid != machine.thisIdentityAgentsIdentifier() {
		t.Fatalf("restored as %q, want %q", aid, machine.thisIdentityAgentsIdentifier())
	}
	rotatedOnceByTheRestore(t, machine, restored)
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
	if _, err := recovery.RestoreFromArchive(next, recovery.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("the owner's phrase does not open the next archive: %v", err)
	}
	st, err := restored.backupService().Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.SetAgainAfterRestore) != 0 {
		t.Fatalf("given its destination and schedule again, status still asks for %v", st.SetAgainAfterRestore)
	}
	// This machine was restored by an owner whose own key opened its backup,
	// so its status says an owner has opened one, and when. It never says it
	// verified a backup itself.
	if st.OwnersCheck == nil || st.OwnersCheck.State != backup.VerifiedByAnOwner || st.OwnersCheck.At == "" ||
		st.LastVerifiedAt != st.OwnersCheck.At || st.VerifiedBy != backup.VerifiedByAnOwnersDevice {
		t.Fatalf("the restored machine's status: owners' check %+v, verified at %q by %q",
			st.OwnersCheck, st.LastVerifiedAt, st.VerifiedBy)
	}
	if len(st.History) == 0 || st.History[0].Verified || !st.History[0].CheckedAtCreation {
		t.Fatalf("the next archive is recorded as %+v", st.History)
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
	// No root seed was written: a person's device still holds none, and a
	// machine still holds the one it made for itself when it started, with
	// nothing that seed made set aside.
	held, err := secureenclave.LoadRootSeed(s.DataDir)
	if own, isAMachine := theSeedAFreshMachineMade[s]; isAMachine {
		if err != nil || !bytes.Equal(held, own) || !secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
			t.Fatalf("the machine's own root seed was replaced (%v)", err)
		}
		if s.aRestoreSetSomethingAside() {
			t.Fatal("what the machine's own seed made was set aside by a restore that was refused")
		}
	} else if !errors.Is(err, secureenclave.ErrNoRootSeed) {
		t.Fatalf("a root seed was written: %v", err)
	}
	if cs, _ := s.DataStore.GetContacts(); len(cs) != 0 {
		t.Fatalf("%d contacts were written", len(cs))
	}
	if cr, _ := s.DataStore.GetCredentials(); len(cr) != 0 {
		t.Fatalf("%d credentials were written", len(cr))
	}
}

// A restore of a person's own identity with words that are not theirs is
// refused, saying the words do not open the archive, and the fresh device is
// left empty: whether the wrong words come at the start or only at the end,
// after the wait. (On a machine the words are refused before they are read:
// TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake.)
func TestAWrongPhraseRestoresNothingOntoAFreshDevice(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	meetsAContact(t, person)
	dest := sendsTo(t, person)
	got := scheduledArchivesIn(t, person, person.buildRouter(), func() *http.Request {
		return local("POST", "/api/backup/trigger", "")
	}, dest)
	archive := got[len(got)-1]

	atTheStart := aFreshPersonsDevice(t)
	w := restoreThrough(t, atTheStart, archive, otherWords)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"code":"words_do_not_open"`) {
		t.Fatalf("other words were not refused clearly at the start: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, atTheStart)

	atTheEnd := aFreshPersonsDevice(t)
	router := atTheEnd.buildRouter()
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    sealTestMnemonic,
	})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	atTheEnd.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	body, _ = json.Marshal(map[string]any{
		"mnemonic": otherWords,
	})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(body)))
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), `"code":"words_do_not_open"`) {
		t.Fatalf("other words were not refused clearly at the end: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, atTheEnd)
}

// A person's own identity, whose root seed their words produce, is restored
// exactly as before: the seed is recorded as from the phrase, nothing is
// recorded to seal backups to, and the next archive is signed by the identity
// and restores with the words.
func TestAPersonsOwnIdentityIsRestoredFromTheirPhraseAsBefore(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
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

	restored := aFreshPersonsDevice(t)
	if w := restoreThrough(t, restored, first, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the person could not restore their identity: %d %s", w.Code, w.Body)
	}
	rotatedOnceByTheRestore(t, person, restored)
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
	if _, err := backup.ReadSigned(second); err != nil || arch.Manifest.IdentityAID != restored.thisIdentityAgentsIdentifier() {
		t.Fatalf("the next archive is not signed by the person's identity: it names %q (%v)", arch.Manifest.IdentityAID, err)
	}
	again := aFreshPersonsDevice(t)
	if w := restoreThrough(t, again, second, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the person could not restore their next archive: %d %s", w.Code, w.Body)
	}
	rotatedOnceByTheRestore(t, restored, again)
}

// A person's device whose record says its identity's key is held elsewhere
// cannot sign as the identity, so it is not a device whose seed makes its
// identity's key: asked for a backup, it writes none and says why by its
// code. The backup it wrote before restores onto a fresh person's device,
// which makes the recovery rotation itself with the key the restored seed
// derives and signs as the identity. Whether an identity's keys
// were handed over is never taken from a record: the store writes it from
// what the proof established (TestAFirstIdentityRecordIsWrittenOnlyBehindItsProof).
func TestADeviceWhoseRecordSaysItsKeyIsHeldElsewhereWritesNoBackup(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	id, _ := person.DataStore.GetIdentity()
	dest := sendsTo(t, person)
	archives := scheduledArchivesIn(t, person, person.buildRouter(), func() *http.Request {
		return local("POST", "/api/backup/trigger", "")
	}, dest)

	id.HandedOver = true
	if err := person.DataStore.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
	marked := theCopyAskedFor(t, person, "marked.iab")
	if marked.Code != http.StatusConflict || codeOfTheAnswer(marked) != backup.CodeNothingElseCouldOpenIt {
		t.Fatalf("a device whose key is marked as held elsewhere wrote a backup: %d %s", marked.Code, marked.Body)
	}
	if st := backupStatusAtTheDevice(t, person); st.NotBackedUp == nil || st.NotBackedUp.Code != backup.CodeNothingElseCouldOpenIt {
		t.Fatalf("status does not say the device is not backed up: %+v", st.NotBackedUp)
	}

	restored := aFreshPersonsDevice(t)
	w := restoreThrough(t, restored, archives[len(archives)-1], sealTestMnemonic)
	if w.Code != http.StatusOK {
		t.Fatalf("the restore did not complete: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	if sess.State != recovery.SessionActivated || !sess.RotationDone {
		t.Fatalf("the session says %q, rotation done %v", sess.State, sess.RotationDone)
	}
	got, _ := restored.DataStore.GetIdentity()
	if got == nil || got.HandedOver || got.KeyGeneration != id.KeyGeneration+1 {
		t.Fatalf("the restored record is %+v", got)
	}
	if err := restored.keyCanSign(); err != nil {
		t.Fatalf("the restored device cannot sign as its identity: %v", err)
	}
}

// An owned machine with two keys to seal to is restored by its owner. Both
// keys come back, so the machine's next archive is sealed to both. The other
// key's words open that archive, and do not restore it: a machine takes no
// restore by anybody's words, only by its owners' approval (ADR-087
// Amendment 6, rules 8 and 9). Nothing is written.
func TestEveryOwnersSealKeyComesBackWithARestore(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	keyOf := func(words string) string {
		seed, _ := backup.MnemonicToBIP39Seed(words, "")
		pub, err := backup.DeriveSealPublicKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		return backup.EncodeB64(pub)
	}
	held, _ := machine.backupService().LoadConfig()
	if len(held.SealToPublicKeysB64) != 1 {
		t.Fatalf("the machine seals to %d keys, want its owner's", len(held.SealToPublicKeysB64))
	}
	both := append(append([]string{}, held.SealToPublicKeysB64...), keyOf(otherWords))
	ownerBytes := append(append([]string{}, held.SealToOwnerBytesB64...), "")
	if err := machine.recordBackupSealKeys(both, ownerBytes); err != nil {
		t.Fatal(err)
	}
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := restoredByItsOwnerOnto(t, machine, m, owner, ownerSeed, archive, aFreshMachine(t))
	cfg, _ := restored.backupService().LoadConfig()
	if strings.Join(cfg.SealToPublicKeysB64, ",") != strings.Join(both, ",") {
		t.Fatalf("restored seal keys %v, want %v", cfg.SealToPublicKeysB64, both)
	}
	next := aScheduledArchive(t, restored, ownerSeed)
	again := aFreshMachine(t)
	w := restoreThrough(t, again, next, otherWords)
	var refused struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &refused)
	if w.Code != http.StatusConflict || refused.Code != recovery.CodeTheOwnersApproveThisRestore {
		t.Fatalf("words that make no owner's key restored the machine: %d %s", w.Code, w.Body)
	}
	if held, _ := again.DataStore.GetIdentity(); held != nil {
		t.Fatalf("a refused restore wrote the identity: %+v", held)
	}
}

// A machine that cannot protect a root seed (no key hardware it can use, or
// no wrapper) is refused the restore by its owner's approval, with the
// root-seed refusal, and nothing is written: the same rule the root-seed
// route applies.
func TestARestoreOntoAMachineThatCannotHoldASeedIsRefusedAndWritesNothing(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	archive := aScheduledArchive(t, machine, ownerSeed)

	w := aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, aFreshMachine(t))
	seedwraptest.ThisMachineCannot(t, secureenclave.Capability{Status: secureenclave.Present,
		Kind: secureenclave.KindTPM2, Reason: "device_node_missing"}, false)
	m.srv.Close() // the old machine is lost
	if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	id, body := w.lookedAndSigned(t)
	st, out := w.approve(t, body)
	refusal, _ := out["code"].(string)
	if st == http.StatusAccepted {
		_, refusal = w.settledLive(t, id)
	}
	if refusal != rootSeedRefusedCode {
		t.Fatalf("a machine that cannot hold a seed was not refused plainly: %d %v %s", st, out, refusal)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatalf("a refused restore wrote the identity: %+v", held)
	}
}
