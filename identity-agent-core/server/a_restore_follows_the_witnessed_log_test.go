package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/login"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// aWitnessThatMayStopTakingEvents is bob's witness surface behind a front at
// the address a listed witness operator serves (its routes at the root, as
// bob's are under /api) that, while closed, still answers reads and refuses
// every event sent to it, as a witness does that is up and not accepting new
// events.
type aWitnessThatMayStopTakingEvents struct {
	url    string
	closed atomic.Bool
}

func frontOf(t *testing.T, bob *peerAgent) *aWitnessThatMayStopTakingEvents {
	t.Helper()
	target, err := url.Parse(bob.base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	f := &aWitnessThatMayStopTakingEvents{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.closed.Load() && r.Method != http.MethodGet {
			http.Error(w, "not taking events now", http.StatusServiceUnavailable)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			r.URL.Path = "/api" + r.URL.Path
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// anOwnedMachineNaming is anOwnedMachine whose identity names the given
// witnesses with threshold toad, founded with the keys its seed derives at
// generations 0 and 1, or, where next is given, committing to that seed's key
// instead: a next key somebody else holds. No witness has taken the founding.
func anOwnedMachineNaming(t *testing.T, toad int, next []byte, witnesses ...*peerAgent) (*CoreServer, []byte) {
	t.Helper()
	s := aCoreThatHoldsItsKey(t)
	root, err := seedwraptest.AStartedMachinesSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	foundsNaming(t, s, root, toad, next, witnesses...)
	ownerSeed, _ := sealTestOwner(t, s)
	phraseSeed, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	pub, _ := backup.DeriveSealPublicKey(phraseSeed)
	if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}, nil); err != nil {
		t.Fatal(err)
	}
	return s, ownerSeed
}

// aPersonWitnessedBy is a person's own identity on their device, its root
// seed the one their words (sealTestMnemonic) make, given through the route a
// phone gives it, naming bob as its one witness, and whose founding bob holds
// with its receipt.
func aPersonWitnessedBy(t *testing.T, bob *peerAgent) *CoreServer {
	t.Helper()
	s := aPersonNaming(t, 1, nil, bob)
	takesTheFounding(t, s, bob)
	return s
}

// aPersonNaming is aPersonWitnessedBy whose identity names the given
// witnesses with threshold toad, founded as anOwnedMachineNaming founds. No
// witness has taken the founding.
func aPersonNaming(t *testing.T, toad int, next []byte, witnesses ...*peerAgent) *CoreServer {
	t.Helper()
	s := aCoreThatHoldsItsKey(t)
	s.kind = devicekind.PersonsDevice
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	root, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(root)+`"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("setting the person's root seed: %d %s", w.Code, w.Body)
	}
	foundsNaming(t, s, root, toad, next, witnesses...)
	return s
}

// aPersonsArchive is the newest archive s's schedule sends, asked for at the
// person's own computer.
func aPersonsArchive(t *testing.T, s *CoreServer) []byte {
	t.Helper()
	dest := sendsTo(t, s)
	got := scheduledArchivesIn(t, s, s.buildRouter(), func() *http.Request {
		return local("POST", "/api/backup/trigger", "")
	}, dest)
	return got[len(got)-1]
}

// foundsNaming founds s's identity from root, naming the given witnesses with
// threshold toad, with the keys root derives at generations 0 and 1, or,
// where next is given, committing to that seed's key instead. No witness has
// taken the founding.
func foundsNaming(t *testing.T, s *CoreServer, root []byte, toad int, next []byte, witnesses ...*peerAgent) {
	t.Helper()
	seedAt := func(gen int) []byte {
		seed, err := backup.DerivePairwiseSeed(root, 0, gen)
		if err != nil {
			t.Fatal(err)
		}
		return seed
	}
	if next == nil {
		next = seedAt(1)
	}
	var keys []string
	for _, w := range witnesses {
		keys = append(keys, w.witnessKey)
	}
	icp, err := keriengine.New().Incept(drivers.InceptionRequest{
		PublicKey: verkeyOf(seedAt(0)), NextPublicKey: verkeyOf(next), Name: "owned",
		Witnesses: keys, Toad: toad,
		Sign: func(raw []byte) (string, error) { return signEventBytes(raw, seedAt(0)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	sig, err := signEventBytes(raw, seedAt(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{AID: icp.AID, PublicKey: icp.PublicKey,
		NextKeyDigest: icp.NextKeyDigest, EventCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveEvent(store.EventRecord{AID: icp.AID, SequenceNumber: 0, EventType: "icp",
		EventJSON: string(raw), PublicKey: icp.PublicKey, NextKeyDigest: icp.NextKeyDigest,
		RawBytesB64: icp.RawBytesB64, CesrSignature: sig, Signatures: []string{sig}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	for _, w := range witnesses {
		w.willWitnessFor(t, icp.AID)
	}
}

// takesTheFounding has each witness take s's events so far.
func takesTheFounding(t *testing.T, s *CoreServer, witnesses ...*peerAgent) {
	t.Helper()
	aid := s.thisIdentityAgentsIdentifier()
	events, _ := s.DataStore.GetEvents(aid)
	for _, w := range witnesses {
		for _, ev := range events {
			raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
			if err := w.takes(t, aid, raw, ev.CesrSignature); err != nil {
				t.Fatalf("the witness would not take event %d: %v", ev.SequenceNumber, err)
			}
		}
	}
}

// interacts adds an interaction to s's identity, as its device does when it
// anchors anything, and returns the event as published and its signature.
func interacts(t *testing.T, s *CoreServer, data string) ([]byte, string) {
	t.Helper()
	aid := s.thisIdentityAgentsIdentifier()
	got, err := s.KeriDriver.Interact(aid, []interface{}{map[string]interface{}{"d": data}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveOwnInteraction(got.AID, got.IxnEvent, got.RawBytesB64, got.SequenceNumber, ""); err != nil {
		t.Fatal(err)
	}
	events, _ := s.DataStore.GetEvents(aid)
	last := events[len(events)-1]
	raw, _ := base64.StdEncoding.DecodeString(last.RawBytesB64)
	return raw, last.CesrSignature
}

// pointThePoolAt lists each witness at its address, as the registry of witness
// operators lists them.
func pointThePoolAt(t *testing.T, at map[*peerAgent]string) {
	t.Helper()
	prior := witness.BootstrapWitnesses
	var pool []witness.BootstrapWitness
	for w, url := range at {
		pool = append(pool, witness.BootstrapWitness{AID: "E" + w.witnessKey, WitnessKey: w.witnessKey, URL: url, Operator: "tests"})
	}
	witness.BootstrapWitnesses = func() []witness.BootstrapWitness { return pool }
	t.Cleanup(func() { witness.BootstrapWitnesses = prior })
}

// withAKeyTheSeedDoesNotMake is the machine's identity rotated to a key it
// committed to at founding that its seed does not make: as somebody else
// holding the next key would rotate it.
func rotatesToAKeySomebodyElseHolds(t *testing.T, s *CoreServer, held []byte, w *peerAgent) {
	t.Helper()
	aid := s.thisIdentityAgentsIdentifier()
	s.eventSigners.Store(aid, held)
	after := make([]byte, 32)
	after[0] = 9
	rotated, err := s.KeriDriver.RotateAid(aid, verkeyOf(held), verkeyOf(after))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(rotated.RawBytesB64)
	if err := w.takes(t, aid, raw, rotated.Signatures[0]); err != nil {
		t.Fatalf("the witness would not take the rotation: %v", err)
	}
}

// rotatesAndBobTakesIt rotates s's identity, as its person would on the
// device the backup came from, and bob witnesses the rotation.
func rotatesAndBobTakesIt(t *testing.T, s *CoreServer, bob *peerAgent) {
	t.Helper()
	keys, err := s.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	aid := s.thisIdentityAgentsIdentifier()
	rotated, err := s.rotateCarryingTheCommitment(aid, keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(rotated.RawBytesB64)
	if err := bob.takes(t, aid, raw, rotated.Signatures[0]); err != nil {
		t.Fatalf("the witness would not take the rotation: %v", err)
	}
}

// theOnlySession is the one recovery session s holds.
func theOnlySession(t *testing.T, s *CoreServer) recovery.Session {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("GET", "/api/recovery/sessions", ""))
	var out struct {
		Sessions []recovery.Session `json:"sessions"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Sessions) != 1 {
		t.Fatalf("%d sessions held: %s", len(out.Sessions), w.Body)
	}
	return out.Sessions[0]
}

// activateAgain is the client's activate call on the session s holds.
func activateAgain(t *testing.T, s *CoreServer, mnemonic string, writer []byte) *httptest.ResponseRecorder {
	t.Helper()
	sess := theOnlySession(t, s)
	body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer)})
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(body)))
	return w
}

// restartsItsRecoveryService has s read its recovery sessions from disk again,
// as it does after a restart.
func restartsItsRecoveryService(s *CoreServer) {
	recoveryMu.Lock()
	s.RecoveryService = nil
	recoveryMu.Unlock()
	s.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
}

// The witnessed log is the backup's, so the restore rotates; the rotation
// counts as done only once the witness holds it with its receipt. While the
// witness is not taking events the activation waits, saying why, and the
// session is written down at the stage it reached: after a restart the next
// activation does not import again or rotate again, and finishes once the
// witness takes the rotation.
func TestARestoreRotatesOnlyFromTheWitnessedLogAndWaitsForItsReceipts(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writer)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "witnesses") {
		t.Fatalf("the activation did not wait for the witness's receipt: %d %s", w.Code, w.Body)
	}
	sess := theOnlySession(t, restored)
	if sess.State != recovery.SessionActivating || sess.Stage != recovery.StageRotated || sess.Waiting == "" {
		t.Fatalf("the session does not say it is waiting at its rotation: %+v", sess)
	}
	aid := person.thisIdentityAgentsIdentifier()
	events, _ := restored.DataStore.GetEvents(aid)
	if len(events) != 2 {
		t.Fatalf("%d events after the rotation, want 2", len(events))
	}

	restartsItsRecoveryService(restored)
	front.closed.Store(false)
	if w := activateAgain(t, restored, sealTestMnemonic, writer); w.Code != http.StatusOK {
		t.Fatalf("once the witness takes the rotation the restore does not finish: %d %s", w.Code, w.Body)
	}
	if again, _ := restored.DataStore.GetEvents(aid); len(again) != 2 {
		t.Fatalf("resuming made %d events, want the same 2", len(again))
	}
	held, _ := bob.svc.Store.GetKelEvents(aid)
	if len(held) != 2 {
		t.Fatalf("the witness holds %d events, want 2", len(held))
	}
}

// The person's old device anchored two things after its last backup, and the
// witness holds them. The restore takes that witnessed history as the identity's key
// log, says so, and makes its rotation from the witnessed tip.
func TestARestoreAfterInteractionsTakesTheWitnessedLogAndRotatesFromItsTip(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	aid := person.thisIdentityAgentsIdentifier()
	for _, d := range []string{"one", "two"} {
		raw, sig := interacts(t, person, d)
		if err := bob.takes(t, aid, raw, sig); err != nil {
			t.Fatal(err)
		}
	}

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	if w.Code != http.StatusOK {
		t.Fatalf("a backup older than two interactions was not restored: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	if b := sess.WitnessedBeyondBackup; b == nil || b.Events != 2 || b.Interactions != 2 || b.Establishment != 0 {
		t.Fatalf("the session does not say what the witnessed log held beyond the backup: %+v", b)
	}
	if !strings.Contains(strings.Join(sess.Warnings, " "), "2 event(s)") {
		t.Fatalf("the person is not told: %v", sess.Warnings)
	}
	// What those interactions anchored is not on this device, and is listed.
	if got := sess.WitnessedBeyondBackup.NotOnThisDevice; len(got) != 2 || got[0].Kind != "data" || got[0].SN != 1 {
		t.Fatalf("the anchors made after the backup are not listed: %+v", got)
	}
	events, _ := restored.DataStore.GetEvents(aid)
	if len(events) != 4 || events[3].EventType != "rot" {
		t.Fatalf("restored log %d events, last %q; want icp, ixn, ixn, rot", len(events), events[len(events)-1].EventType)
	}
	ev := eventOf(map[string]interface{}{"raw_bytes_b64": events[3].RawBytesB64})
	var body struct {
		P string `json:"p"`
	}
	_ = json.Unmarshal([]byte(ev.raw), &body)
	if body.P != witnessDigest(events[2]) {
		t.Fatal("the restore's rotation was not made from the witnessed tip")
	}
	if id, _ := restored.DataStore.GetIdentity(); id.KeyGeneration != 1 {
		t.Fatalf("restored at generation %d, want 1", id.KeyGeneration)
	}
}

// The person rotated on their old device after the backup. The restore adopts
// that rotation, makes its own from it, and signs with the generation after.
func TestARestoreAfterARotationAdoptsItAndRotatesOn(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	rotatesAndBobTakesIt(t, person, bob)

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person)); w.Code != http.StatusOK {
		t.Fatalf("a backup older than a rotation was not restored: %d %s", w.Code, w.Body)
	}
	aid := person.thisIdentityAgentsIdentifier()
	events, _ := restored.DataStore.GetEvents(aid)
	if len(events) != 3 || events[1].EventType != "rot" || events[2].EventType != "rot" {
		t.Fatalf("restored log has %d events; want icp, the witnessed rot, the restore's rot", len(events))
	}
	id, _ := restored.DataStore.GetIdentity()
	if id.KeyGeneration != 2 {
		t.Fatalf("restored at generation %d, want 2", id.KeyGeneration)
	}
	seed, err := restored.identitySigningSeed()
	if err != nil {
		t.Fatalf("the restored person does not sign with the generation after the witnessed one: %v", err)
	}
	pub, _ := login.DecodeVerkey(id.PublicKey)
	if !ed25519.Verify(pub, []byte("x"), ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte("x"))) {
		t.Fatal("what it signs does not verify under the key in force")
	}
}

// An identity whose founding commits to a key its seed does not
// make (somebody else held the next key) is not restored at all: the archive's
// own log fails the proof, by its code, before any witness is asked, and
// nothing is written. A witness holding the rotation that key then made
// changes nothing. Before the proof this restore went as far as the witnessed
// log and was refused there, as duplicity.
func TestARestoreRefusesAnIdentityWhoseFoundingCommitsToAKeyItsSeedDoesNotMake(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	heldElsewhere := make([]byte, 32)
	heldElsewhere[0] = 7
	person := aPersonNaming(t, 1, heldElsewhere, bob)
	takesTheFounding(t, person, bob)
	archive := aPersonsArchive(t, person)
	rotatesToAKeySomebodyElseHolds(t, person, heldElsewhere, bob)

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	if w.Code == http.StatusOK || codeOfTheAnswer(w) != recovery.CodeSeedDoesNotMakeThisKey {
		t.Fatalf("an identity its seed did not make was not refused by its code: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// Two witnesses hold two different interactions at one place, each validly
// signed: the identity signed two histories. Refused with both events.
func TestARestoreRefusesTwoHistories(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob, carol := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 1, nil, bob, carol)
	takesTheFounding(t, person, bob, carol)
	archive := aPersonsArchive(t, person)
	aid := person.thisIdentityAgentsIdentifier()

	// A twin of the device, holding the same seed and log, signs another
	// interaction at the same place.
	twin := aCoreThatHoldsItsKey(t)
	root, _ := secureenclave.LoadRootSeed(person.DataDir)
	if err := seedwraptest.ThisMachinesOwnSeedIs(twin.DataDir, root); err != nil {
		t.Fatal(err)
	}
	id, _ := person.DataStore.GetIdentity()
	_ = store.RecordAFixtureIdentity(twin.DataStore, *id)
	icps, _ := person.DataStore.GetEvents(aid)
	_ = twin.DataStore.SaveEvent(icps[0])
	if err := twin.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	raw, sig := interacts(t, person, "one history")
	if err := bob.takes(t, aid, raw, sig); err != nil {
		t.Fatal(err)
	}
	raw, sig = interacts(t, twin, "another history")
	if err := carol.takes(t, aid, raw, sig); err != nil {
		t.Fatal(err)
	}

	restored := aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url, carol: frontOf(t, carol).url})
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	var body struct {
		Duplicity recovery.Duplicity `json:"duplicity"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusConflict || body.Duplicity.At != 1 || body.Duplicity.Held == "" || body.Duplicity.Rival == "" ||
		body.Duplicity.Held == body.Duplicity.Rival {
		t.Fatalf("two histories were not refused with both events: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// Two witnesses, either enough to receipt (threshold 1). The one holding the
// identity's newest event is blocked and a lagging one answers: one answer is
// not enough to be sure the newest event is among them, so the restore waits
// rather than rotating from an old place. Once both answer, it adopts the
// newest history.
func TestARestoreIsNotFooledByALaggingWitness(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob, carol := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 1, nil, bob, carol)
	takesTheFounding(t, person, bob, carol)
	archive := aPersonsArchive(t, person)
	rotatesAndBobTakesIt(t, person, bob) // carol lags

	restored := aFreshPersonsDevice(t)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	pointThePoolAt(t, map[*peerAgent]string{bob: gone.URL, carol: frontOf(t, carol).url})
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	var body struct {
		Waiting recovery.WaitingForWitnesses `json:"waiting_for"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusServiceUnavailable || body.Waiting.Answered != 1 || body.Waiting.Needed != 2 ||
		len(body.Waiting.Unreached) != 1 {
		t.Fatalf("one lagging witness was taken as enough: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)

	pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url, carol: frontOf(t, carol).url})
	if w := activateAgain(t, restored, sealTestMnemonic, writerOf(t, person)); w.Code != http.StatusOK {
		t.Fatalf("with both answering the restore does not finish: %d %s", w.Code, w.Body)
	}
	if id, _ := restored.DataStore.GetIdentity(); id.KeyGeneration != 2 {
		t.Fatalf("restored at generation %d, want 2: the newest history was not adopted", id.KeyGeneration)
	}
}

// An identity whose founding no witness ever took: every witness answers
// holding nothing, which for a log that is only its inception is the truth,
// and the restore goes on.
func TestARestoreOfAnIdentityNoWitnessHasYetTakenGoesOn(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonNaming(t, 1, nil, bob)
	archive := aPersonsArchive(t, person)

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person)); w.Code != http.StatusOK {
		t.Fatalf("a first restore of an unwitnessed founding did not go on: %d %s", w.Code, w.Body)
	}
}

// A witness the identity names that the registry does not list is not found.
// With none of its witnesses findable the restore can never finish here: it is
// refused for good, saying which witness and that the restore can be
// abandoned, not asked again.
func TestARestoreWhoseWitnessesCannotBeFoundIsRefusedForGood(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)

	restored := aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{})
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	var body struct {
		Cannot recovery.WaitingForWitnesses `json:"cannot_finish"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusConflict || len(body.Cannot.Unlocated) != 1 || body.Cannot.Unlocated[0] != bob.witnessKey ||
		!strings.Contains(body.Cannot.Reason, "Abandon") {
		t.Fatalf("the restore was not refused for good, naming the witness: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// The identity came to be owned after the backup: a rotation of it names an
// owner. A restore from before it would ignore that owner, so the restore is
// refused before anything is written, naming the event.
func TestARestoreIsRefusedWhenOwnershipChangedAfterTheBackup(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)

	keys, err := person.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	next, _ := iacrypto.NextKeyDigest(keys.Next)
	newOwner, _ := keriengine.OwnerSeal("E" + strings.Repeat("N", 43))
	var seal map[string]interface{}
	_ = json.Unmarshal(newOwner, &seal)
	aid := person.thisIdentityAgentsIdentifier()
	rotated, err := person.KeriDriver.RotateToMultisig(aid, []string{keys.Current}, []string{next}, "1", "1",
		[]interface{}{seal})
	if err != nil {
		t.Fatal(err)
	}
	if err := person.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(rotated.RawBytesB64)
	if err := bob.takes(t, aid, raw, rotated.Signatures[0]); err != nil {
		t.Fatal(err)
	}

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	var body struct {
		Owned recovery.ErrOwnershipChangedSinceBackup `json:"ownership_changed"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusConflict || body.Owned.At != 1 || body.Owned.Digest == "" {
		t.Fatalf("a backup from before an ownership change was not refused, naming the event: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// A rotation after the backup that one of two witnesses holds, where the
// threshold is two, is not in force by section 9's rule: the restore waits
// rather than adopting the longest single copy.
func TestARestoreDoesNotAdoptARotationTooFewWitnessesHold(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob, carol := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 2, nil, bob, carol)
	takesTheFounding(t, person, bob, carol)
	archive := aPersonsArchive(t, person)
	rotatesAndBobTakesIt(t, person, bob)

	restored := aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url, carol: frontOf(t, carol).url})
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, person))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "establishment event at 1") {
		t.Fatalf("a rotation one of two witnesses holds was adopted: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// The witness cannot be reached. The restore waits, saying why, and writes
// nothing; once the witness answers, the same session finishes.
func TestARestoreWaitsWhileTheWitnessesCannotBeReached(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restored := aFreshPersonsDevice(t)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	pointTheBootstrapPoolAt(t, bob.witnessKey, gone.URL)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writer)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "answered holding") {
		t.Fatalf("an unreachable witness did not make the restore wait: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)

	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := activateAgain(t, restored, sealTestMnemonic, writer); w.Code != http.StatusOK {
		t.Fatalf("once the witness answers the restore does not finish: %d %s", w.Code, w.Body)
	}
	if _, err := secureenclave.LoadRootSeed(restored.DataDir); err != nil {
		t.Fatalf("nothing was restored: %v", err)
	}
}

// witnessDigest is the digest a stored event names itself by.
func witnessDigest(ev store.EventRecord) string {
	var body struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal([]byte(ev.EventJSON), &body)
	return body.D
}

// abandons asks, as the person at this computer, for the restore to be
// abandoned.
func abandons(t *testing.T, s *CoreServer, id string, req func(method, path, body string) *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, req("POST", "/api/recovery/sessions/"+id+"/abandon", ""))
	return w
}

// abandonsOnceItWaits is abandons by the person at this computer, of a
// restore whose status already says it waits: asked again while the work that
// brought it there is still finishing, which the route refuses as being
// activated.
func abandonsOnceItWaits(t *testing.T, s *CoreServer, id string) *httptest.ResponseRecorder {
	t.Helper()
	var w *httptest.ResponseRecorder
	for i := 0; i < 200; i++ {
		w = abandons(t, s, id, local)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "being activated") {
			return w
		}
		time.Sleep(50 * time.Millisecond)
	}
	return w
}

// A restore waiting for what will not come (here, its owner's signature on
// its recovery rotation) is stuck. Abandoned by the person at this computer,
// after a restart, it puts the machine back as it was: no identity, no
// events, its own seed, the backup settings it had, and no session. Asked
// from elsewhere it is refused; asked again it finds nothing.
func TestAStuckRestoreIsAbandonedAndTheMachineIsAsItWas(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachineKeepingThePool(t)
	configBefore, _ := restored.backupService().LoadConfig()
	id := recovery.SessionIDFor(aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored).aRestoreAwaitingItsOwner(t))
	if _, err := secureenclave.LoadRootSeed(restored.DataDir); err != nil {
		t.Fatal("the restore wrote no seed, so abandoning it proves nothing")
	}

	restartsItsRecoveryService(restored)
	if w := abandons(t, restored, id, remote); w.Code == http.StatusOK {
		t.Fatal("an unsigned request from elsewhere abandoned the restore")
	}
	// A machine the owner authorised acts for the owner, and still may not.
	ctlSeed := make([]byte, ed25519.SeedSize)
	ctlSeed[0] = 42
	ctlPub := ed25519.NewKeyFromSeed(ctlSeed).Public().(ed25519.PublicKey)
	ctl := iacrypto.NonTransferableAIDQB64(ctlPub)
	if _, err := restored.controllers().Grant(ControllerGrant{ControllerAID: ctl, PublicKey: iacrypto.VerkeyQB64(ctlPub),
		Label: "a laptop", Grade: GradeEnrolled}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	restored.buildRouter().ServeHTTP(w, asThatMachine(t, ctl, "POST", "/api/recovery/sessions/"+id+"/abandon", "",
		ctlSeed, "", time.Time{}))
	if w.Code == http.StatusOK {
		t.Fatal("a controller abandoned the restore")
	}
	aid := machine.thisIdentityAgentsIdentifier()
	if kel, err := restored.KeriDriver.GetKel(aid); err != nil || kel == nil {
		t.Fatalf("the engine does not hold the restored log, so forgetting it proves nothing: %v", err)
	}
	if w := abandonsOnceItWaits(t, restored, id); w.Code != http.StatusOK {
		t.Fatalf("the person at this computer could not abandon the restore: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
	if _, err := restored.KeriDriver.GetKel(aid); err == nil {
		t.Fatal("the engine still serves the abandoned identity's key log")
	}
	if events, _ := restored.DataStore.GetEvents(machine.thisIdentityAgentsIdentifier()); len(events) != 0 {
		t.Fatalf("%d events left", len(events))
	}
	configAfter, _ := restored.backupService().LoadConfig()
	if a, b := fmt.Sprint(configBefore), fmt.Sprint(configAfter); a != b {
		t.Fatalf("the backup settings were not put back:\n%s\n%s", a, b)
	}
	// The machine's own seed is back, recorded as its own, as it was.
	if raw, err := os.ReadFile(filepath.Join(restored.DataDir, "secureenclave", "root_seed.origin")); err != nil ||
		string(raw) != secureenclave.SeedIsDeviceLocal {
		t.Fatalf("the seed's origin record after the put-back is %q (%v)", raw, err)
	}
	w = httptest.NewRecorder()
	restored.buildRouter().ServeHTTP(w, local("GET", "/api/recovery/sessions", ""))
	if strings.Contains(w.Body.String(), id) {
		t.Fatalf("the session was left: %s", w.Body)
	}
	if w := abandons(t, restored, id, local); w.Code != http.StatusNotFound {
		t.Fatalf("abandoning again: %d %s", w.Code, w.Body)
	}
}

// A machine that holds an identity is never restored over: its root seed
// makes that identity's keys, and a restore replaces a machine's seed only
// while it holds no identity (ADR-029 Amendment 10, decision 2, act 3). It is refused at the start, by its
// code, with nothing written, and the machine is the identity it was. Whoever
// set it up cannot even tell it to expect the restore.
func TestARestoreOntoAMachineThatHoldsAnIdentityIsRefusedAtTheStart(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachineKeepingThePool(t)
	held := foundedHere(t, restored)
	own, _ := secureenclave.LoadRootSeed(restored.DataDir)

	w := aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored)
	if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusConflict {
		t.Fatalf("a machine that holds an identity was told to expect a restore: %d", code)
	}
	if id, _ := restored.DataStore.GetIdentity(); id == nil || id.AID != held {
		t.Fatalf("the machine now holds %+v, not %s", id, held)
	}
	if after, _ := secureenclave.LoadRootSeed(restored.DataDir); !bytes.Equal(after, own) {
		t.Fatal("the machine's root seed was replaced")
	}
	if restored.aRestoreSetSomethingAside() {
		t.Fatal("what the machine's seed made was set aside")
	}
	if err := restored.keyCanSign(); err != nil {
		t.Fatalf("the machine can no longer sign as its identity: %v", err)
	}
}

// A restore that finished is not there to abandon.
func TestAFinishedRestoreCannotBeAbandoned(t *testing.T) {
	machine, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	archive := aScheduledArchive(t, machine, ownerSeed)
	restored := aFreshMachineKeepingThePool(t)
	id := recovery.SessionIDFor(aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored).restoredByItsOwner(t))
	if w := abandons(t, restored, id, local); w.Code != http.StatusNotFound {
		t.Fatalf("a finished restore was abandoned: %d %s", w.Code, w.Body)
	}
	if _, err := restored.identitySigningSeed(); err != nil {
		t.Fatalf("the finished restore was touched: %v", err)
	}
}
