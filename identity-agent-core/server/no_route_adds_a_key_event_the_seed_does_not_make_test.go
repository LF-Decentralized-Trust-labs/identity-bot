package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/foundingproof"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// ADR-029 Amendment 10, decision 4, by every route that reaches the identity's key log or its record:
// on a person's device no route adds an establishment event the stored seed
// does not make, and none moves the record to a key the log does not name.
// The rule is held where events are saved (the store), so each test here is
// of a different route to it.

// aFoundedPhone is a started person's device, handed its seed and founded
// with the words' key.
func aFoundedPhone(t *testing.T) (*CoreServer, string) {
	t.Helper()
	phone := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	return phone, foundsWithTheWordsKey(t, phone)
}

// theLogIsOneFounding fails unless aid's stored log is its founding alone,
// its record is at the founding's key, the engine agrees, and the device
// still signs as the identity.
func theLogIsOneFounding(t *testing.T, s *CoreServer, aid, what string) {
	t.Helper()
	events, _ := s.DataStore.GetEvents(aid)
	own, _ := s.DataStore.GetIdentity()
	if len(events) != 1 || own == nil || own.KeyGeneration != 0 || own.PublicKey != verkeyOf(theWordsKey(t, 0)) {
		t.Fatalf("%s: the log holds %d events and the record is %+v", what, len(events), own)
	}
	if kel, err := s.KeriDriver.GetKel(aid); err != nil || kel == nil || len(kel.KEL) != 1 {
		t.Fatalf("%s: the engine does not hold the founding alone (%v)", what, err)
	}
	if err := s.keyCanSign(); err != nil {
		t.Fatalf("%s: the device cannot sign as its identity: %v", what, err)
	}
}

func anotherSeedsKey(t *testing.T, g int) []byte {
	t.Helper()
	k, err := backup.DerivePairwiseSeed(bytes.Repeat([]byte{0x33}, 64), 0, g)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The route that has the core build and sign a rotation by name is held to
// the seed: asked to commit the identity to another seed's key, it refuses by
// the code, and nothing is added to the log, the record or the engine. Asked
// for the rotation the seed makes, it rotates.
func TestTheDirectRotationRouteAddsNoRotationTheSeedDoesNotMake(t *testing.T) {
	phone, aid := aFoundedPhone(t)
	for what, keys := range map[string][2][]byte{
		"committing to another seed's key": {theWordsKey(t, 1), anotherSeedsKey(t, 2)},
		"revealing another seed's key":     {anotherSeedsKey(t, 1), theWordsKey(t, 2)},
	} {
		code, out := call(t, phone, phone.handleRotation, "/api/rotation", map[string]any{
			"name": aid, "new_public_key": verkeyOf(keys[0]), "new_next_public_key": verkeyOf(keys[1])})
		if code != http.StatusConflict || out["code"] != foundingproof.Code {
			t.Fatalf("a direct rotation %s: %d %v", what, code, out)
		}
		theLogIsOneFounding(t, phone, aid, what)
	}
	code, out := call(t, phone, phone.handleRotation, "/api/rotation", map[string]any{
		"name": aid, "new_public_key": verkeyOf(theWordsKey(t, 1)), "new_next_public_key": verkeyOf(theWordsKey(t, 2))})
	if code != http.StatusOK {
		t.Fatalf("the rotation the seed makes: %d %v", code, out)
	}
	if own, _ := phone.DataStore.GetIdentity(); own.KeyGeneration != 1 || own.PublicKey != verkeyOf(theWordsKey(t, 1)) {
		t.Fatalf("after its rotation the record is %+v", own)
	}
}

// The recovery rotation route, asked to have the core build the rotation, is
// held to the seed the same way.
func TestTheRecoveryRotationRouteAddsNoRotationTheSeedDoesNotMake(t *testing.T) {
	phone, aid := aFoundedPhone(t)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")
	// A recovery session, which the route asks for: started on this device
	// with its own backup.
	router := phone.buildRouter()
	body, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)

	rot, _ := json.Marshal(map[string]any{"name": aid, "new_public_key": verkeyOf(theWordsKey(t, 1)),
		"new_next_public_key": verkeyOf(anotherSeedsKey(t, 2))})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/rotation", string(rot)))
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != foundingproof.Code {
		t.Fatalf("a recovery rotation committing to another seed's key: %d %s", w.Code, w.Body)
	}
	theLogIsOneFounding(t, phone, aid, "a refused recovery rotation")
}

// A rotation the seed does not make cannot be put into the log by the route
// that stores an event as given, whatever type the request says it is, and
// so cannot be committed afterwards as an event "already held".
func TestARotationTheSeedDoesNotMakeCannotBeStoredAndThenCommitted(t *testing.T) {
	phone, aid := aFoundedPhone(t)
	k1 := theWordsKey(t, 1)
	code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"aid": aid, "t": "rot", "k": []string{verkeyOf(k1)}, "kt": "1",
		"n": []string{digestOfSeed(t, anotherSeedsKey(t, 2))}, "nt": "1",
		"after": map[string]string{"s": "0", "d": aid}})
	if code != http.StatusOK {
		t.Fatalf("prepare: %d %v", code, out)
	}
	rot := preparedBytes(t, out)
	sig := appSign(t, k1, rot, true)

	for _, says := range []string{"rot", "ixn"} {
		code, out := call(t, phone, phone.handleStoreEvent, "/api/store/event", map[string]any{
			"aid": aid, "sequence_number": 1, "event_type": says, "event_json": string(rot),
			"public_key": verkeyOf(k1), "raw_bytes_b64": base64.StdEncoding.EncodeToString(rot),
			"cesr_signature": sig, "signatures": []string{sig}})
		if code != http.StatusConflict || out["code"] != foundingproof.Code {
			t.Fatalf("a rotation the seed does not make, stored as %q: %d %v", says, code, out)
		}
		theLogIsOneFounding(t, phone, aid, "a refused stored event")
	}
	code, out = call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(rot), "sigs": []string{sig}})
	if code != http.StatusConflict || out["code"] != foundingproof.Code {
		t.Fatalf("the same rotation committed after it was refused storage: %d %v", code, out)
	}
	theLogIsOneFounding(t, phone, aid, "a refused commit")
}

// A restore onto a device that already holds the identity does not move its
// record to a key the archive names and the identity's log does not: the
// archive's own account of the identity is not believed. Here the archive is
// the device's own backup with its record of the identity altered to name
// another key, at another generation, as handed to owners.
func TestARestoreInPlaceDoesNotMoveTheRecordToAKeyTheArchiveNames(t *testing.T) {
	phone, aid := aFoundedPhone(t)
	genuine, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")
	bundle, _, err := backup.OpenArchive(genuine, backup.OpenRequest{Mnemonic: sealTestMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	var named map[string]any
	if err := json.Unmarshal(bundle.Sections["identity_state"], &named); err != nil || named["aid"] != aid {
		t.Fatalf("the backup's record of the identity: %v (%v)", named, err)
	}
	theirs := verkeyOf(anotherSeedsKey(t, 5))
	named["public_key"], named["key_generation"], named["handed_over"] = theirs, 5, true
	altered, _ := json.Marshal(named)
	bundle.Sections["identity_state"] = altered
	for i := range bundle.Ordered {
		if bundle.Ordered[i].Name == "identity_state" {
			bundle.Ordered[i].Data = altered
		}
	}
	// The database the archive carries says the same of the identity.
	bundle.Sections["sqlite_identity_db"] = aDatabaseWhoseIdentityRecordNames(t, bundle.Sections["sqlite_identity_db"], theirs)
	for i := range bundle.Ordered {
		if bundle.Ordered[i].Name == "sqlite_identity_db" {
			bundle.Ordered[i].Data = bundle.Sections["sqlite_identity_db"]
		}
	}
	forged := anArchiveBuiltHere(t, backup.ExportRequest{Mnemonic: sealTestMnemonic, Bundle: bundle})

	w := restoreThrough(t, phone, forged, sealTestMnemonic, nil)
	own, _ := phone.DataStore.GetIdentity()
	if own == nil || own.AID != aid || own.PublicKey == theirs || own.HandedOver || own.KeyGeneration == 5 {
		t.Fatalf("after the restore (%d %s) the record is %+v", w.Code, w.Body, own)
	}
	if err := phone.keyCanSign(); err != nil {
		t.Fatalf("after the restore the device cannot sign as its identity: %v", err)
	}
	if held, _ := secureenclave.LoadRootSeed(phone.DataDir); !bytes.Equal(held, thePhrasesSeed(t)) {
		t.Fatal("the seed changed")
	}
}

// A device that holds its person's recovery words and no seed is not given,
// by a recovery, a seed those words do not make: the recovery is refused when
// it starts, by the code the handover answers the same thing with, and no
// seed is stored.
func TestARecoveryStoresNoSeedTheHeldWordsDoNotMake(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, fresh, otherPhrase, false); w.Code != http.StatusCreated {
		t.Fatalf("the other words were not held: %d %s", w.Code, w.Body)
	}
	w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil)
	if w.Code == http.StatusOK || codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("a recovery of a seed the held words do not make: %d %s", w.Code, w.Body)
	}
	nothingWasMadeOn(t, fresh)
	sessions := httptest.NewRecorder()
	fresh.buildRouter().ServeHTTP(sessions, local("GET", "/api/recovery/sessions", ""))
	if !strings.Contains(sessions.Body.String(), `"sessions":[]`) {
		t.Fatalf("a recovery was begun: %s", sessions.Body)
	}
	if held, err := secureenclave.LoadRecoveryPhrase(fresh.DataDir); err != nil || string(held) != otherPhrase {
		t.Fatalf("the words held changed (%v)", err)
	}
}

// A machine that holds an identity is refused a restore by its owner's
// approval, whatever seed the archive carries: also where the archive is of
// another identity made from the very seed the machine holds, which the
// machine's seed would not have to give way for.
func TestAMachineThatHoldsAnIdentityIsRefusedARestoreOfAnotherFromTheSameSeed(t *testing.T) {
	source, m, owner, ownerSeed := anOwnedMachineAndItsOwner(t)
	archive := aScheduledArchive(t, source, ownerSeed)
	sourceSeed, _ := secureenclave.LoadRootSeed(source.DataDir)

	target := aFreshCoreOfKind(t, "machine")
	if err := seedwraptest.ThisMachinesOwnSeedIs(target.DataDir, sourceSeed); err != nil {
		t.Fatal(err)
	}
	held := foundedHere(t, target)
	if held == source.thisIdentityAgentsIdentifier() {
		t.Fatal("the two identities are one, so this is a restore in place")
	}

	w := aRestoreByApproval(t, source, m, owner, ownerSeed, archive, target)
	m.srv.Close() // the old machine is lost
	// Whoever set the machine up cannot even tell it to expect the restore.
	if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusConflict {
		t.Fatalf("a machine that holds an identity was told to expect a restore of another: %d", code)
	}
	if n := len(target.recoveryService().InProgress()); n != 0 {
		t.Fatalf("the refused restore left %d session(s)", n)
	}
	if id, _ := target.DataStore.GetIdentity(); id == nil || id.AID != held {
		t.Fatalf("the machine now holds %+v, not %s", id, held)
	}
	if target.aRestoreSetSomethingAside() {
		t.Fatal("something was set aside")
	}
}

// A restore that takes the witnessed log adds no rotation the seed does not
// make. A person founds on their device, naming a witness, and backs up. A
// rotation is then published to the witness that reveals the words' next key
// and commits the identity to another seed's key: validly signed, and what
// their own device refuses to add. A recovery onto a fresh device from the
// backup and the words reads that log from the witness. The rotation is not
// in the fresh device's key log, and its record names no key but the words'.
func TestARestoreThatTakesTheWitnessedLogAddsNoRotationTheSeedDoesNotMake(t *testing.T) {
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")

	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	k0, k1 := theWordsKey(t, 0), theWordsKey(t, 1)
	code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1",
		"b": []string{bob.witnessKey}, "bt": "1"})
	if code != http.StatusOK {
		t.Fatalf("prepare the founding: %d %v", code, out)
	}
	icp := preparedBytes(t, out)
	if code, out := call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}}); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	aid := phone.thisIdentityAgentsIdentifier()
	bob.willWitnessFor(t, aid)
	takesTheFounding(t, phone, bob)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	// The rotation away, which the phone itself refuses, goes to the witness.
	code, out, away := commitsARotation(t, phone, aid, 0, aid, k1, anotherSeedsKey(t, 2))
	if code != http.StatusConflict || out["code"] != foundingproof.Code || away == nil {
		t.Fatalf("the phone took the rotation away: %d %v", code, out)
	}
	if err := bob.takes(t, aid, away, appSign(t, k1, away, true)); err != nil {
		t.Fatalf("the witness would not take the rotation: %v", err)
	}

	fresh := aStartedDevice(t, rl)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil)
	events, _ := fresh.DataStore.GetEvents(aid)
	for _, ev := range events {
		if ev.EventType == "rot" {
			t.Fatalf("the rotation the seed does not make is in the fresh device's key log (%d events)", len(events))
		}
	}
	if id, _ := fresh.DataStore.GetIdentity(); id != nil && id.PublicKey != verkeyOf(k0) {
		t.Fatalf("the fresh device's record names %s, which is not the words' founding key", id.PublicKey)
	}
	if w.Code == http.StatusOK || codeOfTheAnswer(w) != foundingproof.Code {
		t.Fatalf("the recovery was not refused by the seed's code: %d %s", w.Code, w.Body)
	}
}

// A founding on a person's device names only the keys the seed makes: one
// that names the words' key and another key beside it, any one of which
// signs, is refused by the code, and nothing is recorded or backed up.
// Whoever held the other key could otherwise rotate the identity at its
// witnesses alone.
func TestAFoundingThatNamesAnotherKeyBesideTheSeedsIsRefused(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	k0, k1 := theWordsKey(t, 0), theWordsKey(t, 1)
	o0, o1 := anotherSeedsKey(t, 0), anotherSeedsKey(t, 1)
	code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0), verkeyOf(o0)}, "kt": "1",
		"n": []string{digestOfSeed(t, k1), digestOfSeed(t, o1)}, "nt": "1"})
	if code != http.StatusOK {
		t.Fatalf("prepare: %d %v", code, out)
	}
	icp := preparedBytes(t, out)
	code, out = call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}})
	if code != http.StatusConflict || out["code"] != foundingproof.Code {
		t.Fatalf("a founding naming another key beside the seed's: %d %v", code, out)
	}
	if own, _ := phone.DataStore.GetIdentity(); own != nil {
		t.Fatalf("it was recorded: %+v", own)
	}
	if w := theCopyAskedFor(t, phone, "kept.iab"); w.Code == http.StatusOK {
		t.Fatalf("a backup was written of it: %s", w.Body)
	}
}
