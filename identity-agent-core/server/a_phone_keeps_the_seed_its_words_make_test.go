package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// The order a phone does things in: its Identity Agent is started with its
// relays named, at the first launch, and only later does onboarding hand it
// the seed the recovery words produce. The root seed of a person's device is
// the one their recovery words make, or the device has no identity (ADR-029
// Amendment 10, decisions 2 and 3).

// aStartedDevice is a new Identity Agent as a front end on a phone starts it:
// built by New as a person's device, on a store opened as a running one opens
// it, with a private relay named, and started. It has made nothing: no root
// seed, no relay enrolment, no key. Its relay waits for an identity.
func aStartedDevice(t *testing.T, rl *relaytest.Relay) *CoreServer {
	t.Helper()
	s := aStartedCore(t, rl, devicekind.PersonsDevice)
	s.waitUntilTheRelayWaits(t)
	nothingWasMadeOn(t, s)
	return s
}

// aStartedMachine is a new Identity Agent as a machine that waits to be owned
// starts: built by New as a machine, with a private relay named, and started.
// It has made its own root seed and enrolled with the relay before it returns.
func aStartedMachine(t *testing.T, rl *relaytest.Relay) *CoreServer {
	t.Helper()
	s := aStartedCore(t, rl, devicekind.Machine)
	s.waitForRelay(t)
	if !secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
		t.Fatal("a machine that waits to be owned started and has not made a root seed of its own")
	}
	return s
}

func aStartedCore(t *testing.T, rl *relaytest.Relay, kind devicekind.Kind) *CoreServer {
	t.Helper()
	t.Setenv("RELAY_BASE_URL", rl.URL())
	t.Setenv("PUBLIC_RELAY_BASE_URL", "")
	s, err := New(Config{DataDir: t.TempDir(), Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: kind})
	if err != nil {
		t.Skipf("a core could not be started: %v", err)
	}
	s.relayTLS, s.relayClient = rl.TLS(), rl.Client()
	t.Cleanup(s.Stop)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	return s
}

// waitUntilTheRelayWaits returns once s's relay start has found it must wait:
// there is no enrolment to make yet.
func (s *CoreServer) waitUntilTheRelayWaits(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		rm, failed := s.RelayManager, s.relayFailure
		s.mu.Unlock()
		if rm != nil {
			t.Fatal("a relay came up on a device that holds no identity")
		}
		if failed != nil && failed.code == "waiting" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay neither came up nor waited: %+v", failed)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// nothingWasMadeOn fails if s holds a root seed, a relay enrolment, a minted
// identifier or an allocated key index: anything a seed makes.
func nothingWasMadeOn(t *testing.T, s *CoreServer) {
	t.Helper()
	if secureenclave.ARootSeedIsStored(s.DataDir) {
		t.Fatal("a root seed is stored on a device nobody gave one to")
	}
	for _, kind := range []relayKind{privateRelay, publicRelay} {
		if _, found, _ := loadRelayEnrollment(s.DataDir, kind.record); found {
			t.Fatalf("a %s relay enrolment was made before any identity", kind.mode)
		}
	}
	if minted, err := s.readMintedPairwise(); err != nil || len(minted) != 0 {
		t.Fatalf("identifiers were minted before any identity: %v (%v)", minted, err)
	}
	pools, err := s.DataStore.(*store.SQLiteStore).RelationshipIndexesAllocated()
	if err != nil {
		t.Fatal(err)
	}
	for pool, n := range pools {
		if n != 0 {
			t.Fatalf("%d key index(es) were allocated in the %q pool before any identity", n, pool)
		}
	}
	for _, left := range []string{"witness_signing.json", pairingOfferFileName, "messaging_keys.json"} {
		if _, err := os.Stat(filepath.Join(s.DataDir, left)); err == nil {
			t.Fatalf("%s was written before any identity", left)
		}
	}
}

// What a front end asks its core before it hands the seed over, on a first
// launch and on the recovery screen. None of it makes anything.
func asksWhatAFrontEndAsksBeforeTheHandoff(t *testing.T, s *CoreServer) {
	t.Helper()
	rt := s.buildRouter()
	for _, c := range [][2]string{
		{"GET", "/api/health"}, {"GET", "/api/local-owner/proof?nonce=0123456789abcdef0123"},
		{"DELETE", "/api/controller/front-end-for"}, {"POST", "/api/measurement-list"},
		{"GET", "/api/identity"}, {"GET", "/api/security/enclave"},
		{"GET", "/api/recovery/sessions"}, {"GET", "/api/backup/status"}, {"GET", "/api/keystore/root-seed"},
	} {
		body := ""
		if c[0] == "POST" {
			body = `{}`
		}
		rt.ServeHTTP(httptest.NewRecorder(), local(c[0], c[1], body))
	}
}

// handsOver gives s the seed the test phrase produces, through the route a
// front end uses, and returns the answer.
func handsOver(t *testing.T, s *CoreServer) *httptest.ResponseRecorder {
	t.Helper()
	return handsOverTheSeed(t, s, thePhrasesSeed(t))
}

func handsOverTheSeed(t *testing.T, s *CoreServer, seed []byte) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(seed)+`"}`))
	return w
}

func thePhrasesSeed(t *testing.T) []byte {
	t.Helper()
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// codeOfTheAnswer is the stable code an answer carries, or empty.
func codeOfTheAnswer(w *httptest.ResponseRecorder) string {
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Code
}

// commitsAFoundingSignedWith prepares a founding of the identity the keys
// seed derives, signs it with them as a front end that holds the recovery
// words does, and commits it. It returns the commit's status and answer.
func commitsAFoundingSignedWith(t *testing.T, s *CoreServer, seed []byte) (int, map[string]any) {
	t.Helper()
	k0, err := backup.DerivePairwiseSeed(seed, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := backup.DerivePairwiseSeed(seed, 0, 1)
	code, out := call(t, s, s.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1"})
	if code != http.StatusOK {
		return code, out
	}
	icp := preparedBytes(t, out)
	return call(t, s, s.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}})
}

// foundsWithTheWordsKey founds s's identity as a front end that holds the
// recovery words does: the founding is prepared by the core, signed with the
// key the words derive, and committed.
func foundsWithTheWordsKey(t *testing.T, s *CoreServer) string {
	t.Helper()
	if code, out := commitsAFoundingSignedWith(t, s, thePhrasesSeed(t)); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	own, _ := s.DataStore.GetIdentity()
	if own == nil || own.AID == "" {
		t.Fatal("no identity was founded")
	}
	return own.AID
}

// theCopyAskedFor asks s for a backup by name only, as a front end does for
// the copy it keeps on the device, and returns the route's answer.
func theCopyAskedFor(t *testing.T, s *CoreServer, name string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"`+name+`"}`))
	return w
}

// theCopyKeptOnTheDevice is theCopyAskedFor that must succeed, with the
// archive written.
func theCopyKeptOnTheDevice(t *testing.T, s *CoreServer, name string) ([]byte, map[string]any) {
	t.Helper()
	w := theCopyAskedFor(t, s, name)
	if w.Code != http.StatusOK {
		t.Fatalf("the copy kept on the device: %d %s", w.Code, w.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out["path"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return raw, out
}

// backupStatusAtTheDevice is the backup status as the front end beside the
// core reads it, through the route.
func backupStatusAtTheDevice(t *testing.T, s *CoreServer) backup.StatusResponse {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("GET", "/api/backup/status", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("backup status: %d %s", w.Code, w.Body)
	}
	var st backup.StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func aPhonesWorld(t *testing.T) *relaytest.Relay {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	aMachineThatMayFound(t)
	rl := relaytest.New(relayproto.ModePrivate)
	t.Cleanup(rl.Close)
	return rl
}

// holdsTheWordsSeed fails unless s's stored root seed is the one the test
// phrase produces, recorded as from a phrase and not as a machine's own.
func holdsTheWordsSeed(t *testing.T, s *CoreServer) {
	t.Helper()
	held, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil || !bytes.Equal(held, thePhrasesSeed(t)) {
		t.Fatalf("the device's root seed is not the one its words produce (%v)", err)
	}
	if !secureenclave.SeedCameFromAPhrase(s.DataDir) || secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
		t.Fatal("the device's seed is not recorded as the one its words produce")
	}
}

// enrolsFromTheWordsSeed fails unless s's relay comes up on an enrolment the
// words' seed made.
func enrolsFromTheWordsSeed(t *testing.T, s *CoreServer) {
	t.Helper()
	s.waitForRelay(t)
	rec, found, err := loadRelayEnrollment(s.DataDir, privateRelay.record)
	if err != nil || !found {
		t.Fatalf("the device enrolled and recorded no enrolment (%v)", err)
	}
	if _, err := s.reuseRelayEnrolment(thePhrasesSeed(t), rec); err != nil {
		t.Fatalf("the enrolment is not made from the seed the words produce: %v", err)
	}
}

// A person founds their identity on a phone whose core had already started,
// keeps a copy of its backup, and recovers it on two fresh devices, each
// started as the phone was, with only their words and that file. A recovered
// device's own next backup recovers again on a further one.
//
// ADR-029 Amendment 10, decisions 2, 3 and 6: the phone's core makes no seed
// of its own at start, so the backup is locked under the key the words make.
func TestAPhoneFoundedAfterItsCoreStartedRecoversFromItsWordsAndItsBackup(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)

	// What a front end asks before it hands the seed over makes nothing.
	asksWhatAFrontEndAsksBeforeTheHandoff(t, phone)
	nothingWasMadeOn(t, phone)

	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed the recovery words produce was not taken: %d %s", w.Code, w.Body)
	}
	holdsTheWordsSeed(t, phone)
	// The seed alone starts no relay: the device still holds no identity.
	phone.waitUntilTheRelayWaits(t)
	if _, found, _ := loadRelayEnrollment(phone.DataDir, privateRelay.record); found {
		t.Fatal("the phone enrolled at its relay before it held an identity")
	}

	aid := foundsWithTheWordsKey(t, phone)
	// The core enrols once the identity is recorded, with nothing asked of it.
	enrolsFromTheWordsSeed(t, phone)

	first, _ := theCopyKeptOnTheDevice(t, phone, "kept-first.iab")
	arch, err := backup.DecodeArchive(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.ReadSigned(first); err != nil || arch.Manifest.IdentityAID != aid {
		t.Fatalf("the phone's copy is not signed by its identity %s: it names %q (%v)", aid, arch.Manifest.IdentityAID, err)
	}
	if st := backupStatusAtTheDevice(t, phone); st.NotBackedUp != nil || st.OwnersCheck != nil {
		t.Fatalf("status says of the phone's backups: not backed up %+v, owners' check %+v", st.NotBackedUp, st.OwnersCheck)
	}
	// With nothing but what a fresh device would have: the words.
	if _, _, err := backup.OpenArchive(first, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("the words do not open the phone's backup: %v", err)
	}

	// Two fresh devices, started as the phone was, given only the words and
	// the file.
	recoversOnto := func(what string, archive []byte) *CoreServer {
		t.Helper()
		fresh := aStartedDevice(t, rl)
		asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
		if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code != http.StatusOK {
			t.Fatalf("%s: the identity was not recovered: %d %s", what, w.Code, w.Body)
		}
		if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != aid {
			t.Fatalf("%s holds %+v, not the identity %s", what, id, aid)
		}
		holdsTheWordsSeed(t, fresh)
		if err := fresh.keyCanSign(); err != nil {
			t.Fatalf("%s cannot sign as the identity it recovered: %v", what, err)
		}
		// Live, it enrols at its relay.
		fresh.waitForRelay(t)
		return fresh
	}
	tablet := recoversOnto("a fresh device", first)
	recoversOnto("a second fresh device, from the same file", first)

	// And a recovered device's own next copy recovers on a third.
	second, _ := theCopyKeptOnTheDevice(t, tablet, "kept-second.iab")
	recoversOnto("a third device, from the recovered device's own backup", second)
}

// A person's device that holds a root seed its person's words do not make, and
// no identity, refuses the seed its person's words produce, by a stable code,
// and after its data is reset it founds correctly. Nothing is replaced.
func TestADeviceHoldingAnotherSeedRefusesItsPersonsAndFoundsAfterAReset(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	left := bytes.Repeat([]byte{0x5a}, 64)
	if _, err := secureenclave.StoreIdentityRootSeed(phone.DataDir, left); err != nil {
		t.Fatal(err)
	}
	w := handsOver(t, phone)
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeADifferentSeedIsEstablished {
		t.Fatalf("a different seed was not refused by its code: %d %s", w.Code, w.Body)
	}
	if got, _ := secureenclave.LoadRootSeed(phone.DataDir); !bytes.Equal(got, left) {
		t.Fatal("the seed stored was replaced")
	}
	// A founding signed with the words' key is refused too, and saves nothing.
	if code, out := commitsAFoundingSignedWith(t, phone, thePhrasesSeed(t)); code != http.StatusConflict ||
		out["code"] != foundingproof.Code {
		t.Fatalf("a founding whose key this device's seed does not make: %d %v", code, out)
	}
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused founding recorded %+v", id)
	}

	// Reset: a new data directory. It founds.
	reset := aStartedDevice(t, rl)
	if w := handsOver(t, reset); w.Code != http.StatusCreated {
		t.Fatalf("after a reset the seed was not taken: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, reset)
}

// A person's own seed, once stored, is never replaced by another, and the
// same seed handed again changes nothing (ADR-029 Amendment 10, decision 2).
func TestAPersonsSeedIsNotReplacedByAnother(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	if w := handsOver(t, phone); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "unchanged") {
		t.Fatalf("the same seed again: %d %s", w.Code, w.Body)
	}
	w := handsOverTheSeed(t, phone, bytes.Repeat([]byte{7}, 64))
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != codeADifferentSeedIsEstablished ||
		!strings.Contains(w.Body.String(), "a different root seed is already established") {
		t.Fatalf("a second seed was not refused: %d %s", w.Code, w.Body)
	}
	holdsTheWordsSeed(t, phone)
}

// The same seed handed again to a founded Identity Agent, as a front end does
// when it finishes an interrupted founding, is answered while a backup is
// running: it does not wait for the lock a backup holds for as long as it runs.
func TestTheSameSeedHandedAgainDoesNotWaitForABackup(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	backup.FoundingGate.RLock()
	defer backup.FoundingGate.RUnlock()
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- handsOver(t, person) }()
	select {
	case w := <-answered:
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "unchanged") {
			t.Fatalf("the same seed again: %d %s", w.Code, w.Body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the same seed handed again waited for a backup to finish")
	}
}

// A person recovers from their words and their witnesses alone, on a device
// whose core had started: the front end hands the seed over, then gives the
// core the identity's log as signed. The device holds the seed the words
// produce, and a backup it then writes is opened by the words. Without the
// seed handed over first, the log is refused and nothing is installed.
func TestAnIdentityRestoredFromItsLogOnAStartedDeviceKeepsTheSeedItsWordsMake(t *testing.T) {
	rl := aPhonesWorld(t)

	// The identity, founded on another device with the words' key.
	first := aStartedDevice(t, rl)
	if w := handsOver(t, first); w.Code != http.StatusCreated {
		t.Fatalf("handoff on the first device: %d %s", w.Code, w.Body)
	}
	aid := foundsWithTheWordsKey(t, first)
	events, err := first.DataStore.GetEvents(aid)
	if err != nil || len(events) != 1 {
		t.Fatalf("the founded identity's log: %v (%v)", events, err)
	}
	theLog := map[string]any{"aid": aid, "events": []map[string]any{
		{"raw_b64": events[0].RawBytesB64, "sigs": events[0].ControllerSignatures()}}}

	// The new device: started, and given the log before the seed. Refused.
	fresh := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
	if code, out := call(t, fresh, fresh.handleRestoreIdentity, "/api/identity/restore", theLog); code != http.StatusConflict ||
		out["code"] != foundingproof.Code {
		t.Fatalf("a log installed on a device that holds no seed: %d %v", code, out)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused log left %+v", id)
	}
	if evs, _ := fresh.DataStore.GetEvents(aid); len(evs) != 0 {
		t.Fatal("a refused log left its events")
	}
	// Nor with another phrase's seed.
	other := aStartedDevice(t, rl)
	if w := handsOverTheSeed(t, other, bytes.Repeat([]byte{3}, 64)); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	if code, out := call(t, other, other.handleRestoreIdentity, "/api/identity/restore", theLog); code != http.StatusConflict ||
		out["code"] != foundingproof.Code {
		t.Fatalf("a log installed over another phrase's seed: %d %v", code, out)
	}

	// Handed the seed, then given the log.
	if w := handsOver(t, fresh); w.Code != http.StatusCreated {
		t.Fatalf("the seed the recovery words produce was not taken: %d %s", w.Code, w.Body)
	}
	if code, out := call(t, fresh, fresh.handleRestoreIdentity, "/api/identity/restore", theLog); code != http.StatusCreated {
		t.Fatalf("installing the identity's log: %d %v", code, out)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the device holds %+v, not %s", id, aid)
	}
	holdsTheWordsSeed(t, fresh)
	enrolsFromTheWordsSeed(t, fresh)

	raw, _ := theCopyKeptOnTheDevice(t, fresh, "kept-after-the-log.iab")
	if st := backupStatusAtTheDevice(t, fresh); st.NotBackedUp != nil {
		t.Fatalf("status says this device is not backed up: %+v", st.NotBackedUp)
	}
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.ReadSigned(raw); err != nil || arch.Manifest.IdentityAID != aid {
		t.Fatalf("the backup is not signed by its identity %s: it names %q (%v)", aid, arch.Manifest.IdentityAID, err)
	}
	third := aStartedDevice(t, rl)
	if w := restoreThrough(t, third, raw, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("that backup was not recovered with the words: %d %s", w.Code, w.Body)
	}
}
