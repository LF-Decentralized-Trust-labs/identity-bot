package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"

	"identity-agent-core/backup"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// The order a phone does things in, which nothing here followed before: its
// Identity Agent is started with its relays named, at the first launch, and
// only later does onboarding hand it the seed the recovery words produce.

// aStartedDevice is a new Identity Agent as a front end on a phone starts it:
// built by New, on a store opened as a running one opens it, with a private
// relay named, and started. It has enrolled with the relay before it returns,
// so it has made a root seed of its own.
func aStartedDevice(t *testing.T, rl *relaytest.Relay) *CoreServer {
	t.Helper()
	t.Setenv("RELAY_BASE_URL", rl.URL())
	t.Setenv("PUBLIC_RELAY_BASE_URL", "")
	s, err := New(Config{DataDir: t.TempDir(), Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret})
	if err != nil {
		t.Skipf("a core could not be started: %v", err)
	}
	s.relayTLS, s.relayClient = rl.TLS(), rl.Client()
	t.Cleanup(s.Stop)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	s.waitForRelay(t)
	if !secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
		t.Fatal("a started device with a relay named has not made a seed of its own, " +
			"so this is not the order a phone goes through")
	}
	return s
}

// handsOver gives s the seed the test phrase produces, through the route a
// front end uses, and returns the answer.
func handsOver(t *testing.T, s *CoreServer) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(thePhrasesSeed(t))+`"}`))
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

// foundsWithTheWordsKey founds s's identity as a front end that holds the
// recovery words does: the founding is prepared by the core, signed with the
// key the words derive, and committed.
func foundsWithTheWordsKey(t *testing.T, s *CoreServer) string {
	t.Helper()
	k0, err := backup.DerivePairwiseSeed(thePhrasesSeed(t), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := backup.DerivePairwiseSeed(thePhrasesSeed(t), 0, 1)
	_, out := call(t, s, s.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1"})
	icp := preparedBytes(t, out)
	if code, out := call(t, s, s.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}}); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	own, _ := s.DataStore.GetIdentity()
	if own == nil || own.AID == "" {
		t.Fatal("no identity was founded")
	}
	return own.AID
}

// theCopyKeptOnTheDevice asks s for a backup by name only, as a front end
// does for the copy it keeps on the device, and returns the archive and the
// route's answer.
func theCopyKeptOnTheDevice(t *testing.T, s *CoreServer, name string) ([]byte, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"`+name+`"}`))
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

// A person founds their identity on a phone, keeps a copy of its backup, and
// recovers it on a fresh device with only their words and that file. The
// recovered device's own next backup recovers again on a third.
func TestAPhoneFoundedAfterItsCoreStartedRecoversFromItsWordsAndItsBackup(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	enrolledAs, _, _ := loadRelayEnrollment(phone.DataDir, privateRelay.record)

	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed the recovery words produce was not taken: %d %s", w.Code, w.Body)
	}
	held, err := secureenclave.LoadRootSeed(phone.DataDir)
	if err != nil || !bytes.Equal(held, thePhrasesSeed(t)) {
		t.Fatalf("the phone's root seed is not the one its words produce (%v)", err)
	}
	if !secureenclave.SeedCameFromAPhrase(phone.DataDir) || secureenclave.ThisMachinesOwnSeedIsStored(phone.DataDir) {
		t.Fatal("the phone's seed is not recorded as the one its words produce")
	}

	// What was made from the seed given up is gone, and made again.
	if _, published := phone.getPairwiseKey(enrolledAs.AID); published {
		t.Fatal("the enrolment identifier made from the seed given up is still published")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, found, _ := loadRelayEnrollment(phone.DataDir, privateRelay.record)
		phone.mu.Lock()
		rm := phone.RelayManager
		phone.mu.Unlock()
		if found && rec.AID != enrolledAs.AID && rm != nil && rm.URL() != "" && rm.Config().EnrollmentAID == rec.AID {
			if _, err := phone.reuseRelayEnrolment(held, rec); err != nil {
				t.Fatalf("the new enrolment is not made from the new seed: %v", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the phone did not enrol with its relay again from its new seed")
		}
		time.Sleep(20 * time.Millisecond)
	}

	aid := foundsWithTheWordsKey(t, phone)
	first, answer := theCopyKeptOnTheDevice(t, phone, "kept-first.iab")
	if _, said := answer["opens_only_on_this_device"]; said {
		t.Fatal("the phone's copy is said to open only on the phone")
	}
	arch, err := backup.DecodeArchive(first)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != backup.WrittenBySeed {
		t.Fatalf("the phone's copy is marked %q, not from the words", arch.Manifest.WrittenBy)
	}
	if st := backupStatusAtTheDevice(t, phone); st.OpensOnlyOnThisDevice != nil {
		t.Fatalf("status says the phone's backups open only on the phone: %+v", st.OpensOnlyOnThisDevice)
	}

	// A fresh device, started as the phone was, given only the words and the file.
	tablet := aStartedDevice(t, rl)
	if w := restoreThrough(t, tablet, first, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the identity was not recovered on a fresh device: %d %s", w.Code, w.Body)
	}
	if id, _ := tablet.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the fresh device holds %+v, not the identity %s", id, aid)
	}
	if got, err := secureenclave.LoadRootSeed(tablet.DataDir); err != nil || !bytes.Equal(got, thePhrasesSeed(t)) ||
		!secureenclave.SeedCameFromAPhrase(tablet.DataDir) {
		t.Fatalf("the recovered device's root seed is not the one the words produce (%v)", err)
	}

	// And the recovered device's own next copy recovers on a third.
	second, _ := theCopyKeptOnTheDevice(t, tablet, "kept-second.iab")
	third := aStartedDevice(t, rl)
	if w := restoreThrough(t, third, second, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the recovered device's own backup was not recovered: %d %s", w.Code, w.Body)
	}
	if id, _ := third.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the third device holds %+v, not the identity %s", id, aid)
	}
}

const aDifferentSeedIsEstablished = "a different root seed is already established on this agent — " +
	"recover with the original seed phrase, or reset the agent's data directory to start over"

func refusedAsADifferentSeed(t *testing.T, s *CoreServer, w *httptest.ResponseRecorder, before []byte) {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusConflict || out.Error != aDifferentSeedIsEstablished {
		t.Fatalf("the seed was not refused as it always was: %d %s", w.Code, w.Body)
	}
	after, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("a refused seed changed the one stored (%v)", err)
	}
	if secureenclave.SeedCameFromAPhrase(s.DataDir) {
		t.Fatal("a refused seed left the stored one recorded as from a phrase")
	}
}

// An Identity Agent that founded its identity from the seed it made for
// itself keeps that seed: a person's seed handed to it is refused, 409, in the
// words it always was.
func TestAPersonsSeedIsRefusedOnceAnIdentityIsFoundedFromTheMachinesOwn(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	s := aCoreThatHoldsItsKey(t)
	own, err := ensureRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	foundedHere(t, s)
	refusedAsADifferentSeed(t, s, handsOver(t, s), own)
}

// Nor does it give way once anything else was made from it: a pairwise
// identifier somebody may have been given, with no identity founded yet.
func TestAPersonsSeedIsRefusedOnceAnIdentifierWasMadeFromTheMachinesOwn(t *testing.T) {
	s := aStartedDevice(t, aPhonesWorld(t))
	own, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.mintPairwise("somebody"); err != nil {
		t.Fatal(err)
	}
	refusedAsADifferentSeed(t, s, handsOver(t, s), own)
}

// A person's own seed, once stored, is never replaced by another.
func TestAPersonsSeedIsNotReplacedByAnother(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	s := aCoreThatHoldsItsKey(t)
	other := bytes.Repeat([]byte{7}, 64)
	if _, err := secureenclave.GiveAPersonsRootSeed(s.DataDir, other, nil, nil); err != nil {
		t.Fatal(err)
	}
	w := handsOver(t, s)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "a different root seed is already established") {
		t.Fatalf("a second person's seed was not refused: %d %s", w.Code, w.Body)
	}
	if got, _ := secureenclave.LoadRootSeed(s.DataDir); !bytes.Equal(got, other) {
		t.Fatal("a person's seed was replaced by another")
	}
}

// A machine with an owner is unaffected: it is refused a person's seed for
// answering to somebody, keeps the seed it made, and its backups are still
// its owners' to open and are verified as before.
func TestAnOwnedMachineKeepsTheSeedItMadeAndBacksUpAsBefore(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	machine, ownerSeed := anOwnedMachine(t)
	own, err := secureenclave.LoadRootSeed(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	w := handsOver(t, machine)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "This computer answers to somebody") {
		t.Fatalf("an owned machine was not refused a person's seed for answering to somebody: %d %s", w.Code, w.Body)
	}
	if after, _ := secureenclave.LoadRootSeed(machine.DataDir); !bytes.Equal(after, own) {
		t.Fatal("an owned machine's seed changed")
	}
	raw := aScheduledArchive(t, machine, ownerSeed)
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != backup.WrittenByMachine || !backup.OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatalf("an owned machine's archive is marked %q and is not its owners' alone to open", arch.Manifest.WrittenBy)
	}
	st := backupStatusOf(t, machine, machine.thisIdentityAgentsIdentifier(), ownerSeed)
	if st.OpensOnlyOnThisDevice != nil {
		t.Fatalf("an owned machine's backups are said to open only on it: %+v", st.OpensOnlyOnThisDevice)
	}
	if st.VerifiedBy != backup.VerifiedByContentKeyAtCreation || st.LastVerifiedAt == "" {
		t.Fatalf("an owned machine's backup is no longer verified as before: by %q at %q", st.VerifiedBy, st.LastVerifiedAt)
	}
}

// A device with no owner whose identity was founded while its seed was its
// own (as every phone founded before this was) still writes its copy, and
// neither the route nor status calls it verified: both say, by code, that it
// opens only on this device. The words do not open it.
func TestABackupOnlyItsOwnDeviceOpensIsWrittenAndSaidToBeThat(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	aMachineThatMayFound(t)
	s := aCoreThatHoldsItsKey(t)
	if _, err := ensureRootSeed(s.DataDir); err != nil {
		t.Fatal(err)
	}
	foundsWithTheWordsKey(t, s)

	raw, answer := theCopyKeptOnTheDevice(t, s, "kept-here-only.iab")
	said, _ := answer["opens_only_on_this_device"].(map[string]any)
	if said == nil || said["code"] != backup.CodeOpensOnlyOnThisDevice || said["reason"] != backup.WhyItOpensOnlyOnThisDevice {
		t.Fatalf("the route did not say the copy opens only on this device: %v", answer)
	}
	if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err == nil {
		t.Fatal("the words opened it, so this is not the archive the test is about")
	}

	// A scheduled run too, which is what status counts.
	dest := sendsTo(t, s)
	scheduledArchivesIn(t, s, s.buildRouter(), func() *http.Request {
		return local("POST", "/api/backup/trigger", "")
	}, dest)
	st := backupStatusAtTheDevice(t, s)
	if st.OpensOnlyOnThisDevice == nil || st.OpensOnlyOnThisDevice.Code != backup.CodeOpensOnlyOnThisDevice ||
		st.OpensOnlyOnThisDevice.Reason != backup.WhyItOpensOnlyOnThisDevice {
		t.Fatalf("status does not say this device's backups open only here: %+v", st.OpensOnlyOnThisDevice)
	}
	if st.VerifiedBy != "" || st.LastVerifiedAt != "" {
		t.Fatalf("a backup only this device opens is recorded as verified: by %q at %q", st.VerifiedBy, st.LastVerifiedAt)
	}
	if st.LastBackupAt == "" || st.LastCopyOnDeviceAt == "" {
		t.Fatalf("the backup was not written: last run %q, copy on the device %q", st.LastBackupAt, st.LastCopyOnDeviceAt)
	}
	for _, h := range st.History {
		if h.Verified || h.VerifiedBy != "" {
			t.Fatalf("a run is shown as verified: %+v", h)
		}
	}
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
// produce, recorded as from a phrase, and a backup it then writes is opened
// by the words and is not said to open only there.
func TestAnIdentityRestoredFromItsLogOnAStartedDeviceKeepsTheSeedItsWordsMake(t *testing.T) {
	rl := aPhonesWorld(t)

	// The identity, founded on another device with the words' key.
	first := aStartedDevice(t, rl)
	if w := handsOver(t, first); w.Code != http.StatusCreated {
		t.Fatalf("handoff on the first device: %d %s", w.Code, w.Body)
	}
	k0, _ := backup.DerivePairwiseSeed(thePhrasesSeed(t), 0, 0)
	k1, _ := backup.DerivePairwiseSeed(thePhrasesSeed(t), 0, 1)
	_, out := call(t, first, first.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1"})
	icp := preparedBytes(t, out)
	sig := appSign(t, k0, icp, true)
	if code, out := call(t, first, first.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{sig}}); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	own, _ := first.DataStore.GetIdentity()

	// The new device: started, then handed the seed, then given the log.
	fresh := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
	if w := handsOver(t, fresh); w.Code != http.StatusCreated {
		t.Fatalf("the seed the recovery words produce was not taken: %d %s", w.Code, w.Body)
	}
	if code, out := call(t, fresh, fresh.handleRestoreIdentity, "/api/identity/restore", map[string]any{
		"aid": own.AID, "events": []map[string]any{
			{"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{sig}}}}); code != http.StatusCreated {
		t.Fatalf("installing the identity's log: %d %v", code, out)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != own.AID {
		t.Fatalf("the device holds %+v, not %s", id, own.AID)
	}
	if got, err := secureenclave.LoadRootSeed(fresh.DataDir); err != nil || !bytes.Equal(got, thePhrasesSeed(t)) ||
		!secureenclave.SeedCameFromAPhrase(fresh.DataDir) {
		t.Fatalf("the device's root seed is not the one the words produce, recorded as from a phrase (%v)", err)
	}

	raw, answer := theCopyKeptOnTheDevice(t, fresh, "kept-after-the-log.iab")
	if _, said := answer["opens_only_on_this_device"]; said {
		t.Fatal("the backup is said to open only on this device")
	}
	if st := backupStatusAtTheDevice(t, fresh); st.OpensOnlyOnThisDevice != nil {
		t.Fatalf("status says this device's backups open only here: %+v", st.OpensOnlyOnThisDevice)
	}
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != backup.WrittenBySeed {
		t.Fatalf("the backup is marked %q, not from the words", arch.Manifest.WrittenBy)
	}
	third := aStartedDevice(t, rl)
	if w := restoreThrough(t, third, raw, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("that backup was not recovered with the words: %d %s", w.Code, w.Body)
	}
}
