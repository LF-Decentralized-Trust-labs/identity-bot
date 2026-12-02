package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/endpoint"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/vault"
)

// Act 3: a restore replaces the seed a machine that waits to be owned made
// for itself, and in the same act the machine sets aside everything that seed
// made. Its old relay address is given up at the relay only once the restore
// is live, and a restore that is put back takes it all up again (ADR-029
// Amendment 10, decision 2, act 3).
//
// The restore here is the one this build can make: an Identity Agent with
// owners, restored with an owner's recovery words onto a machine that started,
// enrolled at its relay and offered itself, as a real machine has.

// aVaultOpenedAfresh is the credential vault of dir as a core started again
// opens it: a new vault on the same directory, with the key the stored seed
// derives.
func aVaultOpenedAfresh(dir string) *vault.CredentialVault {
	v := vault.NewCredentialVault(dir)
	v.SetKeyProvider(func() ([]byte, error) {
		root, err := secureenclave.LoadRootSeed(dir)
		if err != nil {
			return nil, err
		}
		return backup.DeriveVaultKEK(root)
	})
	return v
}

// whatAStartedMachineMade is what a machine that started, enrolled and offered
// itself made from its own seed.
type whatAStartedMachineMade struct {
	seed      []byte
	enrolment storedRelayEnrollment
	record    []byte
	offer     []byte
	labels    []string
}

// aMachineThatStartedAndOfferedItself is a machine that waits to be owned,
// started with a relay named, which has enrolled, been asked for its offer
// and kept a credential in its vault.
func aMachineThatStartedAndOfferedItself(t *testing.T, rl *relaytest.Relay) (*CoreServer, whatAStartedMachineMade) {
	t.Helper()
	resetPairingOfferForTest()
	t.Cleanup(resetPairingOfferForTest)
	s := aStartedMachine(t, rl)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("GET", "/api/provisioning/pairing", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("the machine did not offer itself: %d %s", w.Code, w.Body)
	}
	// Something kept in the credential vault, sealed under a key the
	// machine's own seed derives.
	if err := s.Vault.SetCredential("kept-by-the-machine", []string{"example.org"}, map[string]string{"Authorization": "Bearer m"}); err != nil {
		t.Fatalf("the machine could not keep a credential: %v", err)
	}

	var made whatAStartedMachineMade
	var err error
	if made.seed, err = secureenclave.LoadRootSeed(s.DataDir); err != nil {
		t.Fatal(err)
	}
	rec, found, err := loadRelayEnrollment(s.DataDir, privateRelay.record)
	if err != nil || !found {
		t.Fatalf("the started machine recorded no relay enrolment (%v)", err)
	}
	made.enrolment = *rec
	if made.record, err = os.ReadFile(filepath.Join(s.DataDir, privateRelay.record)); err != nil {
		t.Fatal(err)
	}
	if made.offer, err = os.ReadFile(filepath.Join(s.DataDir, pairingOfferFileName)); err != nil {
		t.Fatalf("the machine's offer was not kept: %v", err)
	}
	for _, a := range s.currentRelay().Allocations() {
		made.labels = append(made.labels, a.Label)
	}
	if len(made.labels) == 0 || !rl.Holds(made.labels[0]) {
		t.Fatalf("the started machine holds no address at its relay: %v", made.labels)
	}
	return s, made
}

// theIdentifiersIn is the identifiers a record of minted identifiers holds.
func theIdentifiersIn(t *testing.T, record []byte) map[string]mintedPairwise {
	t.Helper()
	all := map[string]mintedPairwise{}
	if err := json.Unmarshal(record, &all); err != nil || len(all) == 0 {
		t.Fatalf("the record of minted identifiers holds none (%v)", err)
	}
	return all
}

// theRelaySessionIsOn waits until s's relay session is up on the enrolment
// identifier want, or fails.
func theRelaySessionIsOn(t *testing.T, s *CoreServer, want string, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rm := s.currentRelay()
		if rm != nil && rm.URL() != "" && rm.Config().EnrollmentAID == want {
			return
		}
		if time.Now().After(deadline) {
			got := ""
			if rm != nil {
				got = rm.Config().EnrollmentAID
			}
			t.Fatalf("%s: the relay session is on %q, want %q", what, got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An Identity Agent with owners is restored onto a machine that had started.
// The archive's seed takes the place of the machine's own, the machine is the
// restored identity and signs as it, and once the restore is live the address
// the old seed held is given back to the relay and the machine enrols from
// the seed it now holds. Nothing the old seed made is left in use.
func TestARestoreOntoAStartedMachineReplacesItsSeedAndGivesUpWhatTheOldSeedMade(t *testing.T) {
	rl := aPhonesWorld(t)
	source, ownerSeed := anOwnedMachine(t)
	meetsAContact(t, source)
	// The identity being restored has minted an identifier of its own, so its
	// archive carries a record under the same name as the one the machine's
	// replaced seed is set aside with.
	source.EndpointService = endpoint.New(nil, 0)
	if _, _, _, err := source.mintPairwise("check"); err != nil {
		t.Fatal(err)
	}
	sourcesMinted, err := os.ReadFile(filepath.Join(source.DataDir, pairwiseFile))
	if err != nil || len(sourcesMinted) == 0 {
		t.Fatalf("the identity being restored has no record of an identifier it minted (%v)", err)
	}
	archive := aScheduledArchive(t, source, ownerSeed)
	sourceSeed, _ := secureenclave.LoadRootSeed(source.DataDir)

	target, made := aMachineThatStartedAndOfferedItself(t, rl)
	if bytes.Equal(made.seed, sourceSeed) {
		t.Fatal("the two machines hold one seed, so nothing is replaced")
	}

	if w := restoreThrough(t, target, archive, sealTestMnemonic, writerOf(t, source)); w.Code != http.StatusOK {
		t.Fatalf("the restore did not complete: %d %s", w.Code, w.Body)
	}

	// The machine is the restored Identity Agent, on the restored seed.
	held, err := secureenclave.LoadRootSeed(target.DataDir)
	if err != nil || !bytes.Equal(held, sourceSeed) {
		t.Fatalf("the machine does not hold the restored identity's seed (%v)", err)
	}
	if !secureenclave.ThisMachinesOwnSeedIsStored(target.DataDir) || secureenclave.SeedCameFromAPhrase(target.DataDir) {
		t.Fatal("the restored seed is not recorded as the machine's own")
	}
	if id, _ := target.DataStore.GetIdentity(); id == nil || id.AID != source.thisIdentityAgentsIdentifier() {
		t.Fatalf("the machine holds %+v, not the restored identity", id)
	}
	if err := target.keyCanSign(); err != nil {
		t.Fatalf("the machine cannot sign as the identity it was restored to: %v", err)
	}

	// Live: nothing is set aside any more, the old address is given back, and
	// the session is on an enrolment the restored seed made.
	if target.aRestoreSetSomethingAside() {
		t.Fatal("what the old seed made is still set aside after the restore went live")
	}
	deadline := time.Now().Add(10 * time.Second)
	for rl.Holds(made.labels[0]) {
		if time.Now().After(deadline) {
			t.Fatalf("the relay still holds %q, the address of the seed that was replaced", made.labels[0])
		}
		time.Sleep(20 * time.Millisecond)
	}
	target.waitForRelay(t)
	rec, found, err := loadRelayEnrollment(target.DataDir, privateRelay.record)
	if err != nil || !found {
		t.Fatalf("the restored machine recorded no enrolment of its own (%v)", err)
	}
	if rec.AID == made.enrolment.AID {
		t.Fatal("the restored machine still records the enrolment its old seed made")
	}
	if _, err := target.reuseRelayEnrolment(sourceSeed, rec); err != nil {
		t.Fatalf("the enrolment is not made from the restored seed: %v", err)
	}
	theRelaySessionIsOn(t, target, rec.AID, "after the restore went live")

	// The old seed's offer is gone, and what the archive carried of the
	// restored identity's own is in place, not set aside in its stead.
	if raw, err := os.ReadFile(filepath.Join(target.DataDir, pairingOfferFileName)); err == nil && bytes.Equal(raw, made.offer) {
		t.Fatal("the offer the replaced seed made is still kept")
	}
	restoredMinted, err := target.readMintedPairwise()
	if err != nil {
		t.Fatal(err)
	}
	for aid := range theIdentifiersIn(t, sourcesMinted) {
		if _, kept := restoredMinted[aid]; !kept {
			t.Fatalf("the restored identity's record of %s, an identifier it minted, is not in place: "+
				"it was set aside with what the machine's replaced seed made", aid)
		}
	}
	if _, kept := restoredMinted[made.enrolment.AID]; kept {
		t.Fatal("the enrolment identifier the replaced seed minted is still recorded as this machine's")
	}

	// The vault the replaced seed sealed is gone with it, and the vault's key
	// is the one the restored seed derives: what is kept now is read after a
	// restart. Left in place, the old vault would be a file no key of this
	// machine opens, and nothing could be kept again.
	if target.Vault.HasService("kept-by-the-machine") {
		t.Fatal("what the replaced seed's vault held is served by the restored Identity Agent")
	}
	if err := target.Vault.SetCredential("example", []string{"example.com"}, map[string]string{"Authorization": "Bearer x"}); err != nil {
		t.Fatalf("storing a credential after the restore: %v", err)
	}
	again := aVaultOpenedAfresh(target.DataDir)
	if err := again.Writable(); err != nil || !again.HasService("example") || again.HasService("kept-by-the-machine") {
		t.Fatalf("after the restore and a restart the vault is not the restored seed's alone (%v)", err)
	}
}

// A restore that replaced a started machine's seed and has not gone live
// leaves the machine reachable where it was: its session stays on the old
// enrolment, also across a relay restart, and nothing is given back. Put
// back, the machine holds its own seed again with everything that seed made,
// exactly as before.
func TestARestoreThatIsPutBackTakesUpWhatTheMachinesOwnSeedMade(t *testing.T) {
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)
	source, ownerSeed := anOwnedMachineWitnessedBy(t, bob)
	archive := aScheduledArchive(t, source, ownerSeed)
	sourceSeed, _ := secureenclave.LoadRootSeed(source.DataDir)

	target, made := aMachineThatStartedAndOfferedItself(t, rl)
	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	if w := restoreThrough(t, target, archive, sealTestMnemonic, writerOf(t, source)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the restore did not wait for the witnesses: %d %s", w.Code, w.Body)
	}
	id := theOnlySession(t, target).ID

	// While it waits: the restored seed is stored, what the old one made is
	// set aside, and the machine is still reachable at its old address.
	if held, _ := secureenclave.LoadRootSeed(target.DataDir); !bytes.Equal(held, sourceSeed) {
		t.Fatal("the restore did not store the restored seed, so putting it back proves nothing")
	}
	if !target.aRestoreSetSomethingAside() {
		t.Fatal("nothing was set aside when the machine's seed was replaced")
	}
	if raw, err := os.ReadFile(filepath.Join(target.DataDir, pairingOfferFileName)); err == nil && bytes.Equal(raw, made.offer) {
		t.Fatal("the old seed's offer was left in place")
	}
	theRelaySessionIsOn(t, target, made.enrolment.AID, "while the restore waits")
	if !rl.Holds(made.labels[0]) {
		t.Fatal("the old address was given back before the restore was live")
	}
	// A session started again while the restore waits is still on the old
	// enrolment, whose key the stored seed no longer derives.
	target.startTheRelayAgain()
	theRelaySessionIsOn(t, target, made.enrolment.AID, "started again while the restore waits")
	if !rl.Holds(made.labels[0]) {
		t.Fatal("the old address was lost when the session started again")
	}

	// Something is kept in the vault while the restore waits, under the
	// restored seed's key.
	if err := target.Vault.SetCredential("kept-while-waiting", []string{"example.net"}, map[string]string{"Authorization": "Bearer w"}); err != nil {
		t.Fatalf("keeping a credential while the restore waits: %v", err)
	}

	if w := abandons(t, target, id, local); w.Code != http.StatusOK {
		t.Fatalf("the restore was not put back: %d %s", w.Code, w.Body)
	}

	// As it was before the restore.
	held, err := secureenclave.LoadRootSeed(target.DataDir)
	if err != nil || !bytes.Equal(held, made.seed) || !secureenclave.ThisMachinesOwnSeedIsStored(target.DataDir) {
		t.Fatalf("the machine's own seed is not back (%v)", err)
	}
	if id, _ := target.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an identity was left: %+v", id)
	}
	if target.aRestoreSetSomethingAside() {
		t.Fatal("something is still set aside after the put-back")
	}
	if raw, _ := os.ReadFile(filepath.Join(target.DataDir, privateRelay.record)); !bytes.Equal(raw, made.record) {
		t.Fatal("the machine's relay enrolment record is not back as it was")
	}
	if raw, _ := os.ReadFile(filepath.Join(target.DataDir, pairingOfferFileName)); !bytes.Equal(raw, made.offer) {
		t.Fatal("the machine's offer is not back as it was")
	}
	theRelaySessionIsOn(t, target, made.enrolment.AID, "after the put-back")
	if !rl.Holds(made.labels[0]) {
		t.Fatal("the machine lost its address at the relay")
	}
	// Its vault is the one its own seed sealed, with what it held, and what
	// is kept next is read after a restart beside it.
	if !target.Vault.HasService("kept-by-the-machine") || target.Vault.HasService("kept-while-waiting") {
		t.Fatal("the machine's own vault is not back as it was")
	}
	if err := target.Vault.SetCredential("kept-after", []string{"example.com"}, map[string]string{"Authorization": "Bearer a"}); err != nil {
		t.Fatalf("keeping a credential after the put-back: %v", err)
	}
	if again := aVaultOpenedAfresh(target.DataDir); again.Writable() != nil ||
		!again.HasService("kept-by-the-machine") || !again.HasService("kept-after") {
		t.Fatal("after the put-back and a restart the machine's vault does not hold what it kept")
	}
	// And it still answers its offer, with the offer it had made.
	w := httptest.NewRecorder()
	target.buildRouter().ServeHTTP(w, local("GET", "/api/provisioning/pairing", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("the machine no longer offers itself: %d %s", w.Code, w.Body)
	}
	if raw, _ := os.ReadFile(filepath.Join(target.DataDir, pairingOfferFileName)); !bytes.Equal(raw, made.offer) {
		t.Fatal("the machine made a new offer in place of the one it had")
	}
}

// startedAgain is the machine s stopped and started again over the same data,
// as after the process ended.
func startedAgain(t *testing.T, rl *relaytest.Relay, s *CoreServer) *CoreServer {
	t.Helper()
	dir := s.DataDir
	s.Stop()
	t.Setenv("RELAY_BASE_URL", rl.URL())
	t.Setenv("PUBLIC_RELAY_BASE_URL", "")
	again, err := New(Config{DataDir: dir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: devicekind.Machine})
	if err != nil {
		t.Fatalf("the machine did not start again: %v", err)
	}
	again.relayTLS, again.relayClient = rl.TLS(), rl.Client()
	t.Cleanup(again.Stop)
	if err := again.Start(); err != nil {
		t.Fatal(err)
	}
	return again
}

// A machine whose process ended after a restore set its own things aside and
// before the restore replaced its seed starts again as it was: its seed made
// what was set aside, so it is taken up again, and nothing is left that would
// refuse the next restore.
func TestAMachineStoppedBeforeARestoreReplacedItsSeedStartsAgainAsItWas(t *testing.T) {
	rl := aPhonesWorld(t)
	target, made := aMachineThatStartedAndOfferedItself(t, rl)
	if err := target.setAsideWhatThisMachinesSeedMade("a-restore-that-stopped-here"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target.DataDir, privateRelay.record)); err == nil {
		t.Fatal("nothing was set aside, so starting again proves nothing")
	}

	again := startedAgain(t, rl, target)
	if again.aRestoreSetSomethingAside() {
		t.Fatal("what the stopped restore set aside is still set aside after a start")
	}
	if held, _ := secureenclave.LoadRootSeed(again.DataDir); !bytes.Equal(held, made.seed) {
		t.Fatal("the machine's own seed is not the one stored")
	}
	if raw, _ := os.ReadFile(filepath.Join(again.DataDir, privateRelay.record)); !bytes.Equal(raw, made.record) {
		t.Fatal("the machine's relay enrolment record is not back as it was")
	}
	if raw, _ := os.ReadFile(filepath.Join(again.DataDir, pairingOfferFileName)); !bytes.Equal(raw, made.offer) {
		t.Fatal("the machine's offer is not back as it was")
	}
	theRelaySessionIsOn(t, again, made.enrolment.AID, "started again")
	// And it can be restored onto, as a machine that never began a restore can.
	source, ownerSeed := anOwnedMachine(t)
	if w := restoreThrough(t, again, aScheduledArchive(t, source, ownerSeed), sealTestMnemonic, writerOf(t, source)); w.Code != http.StatusOK {
		t.Fatalf("a restore onto the machine after it started again: %d %s", w.Code, w.Body)
	}
}

// An act that set a machine's things aside and then did not replace its seed
// (the seed could not be stored) leaves them set aside while the seed that
// made them is still the one stored. The next restore takes them up and
// starts afresh: it is not refused for what the failed one left, and a
// put-back still returns the machine as it first was.
func TestARestoreAfterOneThatSetAsideAndDidNotReplaceTheSeedStartsAfresh(t *testing.T) {
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)
	source, ownerSeed := anOwnedMachineWitnessedBy(t, bob)
	archive := aScheduledArchive(t, source, ownerSeed)

	target, made := aMachineThatStartedAndOfferedItself(t, rl)
	if err := target.setAsideWhatThisMachinesSeedMade("a-restore-whose-seed-was-never-stored"); err != nil {
		t.Fatal(err)
	}
	// Set aside twice over by the same failure is still one set of things.
	if err := target.setAsideWhatThisMachinesSeedMade("the-same-again"); err != nil {
		t.Fatalf("setting aside again while the old seed is still stored: %v", err)
	}

	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	if w := restoreThrough(t, target, archive, sealTestMnemonic, writerOf(t, source)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the next restore did not begin and wait: %d %s", w.Code, w.Body)
	}
	if w := abandons(t, target, theOnlySession(t, target).ID, local); w.Code != http.StatusOK {
		t.Fatalf("the restore was not put back: %d %s", w.Code, w.Body)
	}
	if held, _ := secureenclave.LoadRootSeed(target.DataDir); !bytes.Equal(held, made.seed) {
		t.Fatal("the machine's own seed is not back")
	}
	if raw, _ := os.ReadFile(filepath.Join(target.DataDir, privateRelay.record)); !bytes.Equal(raw, made.record) {
		t.Fatal("the machine's relay enrolment record is not back as it first was")
	}
	if raw, _ := os.ReadFile(filepath.Join(target.DataDir, pairingOfferFileName)); !bytes.Equal(raw, made.offer) {
		t.Fatal("the machine's offer is not back as it first was")
	}
	if target.aRestoreSetSomethingAside() {
		t.Fatal("something is still set aside")
	}
	theRelaySessionIsOn(t, target, made.enrolment.AID, "after the put-back")
}

// A machine whose process ended as its restore went live, before it gave up
// what its replaced seed made, gives it up when it starts again: it is the
// restored Identity Agent, enrolled from the restored seed, with nothing of
// the old seed's in use.
func TestAMachineStoppedAsItsRestoreWentLiveGivesUpTheOldSeedsThingsAtItsNextStart(t *testing.T) {
	rl := aPhonesWorld(t)
	source, ownerSeed := anOwnedMachine(t)
	archive := aScheduledArchive(t, source, ownerSeed)
	sourceSeed, _ := secureenclave.LoadRootSeed(source.DataDir)

	target, made := aMachineThatStartedAndOfferedItself(t, rl)
	// The process ends as the restore goes live: what runs then never does.
	target.recoveryService().TheRestoreIsLive = nil
	if w := restoreThrough(t, target, archive, sealTestMnemonic, writerOf(t, source)); w.Code != http.StatusOK {
		t.Fatalf("the restore did not complete: %d %s", w.Code, w.Body)
	}
	if !target.aRestoreSetSomethingAside() {
		t.Fatal("nothing is left set aside, so starting again proves nothing")
	}

	again := startedAgain(t, rl, target)
	if again.aRestoreSetSomethingAside() {
		t.Fatal("what the replaced seed made is still set aside after a start")
	}
	if held, _ := secureenclave.LoadRootSeed(again.DataDir); !bytes.Equal(held, sourceSeed) {
		t.Fatal("the restored seed is not the one stored")
	}
	if id, _ := again.DataStore.GetIdentity(); id == nil || id.AID != source.thisIdentityAgentsIdentifier() {
		t.Fatalf("the machine holds %+v, not the restored identity", id)
	}
	again.waitForRelay(t)
	rec, found, err := loadRelayEnrollment(again.DataDir, privateRelay.record)
	if err != nil || !found || rec.AID == made.enrolment.AID {
		t.Fatalf("the machine is not enrolled anew (%v, found %v)", err, found)
	}
	if _, err := again.reuseRelayEnrolment(sourceSeed, rec); err != nil {
		t.Fatalf("the enrolment is not made from the restored seed: %v", err)
	}
	theRelaySessionIsOn(t, again, rec.AID, "started again after the restore went live")
	if raw, err := os.ReadFile(filepath.Join(again.DataDir, pairingOfferFileName)); err == nil && bytes.Equal(raw, made.offer) {
		t.Fatal("the offer the replaced seed made is still kept")
	}
}

// A device holds a vault sealed under its person's seed and no seed (its
// seed's file was lost, and the vault's was not). Asked before the seed
// arrives, the vault is locked. When the seed is handed over the vault opens,
// with nothing started again: the Identity Agent forgets what it found when
// it had no key.
func TestAVaultLockedForWantOfASeedOpensWhenTheSeedArrives(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	sealed := vault.NewCredentialVault(phone.DataDir)
	sealed.SetKeyProvider(func() ([]byte, error) { return backup.DeriveVaultKEK(thePhrasesSeed(t)) })
	if err := sealed.SetCredential("kept-before", []string{"example.com"}, map[string]string{"Authorization": "Bearer x"}); err != nil {
		t.Fatal(err)
	}
	if phone.Vault.HasService("kept-before") || phone.Vault.Writable() == nil {
		t.Fatal("a vault with no seed to open it was open")
	}

	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
	}
	if err := phone.Vault.Writable(); err != nil || !phone.Vault.HasService("kept-before") {
		t.Fatalf("the vault did not open when its seed arrived (%v)", err)
	}
}

// A person recovers onto a device whose vault had been read before the
// recovery, and so found empty. What their backup carried in the vault is
// there after the restore, and what is kept next is kept beside it: the
// Identity Agent forgets what it had loaded when the restore stores the seed.
// Otherwise the next thing kept would be written over the restored vault.
func TestWhatABackupsVaultHeldIsThereAfterARestoreOntoADeviceThatHadReadItsVault(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	if err := phone.Vault.SetCredential("carried", []string{"example.org"}, map[string]string{"Authorization": "Bearer c"}); err != nil {
		t.Fatalf("keeping a credential: %v", err)
	}
	first, _ := theCopyKeptOnTheDevice(t, phone, "kept-first.iab")

	tablet := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, tablet)
	_ = tablet.Vault.ListServices() // the vault is read, as a screen that lists it would
	if w := restoreThrough(t, tablet, first, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if !tablet.Vault.HasService("carried") {
		t.Fatal("what the backup's vault held is not there after the restore")
	}
	if err := tablet.Vault.SetCredential("example", []string{"example.com"}, map[string]string{"Authorization": "Bearer x"}); err != nil {
		t.Fatalf("keeping a credential after the restore: %v", err)
	}
	again := aVaultOpenedAfresh(tablet.DataDir)
	if err := again.Writable(); err != nil || !again.HasService("carried") || !again.HasService("example") {
		t.Fatalf("after a restore and a restart the vault does not hold both (%v)", err)
	}
}
