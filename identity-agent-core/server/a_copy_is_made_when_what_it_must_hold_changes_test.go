package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/didcomm"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/store"
)

// theNewestCopyOnTheDevice is the newest archive the export route wrote on
// s's device, read as a front end beside the core reads it to save a copy
// elsewhere: the newest archive in its exports folder.
func theNewestCopyOnTheDevice(t *testing.T, s *CoreServer) (name string, archive []byte) {
	t.Helper()
	dir := filepath.Join(s.DataDir, "exports")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var newest os.FileInfo
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".iab") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if newest == nil || info.ModTime().After(newest.ModTime()) {
			newest = info
		}
	}
	if newest == nil {
		t.Fatal("there is no copy on the device")
	}
	raw, err := os.ReadFile(filepath.Join(dir, newest.Name()))
	if err != nil {
		t.Fatal(err)
	}
	return newest.Name(), raw
}

// aPhoneThatFoundsAnOrganisation is a person's phone that holds the seed its
// words make, has founded its person's identity, has made its copy on the
// device as a front end does when it first opens, and then founds an
// organisation on a machine that waits to be owned, through the route a
// front end asks. It returns the copy made before the founding too.
func aPhoneThatFoundsAnOrganisation(t *testing.T) (phone *CoreServer, old *foundingMachine, person string,
	a store.FoundingAttempt, before []byte, rl *relaytest.Relay) {
	t.Helper()
	rl = aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	wit := aBootstrapWitness(t)
	old = aFoundingMachine(t)

	phone = aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed the words make was not taken: %d %s", w.Code, w.Body)
	}
	person = foundsWithTheWordsKey(t, phone)
	acceptsThatBox(phone)
	phone.measurementPolicy = nil

	before, _ = theCopyKeptOnTheDevice(t, phone, "kept-before-the-founding.iab")
	if st := backupStatusAtTheDevice(t, phone); st.CopyOnDeviceIsBehind {
		t.Fatal("the copy just made is said to be behind")
	}

	body := mustJSON(t, map[string]interface{}{"box_url": old.srv.URL,
		"adoption_code": old.offeredFromItsScreen(t), "kind": "organisation"})
	w := httptest.NewRecorder()
	phone.buildRouter().ServeHTTP(w, local(http.MethodPost, "/api/pairing/adopt", string(body)))
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	if a.State != store.AttemptFounded {
		t.Fatalf("the founding did not complete: %d %s", w.Code, w.Body.String())
	}
	afterAPass(t, "the witness holds the organisation's founding", func() bool {
		old.witnessOwnLog()
		return len(wit.holds(t, a.MachineAID)) == 1
	})
	return phone, old, person, a, before, rl
}

// theMachineTakesItAsItsOwner fails unless the organisation's machine
// verifies a request the device signs as the owner identity.
func theMachineTakesItAsItsOwner(t *testing.T, device *CoreServer, old *foundingMachine, a store.FoundingAttempt) {
	t.Helper()
	signed := askToSignAs(t, device, `{"owner_aid":"`+a.OwnerAID+`","method":"GET","path":"/api/identity","for":"`+a.MachineAID+`"}`)
	if signed.Code != http.StatusOK {
		t.Fatalf("the restored phone did not sign as the owner: %d %s", signed.Code, signed.Body)
	}
	var sig signAsMachineOwnerResponse
	if err := json.Unmarshal(signed.Body.Bytes(), &sig); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/identity", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	req.Header.Set(headerOwnerSig, sig.Signature)
	req.Header.Set(headerOwnerTimestamp, sig.Timestamp)
	req.Header.Set(headerOwnerAID, sig.OwnerAID)
	req.Header.Set(headerOwnerFor, sig.For)
	if err := old.verifyOwnerSignature(req); err != nil {
		t.Fatalf("the organisation's machine refused its owner's restored phone: %v", err)
	}
}

// A phone founds an organisation and is lost the same day. A fresh phone
// given the recovery words and the newest copy the lost phone kept is the
// organisation's owner: the phone made a new copy when it became one, without
// anybody asking, because the copy it had was from before.
func TestAPhoneLostAfterItFoundsAnOrganisationComesBackAsItsOwner(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)

	phone, old, person, a, _, rl := aPhoneThatFoundsAnOrganisation(t)

	// Nobody asks for a copy. The phone finds the one it has is behind.
	afterAPass(t, "the phone made a copy after the founding", func() bool {
		st := backupStatusAtTheDevice(t, phone)
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return !st.CopyOnDeviceIsBehind && name != "kept-before-the-founding.iab"
	})
	_, newest := theNewestCopyOnTheDevice(t, phone)

	phone.Stop() // lost

	fresh := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
	if w := restoreThrough(t, fresh, newest, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the person's identity was not recovered: %d %s", w.Code, w.Body)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != person {
		t.Fatalf("the fresh phone holds %+v, not the person %s", id, person)
	}
	if _, ok, err := fresh.DataStore.MachineOwnerIdentity(a.OwnerAID); err != nil || !ok {
		t.Fatalf("the fresh phone holds no record of the owner identity (%v)", err)
	}
	acceptsThatBox(fresh)
	fresh.measurementPolicy = nil
	theMachineTakesItAsItsOwner(t, fresh, old, a)
}

// The copy from before the founding is what this rule keeps a person from
// being left with: a fresh phone restored from it is not the owner, and the
// phone that made it says it is behind for as long as it is the newest.
func TestTheCopyFromBeforeAFoundingIsSaidToBeBehindAndDoesNotBringTheOwnerBack(t *testing.T) {
	// Long enough that the phone makes no copy of its own in this test.
	theCopyIsComparedAfter(t, time.Hour)

	phone, _, person, a, before, rl := aPhoneThatFoundsAnOrganisation(t)

	st := backupStatusAtTheDevice(t, phone)
	if !st.CopyOnDeviceIsBehind {
		t.Fatal("the copy from before the founding is the newest on the phone, and status does not say it is behind")
	}
	// A copy asked for now, as a front end asks before it hands one over, is
	// not behind.
	theCopyKeptOnTheDevice(t, phone, "kept-after-the-founding.iab")
	if after := backupStatusAtTheDevice(t, phone); after.CopyOnDeviceIsBehind || after.MustHold != st.MustHold {
		t.Fatalf("a copy made after the founding is said to be behind: %+v", after)
	}

	phone.Stop()
	fresh := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
	if w := restoreThrough(t, fresh, before, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the person's identity was not recovered: %d %s", w.Code, w.Body)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != person {
		t.Fatalf("the fresh phone holds %+v, not the person %s", id, person)
	}
	signed := askToSignAs(t, fresh, `{"owner_aid":"`+a.OwnerAID+`","method":"GET","path":"/api/identity","for":"`+a.MachineAID+`"}`)
	if signed.Code != http.StatusForbidden {
		t.Fatalf("a phone restored from the copy made before the founding signed as the owner: %d %s", signed.Code, signed.Body)
	}
}

// A device that holds nothing only a backup brings back is not made to copy
// itself: its status names what a copy must hold and says no copy is behind.
func TestADeviceThatHoldsNothingOnlyABackupBringsBackIsOwedNoCopy(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed the words make was not taken: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	st := backupStatusAtTheDevice(t, phone)
	if st.MustHold == "" || st.CopyOnDeviceIsBehind {
		t.Fatalf("status of a device with no copy and nothing to hold: must_hold=%q behind=%v", st.MustHold, st.CopyOnDeviceIsBehind)
	}
	stands, err := phone.backupService().HowTheCopyOnThisDeviceStands()
	if err != nil || stands.IsOwed {
		t.Fatalf("a copy is owed: %+v %v", stands, err)
	}
}

// A phone founds an organisation and stops before it has written the new
// copy: its person closes it, or the phone is switched off. Until it
// starts again the newest copy is the one from before, and it is said to be
// behind. When it starts again it writes the copy without anybody asking,
// and that copy brings the owner back.
func TestAPhoneStoppedBeforeTheNewCopyWasWrittenWritesItWhenItStartsAgain(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour) // it stops before the moment comes

	phone, old, _, a, _, rl := aPhoneThatFoundsAnOrganisation(t)
	if name, _ := theNewestCopyOnTheDevice(t, phone); name != "kept-before-the-founding.iab" {
		t.Fatalf("the phone wrote %s before it stopped", name)
	}
	if !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind {
		t.Fatal("the copy from before the founding is not said to be behind")
	}

	theCopyIsComparedAfter(t, 50*time.Millisecond)
	again := theSameDeviceStartedAgain(t, rl, phone)
	afterAPass(t, "the phone wrote the copy it owed when it started again", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, again)
		return name != "kept-before-the-founding.iab" && !backupStatusAtTheDevice(t, again).CopyOnDeviceIsBehind
	})
	_, newest := theNewestCopyOnTheDevice(t, again)
	again.Stop()

	fresh := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, fresh)
	if w := restoreThrough(t, fresh, newest, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the person's identity was not recovered: %d %s", w.Code, w.Body)
	}
	acceptsThatBox(fresh)
	fresh.measurementPolicy = nil
	theMachineTakesItAsItsOwner(t, fresh, old, a)
}

// A copy that could not be written leaves status saying the copy is behind,
// and is tried again without anybody asking.
func TestACopyThatCouldNotBeWrittenIsSaidToBeBehindAndIsTriedAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test makes the folder unwritable by its mode, which Windows does not honour")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes to a folder whatever its mode")
	}
	theCopyIsComparedAfter(t, time.Hour)
	wasAgain := copyIsTriedAgainAfter
	copyIsTriedAgainAfter = 200 * time.Millisecond
	t.Cleanup(func() { copyIsTriedAgainAfter = wasAgain })

	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	exports := filepath.Join(phone.DataDir, "exports")
	if err := os.Chmod(exports, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(exports, 0o700) })

	phone.writeACopyIfTheOneHereIsBehind(make(chan struct{}))
	st := backupStatusAtTheDevice(t, phone)
	if !st.CopyOnDeviceIsBehind || st.MustHold == "" {
		t.Fatalf("after a copy that could not be written, status says must_hold=%q behind=%v", st.MustHold, st.CopyOnDeviceIsBehind)
	}
	if name, _ := theNewestCopyOnTheDevice(t, phone); name != "kept-before-the-founding.iab" {
		t.Fatalf("a copy was written to a folder that cannot be written: %s", name)
	}

	// The folder can be written again. Nobody asks for anything.
	if err := os.Chmod(exports, 0o700); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the copy was tried again and written", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != "kept-before-the-founding.iab" && !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind
	})
}

// The copy the Identity Agent writes itself is the copy the export route
// writes: opened by the same words, and holding the same.
func TestTheCopyWrittenWithoutBeingAskedIsTheCopyTheRouteWrites(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)

	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	afterAPass(t, "the phone made a copy after the founding", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != "kept-before-the-founding.iab"
	})
	_, itsOwn := theNewestCopyOnTheDevice(t, phone)
	asked, _ := theCopyKeptOnTheDevice(t, phone, "kept-asked-for.iab")

	a, err := headerOfAnArchive(itsOwn)
	if err != nil {
		t.Fatal(err)
	}
	b, err := headerOfAnArchive(asked)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("the copy written without being asked is made another way than the route's:\n%s\n%s", a, b)
	}
}

// headerOfAnArchive is how an archive says it was made: what it is a copy of,
// which sections it carries, and which kinds of key open it.
func headerOfAnArchive(raw []byte) (string, error) {
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		return "", err
	}
	m := arch.Manifest
	var sections, slots []string
	for _, sec := range m.Sections {
		// The loose files of the data directory are carried whichever way a
		// copy is made, and which exist depends on when: the device goes on
		// working between two copies. What is compared is how a copy is made.
		if strings.HasPrefix(sec.Name, "file:") {
			continue
		}
		sections = append(sections, sec.Name)
	}
	for _, slot := range m.KeySlots {
		slots = append(slots, string(slot.Type))
	}
	return fmt.Sprintf("of %s, %s, tiers %v, sections %v, opened by %v under %s, self-sufficient %v",
		m.IdentityAID, m.SnapshotType, m.Tiers, sections, slots, m.SlotPolicy, m.SelfSufficient), nil
}

// theCopyIsComparedAfter sets how long the comparison waits for a quiet
// moment, for this test. An hour is "not within this test": the bound and
// the steady comparison are put as far off.
func theCopyIsComparedAfter(t *testing.T, quiet time.Duration) {
	t.Helper()
	wasAfter, wasBound, wasEvery := copyIsCheckedAfter, copyIsCheckedNoLaterThan, copyIsCheckedEvery
	copyIsCheckedAfter = quiet
	if quiet >= time.Hour {
		copyIsCheckedNoLaterThan, copyIsCheckedEvery = quiet, quiet
	}
	t.Cleanup(func() {
		copyIsCheckedAfter, copyIsCheckedNoLaterThan, copyIsCheckedEvery = wasAfter, wasBound, wasEvery
	})
}

// However much arrives, the comparison is made within its bound: something
// asking for it more often than the quiet moment lasts does not put the copy
// off.
func TestTheCopyIsWrittenWithinItsBoundHoweverMuchArrives(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour)
	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	if !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind {
		t.Fatal("the copy from before the founding is not said to be behind")
	}
	wasAfter, wasBound := copyIsCheckedAfter, copyIsCheckedNoLaterThan
	copyIsCheckedAfter, copyIsCheckedNoLaterThan = 500*time.Millisecond, 1500*time.Millisecond
	t.Cleanup(func() { copyIsCheckedAfter, copyIsCheckedNoLaterThan = wasAfter, wasBound })

	// Something arrives five times in every quiet moment, without end.
	done, ended := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(done); <-ended }) // before the waits are put back
	go func() {
		defer close(ended)
		every := time.NewTicker(100 * time.Millisecond)
		defer every.Stop()
		for {
			select {
			case <-every.C:
				phone.compareTheCopyOnThisDeviceSoon()
			case <-done:
				return
			}
		}
	}()
	began := time.Now()
	afterAPass(t, "a copy was written while things kept arriving", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != "kept-before-the-founding.iab"
	})
	if took := time.Since(began); took > 6*time.Second {
		t.Fatalf("the copy waited %s with a bound of %s", took, copyIsCheckedNoLaterThan)
	}
}

// A request that is refused changed nothing and asks for no comparison, so a
// party with no standing cannot put one off or have one made.
func TestARefusedRequestAsksForNoComparison(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour)
	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	k := &phone.copyKeeper
	waiting := func() (bool, time.Time) {
		k.mu.Lock()
		defer k.mu.Unlock()
		return k.soon != nil, k.due
	}
	// Whatever the founding left waiting is taken away, to see what a
	// refused request alone does.
	k.mu.Lock()
	if k.soon != nil {
		k.soon.Stop()
		k.soon = nil
	}
	k.mu.Unlock()

	// With no proof of who asks, the export route refuses.
	req := httptest.NewRequest("POST", "/api/backup/export", strings.NewReader(`{}`))
	req.RemoteAddr = "203.0.113.7:4000"
	w := httptest.NewRecorder()
	phone.buildRouter().ServeHTTP(w, req)
	if w.Code < 400 {
		t.Fatalf("a request from elsewhere with no proof was served: %d", w.Code)
	}
	if is, _ := waiting(); is {
		t.Fatal("a refused request asked for the copy to be compared")
	}

	// And one waiting is not put off by it.
	phone.compareTheCopyOnThisDeviceSoon()
	_, due := waiting()
	time.Sleep(20 * time.Millisecond)
	w = httptest.NewRecorder()
	phone.buildRouter().ServeHTTP(w, req.Clone(req.Context()))
	if _, after := waiting(); !after.Equal(due) {
		t.Fatalf("a refused request moved the comparison from %s to %s", due, after)
	}
}

// A change made with no request, by work in the background, as a message
// that came in is handled, still leads to a copy: the store tells of every
// write.
func TestAChangeMadeByWorkInTheBackgroundLeadsToACopy(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)
	phone, _, _, a, _, _ := aPhoneThatFoundsAnOrganisation(t)
	afterAPass(t, "the copy after the founding was written", func() bool {
		return !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind
	})
	before, _ := theNewestCopyOnTheDevice(t, phone)
	time.Sleep(1100 * time.Millisecond) // a copy is named to the second

	// What a message from a witness of the owner's log leads to, done as
	// that is done: in the background, with no request.
	phone.inBackground(func(context.Context) {
		if err := phone.DataStore.MarkMachineOwnerIdentityDuplicitous(a.OwnerAID, 1); err != nil {
			t.Error(err)
		}
	})
	afterAPass(t, "a copy was written after a change no request made", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != before && !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind
	})
}

// Once the work that needs the identity's key is told to end, no seed is
// read and no copy is begun.
func TestNoCopyIsBegunOnceTheIdentityIsLocked(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour)
	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	stop := make(chan struct{})
	// The seed is asked for once nothing else is writing a copy, which may
	// be after the identity was locked: it is given before, and not after.
	seed := phone.theSeedForACopyUntil(stop)
	if _, err := seed(); err != nil {
		t.Fatalf("the seed for a copy while the identity is open: %v", err)
	}
	close(stop)
	if got, err := seed(); !errors.Is(err, errTheIdentityWasLocked) || got != "" {
		t.Fatalf("the seed was read after the work was told to end: %v", err)
	}
	phone.writeACopyIfTheOneHereIsBehind(stop)
	if name, _ := theNewestCopyOnTheDevice(t, phone); name != "kept-before-the-founding.iab" {
		t.Fatalf("a copy was written after the work was told to end: %s", name)
	}
	if !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind {
		t.Fatal("the copy from before the founding is no longer said to be behind")
	}
}

// After a copy that could not be written, a comparison that was already
// waiting when it failed does not try again at once: nothing is tried
// before the wait is over, whatever asked in the meantime.
func TestAComparisonAskedForWhileACopyFailedWaitsLikeTheNextTry(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour)
	phone, _, _, _, _, _ := aPhoneThatFoundsAnOrganisation(t)
	k := &phone.copyKeeper
	k.mu.Lock()
	if k.soon != nil {
		k.soon.Stop()
		k.soon = nil
	}
	k.mu.Unlock()

	// Something asks while the copy is being written, and the comparison is
	// set for a moment from now. Then the copy fails.
	phone.compareTheCopyOnThisDeviceAfter(50*time.Millisecond, true)
	wait := 700 * time.Millisecond
	k.mu.Lock()
	k.notBefore = time.Now().Add(wait)
	notBefore := k.notBefore
	k.mu.Unlock()

	// One that was already waiting its turn behind the copy that failed
	// does not try either.
	phone.writeACopyIfTheOneHereIsBehind(make(chan struct{}))
	if _, err := phone.theSeedForACopyUntil(make(chan struct{}))(); !errors.Is(err, errTheNextTryIsNotDue) {
		t.Fatalf("the seed for a copy was given inside the wait: %v", err)
	}

	time.Sleep(300 * time.Millisecond) // the comparison's moment has come and gone
	if name, _ := theNewestCopyOnTheDevice(t, phone); name != "kept-before-the-founding.iab" {
		t.Fatalf("a copy was tried %s into a wait of %s: %s", 300*time.Millisecond, wait, name)
	}
	k.mu.Lock()
	waiting, due := k.soon != nil, k.due
	k.mu.Unlock()
	if !waiting || due.Before(notBefore) {
		t.Fatalf("the next try is waiting=%v for %s, before %s", waiting, due, notBefore)
	}
	// And when the wait is over the copy is written, with nobody asking.
	afterAPass(t, "the copy was written once the wait was over", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != "kept-before-the-founding.iab"
	})
}

// A message that comes in on the public route, from another Identity Agent,
// and leads to a change of what only a backup brings back, leads to a copy:
// the message is answered before its work is done, in the background, so
// nothing about the request itself can be what asks.
func TestAMessageThatComesInAndChangesWhatACopyMustHoldLeadsToACopy(t *testing.T) {
	theCopyIsComparedAfter(t, 50*time.Millisecond)
	phone, _, person, a, _, _ := aPhoneThatFoundsAnOrganisation(t)
	afterAPass(t, "the copy after the founding was written", func() bool {
		return !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind
	})
	before, _ := theNewestCopyOnTheDevice(t, phone)
	time.Sleep(1100 * time.Millisecond) // a copy is named to the second

	// Another Identity Agent the phone's person has as a peer, reaching the
	// phone at its own router's public route.
	sender, senderAID, _, _ := twoAgents(t)
	withLog(t, sender)
	route := httptest.NewServer(phone.buildRouter())
	t.Cleanup(route.Close)
	senderKeys, err := sender.keySetFor(senderAID)
	if err != nil {
		t.Fatal(err)
	}
	senderDID, _ := senderKeys.DID()
	phoneKeys, err := phone.keySetFor(person)
	if err != nil {
		t.Fatal(err)
	}
	phoneDID, _ := phoneKeys.DID()
	didcommMu.Lock()
	peers := sender.peersInTest()
	peers[person] = peerRecord{DID: *phoneDID, Endpoint: route.URL + "/didcomm"}
	_ = sender.savePeers(peers)
	peers = phone.peersInTest()
	peers[senderAID] = peerRecord{DID: *senderDID}
	_ = phone.savePeers(peers)
	didcommMu.Unlock()
	ownerRecordsLocalPeer(t, sender, route.URL)
	phone.KeriDriver = historyEngine()
	if err := phone.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: senderAID, KEL: inceptionCommittingTo(t, senderAID, senderKeys), KelVerified: true, CurrentPublicKey: fixtureKey,
	}); err != nil {
		t.Fatal(err)
	}

	// What the message leads to, done by whatever handles it once it has
	// been answered: here, an owner identity's log is marked as holding two
	// events at one place.
	handled := make(chan struct{})
	phone.OnInboundDIDComm(func(_, from, _ string, _ json.RawMessage, _ string) {
		defer close(handled)
		if from != senderAID {
			t.Errorf("the message is from %s, not the peer", from)
		}
		if err := phone.DataStore.MarkMachineOwnerIdentityDuplicitous(a.OwnerAID, 1); err != nil {
			t.Error(err)
		}
	})
	if _, status, err := sender.SendDIDCommMessage(senderAID, person, didcomm.TypeNotification, []byte(`{"title":"hello"}`)); err != nil || status != http.StatusAccepted {
		t.Fatalf("the message was not taken on the public route: %d %v", status, err)
	}
	select {
	case <-handled:
	case <-time.After(10 * time.Second):
		t.Fatal("the message was taken and never handled")
	}
	afterAPass(t, "a copy was written after a message that came in changed what it must hold", func() bool {
		name, _ := theNewestCopyOnTheDevice(t, phone)
		return name != before && !backupStatusAtTheDevice(t, phone).CopyOnDeviceIsBehind
	})
}
