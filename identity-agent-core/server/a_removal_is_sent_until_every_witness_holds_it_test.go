package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// threeWitnessesOfALog is an Identity Agent whose identity names three witnesses,
// each a real one reached over HTTP, and asks for two of them.
type threeWitnessesOfALog struct {
	*witnessedOwnLog
	peers [3]*peerAgent
}

func aLogThreeWitnessesHold(t *testing.T) *threeWitnessesOfALog {
	t.Helper()
	w := &threeWitnessesOfALog{}
	var keys []string
	for i := range w.peers {
		w.peers[i] = startPeer(t, fmt.Sprintf("witness%d", i))
		keys = append(keys, w.peers[i].witnessKey)
	}
	s := foundOnDerivedKeysAsking(t, keys, 2)
	s.WitnessService = aWitnessServiceFor(t, s)
	w.witnessedOwnLog = &witnessedOwnLog{s: s, aid: s.thisIdentityAgentsIdentifier(), peer: w.peers[0]}
	w.wired(t, s)
	for i, p := range w.peers {
		p.willWitnessFor(t, w.aid)
		if err := s.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: witnessContact(i), WitnessKey: p.witnessKey}); err != nil {
			t.Fatal(err)
		}
		w.reaches(t, i, true)
	}
	return w
}

func witnessContact(i int) string { return fmt.Sprintf("EWitnessContact%d", i) }

// reaches says whether witness i can be reached from here on.
func (w *threeWitnessesOfALog) reaches(t *testing.T, i int, can bool) {
	t.Helper()
	at := "http://127.0.0.1:1"
	if can {
		at = w.peers[i].base
	}
	if err := w.s.DataStore.SaveContact(store.ContactRecord{AID: witnessContact(i), OobiURL: at, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
}

// holdAll is whether each of the witnesses given holds the whole kept log.
func (w *threeWitnessesOfALog) holdAll(peers ...int) bool {
	kept, _ := w.s.DataStore.GetEvents(w.aid)
	for _, i := range peers {
		if held, _ := w.peers[i].svc.Store.GetKelEvents(w.aid); len(held) != len(kept) {
			return false
		}
	}
	return true
}

func grantsTheMachine(t *testing.T, s *CoreServer, g ControllerGrant) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local("POST", "/api/controllers",
		`{"controller_aid":"`+g.ControllerAID+`","public_key":"`+g.PublicKey+`","label":"the laptop","grade":"enrolled","approval_note":"locked","agent_aid":"`+s.thisIdentityAgentsIdentifier()+`"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("granting: %d %s", rec.Code, rec.Body)
	}
}

// removesTheMachine removes a machine through the route and returns where the
// answer says the removal stands.
func removesTheMachine(t *testing.T, s *CoreServer, aid string) machineRemoval {
	t.Helper()
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local("DELETE", "/api/controllers/"+aid, ""))
	var out struct {
		OK      bool            `json:"ok"`
		Removal *machineRemoval `json:"removal"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || !out.OK || out.Removal == nil {
		t.Fatalf("removing: %d %s", rec.Code, rec.Body)
	}
	return *out.Removal
}

// listedRemovals is the removals the machines list gives.
func listedRemovals(t *testing.T, s *CoreServer) []machineRemoval {
	t.Helper()
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local("GET", "/api/controllers", ""))
	var out struct {
		Removals *[]machineRemoval `json:"removals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || out.Removals == nil {
		t.Fatalf("listing: %d %s", rec.Code, rec.Body)
	}
	return *out.Removals
}

// heldByNow waits until the machines list says the one removal is held by so
// many of the three, and returns it.
func (w *threeWitnessesOfALog) heldByNow(t *testing.T, by int) machineRemoval {
	t.Helper()
	var last machineRemoval
	afterAPass(t, fmt.Sprintf("the removal is listed as held by %d of 3", by), func() bool {
		all := listedRemovals(t, w.s)
		if len(all) != 1 {
			t.Fatalf("%d removals are listed, want the one", len(all))
		}
		last = all[0]
		return last.Held != nil && last.Held.By == by
	})
	return last
}

// A removal two of three witnesses hold is held to the threshold and still not
// finished: the owner is told it is held by 2 of 3 and which one is missing,
// and it goes on being sent until the third holds it too.
func TestARemovalIsSentUntilEveryWitnessHoldsItAndTheOwnerIsToldHowManyDo(t *testing.T) {
	w := aLogThreeWitnessesHold(t)
	g := aGrant(GradeEnrolled)
	grantsTheMachine(t, w.s, g)
	afterAPass(t, "all three witnesses hold the grant", func() bool { return w.holdAll(0, 1, 2) })
	if got := listedRemovals(t, w.s); len(got) != 0 {
		t.Fatalf("removals are listed before any machine is removed: %+v", got)
	}

	w.reaches(t, 2, false)
	answer := removesTheMachine(t, w.s, g.ControllerAID)
	if answer.State != removalInTheLog || answer.Held == nil || answer.Held.Of != 3 || answer.Held.Threshold != 2 || answer.Held.ByAll {
		t.Fatalf("the removal's answer does not say how many of the three hold it: %+v (%+v)", answer, answer.Held)
	}
	two := w.heldByNow(t, 2)
	if two.Held.ByAll || !slices.Equal(two.Held.WaitingFor, []string{w.peers[2].witnessKey}) {
		t.Fatalf("held by two of three, the removal is listed as %+v", two.Held)
	}
	if two.ControllerAID != g.ControllerAID || two.Label != "the laptop" {
		t.Fatalf("the removal does not say which machine it is of: %+v", two)
	}

	// Every tick sends it on, though the threshold was met long since.
	w.reaches(t, 2, true)
	w.s.witnessOwnLog()
	three := w.heldByNow(t, 3)
	if !three.Held.ByAll || len(three.Held.WaitingFor) != 0 || !w.holdAll(0, 1, 2) {
		t.Fatalf("held by all three, the removal is listed as %+v", three.Held)
	}

	// Granted again, it is a machine that may act, and no longer a removal.
	grantsTheMachine(t, w.s, g)
	if got := listedRemovals(t, w.s); len(got) != 0 {
		t.Fatalf("a machine granted again is still listed as removed: %+v", got)
	}
}

// refusesCredentialEvents is a store that, while refusing, keeps no event of a
// credential's log and, where refusingAll, no change of a credential's status,
// as one whose disk is full does not.
type refusesCredentialEvents struct {
	*store.SQLiteStore
	refusing, refusingAll atomic.Bool
}

func (r *refusesCredentialEvents) UpdateCredentialStatus(said, status string) error {
	if r.refusingAll.Load() {
		return errors.New("the disk is full")
	}
	return r.SQLiteStore.UpdateCredentialStatus(said, status)
}

func (r *refusesCredentialEvents) KeepCredentialEvent(ev store.CredentialTELEvent, anchor *store.EventRecord) error {
	if r.refusing.Load() || r.refusingAll.Load() {
		return errors.New("the disk is full")
	}
	return r.SQLiteStore.KeepCredentialEvent(ev, anchor)
}

// A machine removed while its revocation cannot be written stops at once, and
// the owner is told the removal is not in the key log. It is written on a later
// tick, once, and then sent like any other.
func TestARemovalThatCouldNotBeWrittenIsWrittenLaterAndSent(t *testing.T) {
	w := aLogThreeWitnessesHold(t)
	disk := &refusesCredentialEvents{SQLiteStore: w.s.DataStore.(*store.SQLiteStore)}
	replaceStore(t, w.s, disk)
	g := aGrant(GradeEnrolled)
	grantsTheMachine(t, w.s, g)
	before, _ := w.s.DataStore.GetEvents(w.aid)

	disk.refusing.Store(true)
	answer := removesTheMachine(t, w.s, g.ControllerAID)
	if answer.State != removalNotInTheLog || answer.Held != nil {
		t.Fatalf("a removal that is not in the key log is answered as %+v", answer)
	}
	if _, listed, _ := w.s.controllers().Get(g.ControllerAID); listed {
		t.Fatal("the machine still stands because its removal could not be written")
	}
	w.s.recordRemovalsNotInTheLog()
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalNotInTheLog {
		t.Fatalf("while it cannot be written the removal is listed as %+v", got)
	}

	disk.refusing.Store(false)
	afterAPass(t, "all three witnesses hold the grant", func() bool { return w.holdAll(0, 1, 2) })
	w.s.tick()
	if got := w.heldByNow(t, 3); got.State != removalInTheLog || !got.Held.ByAll {
		t.Fatalf("once it can be written the removal is listed as %+v (%+v)", got, got.Held)
	}
	w.s.tick()
	after, _ := w.s.DataStore.GetEvents(w.aid)
	if len(after) != len(before)+1 {
		t.Fatalf("the removal added %d events to the key log, want one", len(after)-len(before))
	}
}

// Nothing is written at a place where the witnesses may already hold another
// event: while they cannot be read, the removal waits.
func TestARemovalIsNotWrittenLateWhileTheWitnessesCannotBeRead(t *testing.T) {
	w := aLogThreeWitnessesHold(t)
	disk := &refusesCredentialEvents{SQLiteStore: w.s.DataStore.(*store.SQLiteStore)}
	replaceStore(t, w.s, disk)
	g := aGrant(GradeEnrolled)
	grantsTheMachine(t, w.s, g)
	disk.refusing.Store(true)
	removesTheMachine(t, w.s, g.ControllerAID)
	disk.refusing.Store(false)
	before, _ := w.s.DataStore.GetEvents(w.aid)

	w.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return nil, errors.New("too few witnesses answered")
	}
	w.s.recordRemovalsNotInTheLog()
	if after, _ := w.s.DataStore.GetEvents(w.aid); len(after) != len(before) {
		t.Fatal("the removal was written though what the witnesses hold could not be read")
	}
}

// Where the identity's key is on another device, the removal waits for that
// device to sign it, and the owner is told so.
func TestARemovalTheDeviceHasYetToSignSaysSo(t *testing.T) {
	c := newTwoCores(t)
	g := grantFor(5, GradeEnrolled)
	if rec := c.requester.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rec.Code, rec.Body)
	}
	c.signAll(t)
	kept, _, _ := c.requester.s.controllers().Get(g.ControllerAID)
	if kept.CredentialSAID == "" {
		t.Fatal("the machine was not granted, so this proves nothing")
	}
	if err := c.requester.s.revokeController(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	r, err := c.requester.s.removalOf(g.ControllerAID)
	if err != nil || r.State != removalWaitsForTheDevice || r.Withdrawal == "" || r.Held != nil {
		t.Fatalf("a removal the device has not signed is %+v (%v)", r, err)
	}
	c.requester.s.recordRemovalsNotInTheLog()
	c.signAll(t)
	if r, err = c.requester.s.removalOf(g.ControllerAID); err != nil || r.State != removalInTheLog {
		t.Fatalf("a removal the device signed is %+v (%v)", r, err)
	}
}

// A machine that never held a grant leaves nothing for a witness to hold.
func TestARemovalOfAMachineWithNoGrantSaysThereIsNothingToHold(t *testing.T) {
	w := newControllerWorld(t)
	if r, err := w.s.removalOf("BNeverGranted"); err != nil || r.State != removalHasNoGrant || r.Held != nil {
		t.Fatalf("%+v (%v)", r, err)
	}
}

// aMachineGranted is an Identity Agent of three witnesses that has granted a
// machine, with every witness holding that grant.
func aMachineGranted(t *testing.T) (*threeWitnessesOfALog, *refusesCredentialEvents, ControllerGrant) {
	t.Helper()
	w := aLogThreeWitnessesHold(t)
	disk := &refusesCredentialEvents{SQLiteStore: w.s.DataStore.(*store.SQLiteStore)}
	replaceStore(t, w.s, disk)
	g := aGrant(GradeEnrolled)
	grantsTheMachine(t, w.s, g)
	afterAPass(t, "all three witnesses hold the grant", func() bool { return w.holdAll(0, 1, 2) })
	return w, disk, g
}

// Whatever keeps the withdrawal of a removed machine's grant from being
// recorded, the removal itself is on record with the machine's going: it is
// never answered as a machine that held no grant, and a tick finishes it.
func TestARemovalIsNotLostWhereNothingAfterItCouldBeRecorded(t *testing.T) {
	t.Run("the store keeps nothing", func(t *testing.T) {
		w, disk, g := aMachineGranted(t)
		disk.refusingAll.Store(true)
		if got := removesTheMachine(t, w.s, g.ControllerAID); got.State != removalNotInTheLog {
			t.Fatalf("the removal is answered as %+v", got)
		}
		w.s.tick()
		if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalNotInTheLog {
			t.Fatalf("while nothing can be kept the removals are %+v", got)
		}
		disk.refusingAll.Store(false)
		w.finishesTheRemoval(t)
	})
	t.Run("stopped before the grant was withdrawn", func(t *testing.T) {
		w, _, g := aMachineGranted(t)
		if err := w.s.controllers().Revoke(g.ControllerAID); err != nil {
			t.Fatal(err)
		}
		if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalNotInTheLog {
			t.Fatalf("the removals are %+v", got)
		}
		w.finishesTheRemoval(t)
	})
}

// A removal still to be recorded is one after an earlier version, which does not
// know when it was made, has written the file.
func TestARemovalStillToBeRecordedOutlivesAnEarlierVersionWritingTheFile(t *testing.T) {
	w, _, g := aMachineGranted(t)
	if err := w.s.controllers().Revoke(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	file := w.s.controllers().path()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rows map[string]map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		delete(row, "removed_at")
	}
	raw, _ = json.Marshal(rows)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w.finishesTheRemoval(t)
}

// finishesTheRemoval is that a tick writes the one removal, all three witnesses
// come to hold it, and nothing is left recorded as still to do.
func (w *threeWitnessesOfALog) finishesTheRemoval(t *testing.T) {
	t.Helper()
	before, _ := w.s.DataStore.GetEvents(w.aid)
	w.s.tick()
	if got := w.heldByNow(t, 3); got.State != removalInTheLog || !got.Held.ByAll {
		t.Fatalf("the removal is listed as %+v", got)
	}
	w.s.tick()
	if after, _ := w.s.DataStore.GetEvents(w.aid); len(after) != len(before)+1 {
		t.Fatalf("the removal added %d events to the key log, want one", len(after)-len(before))
	}
	if left, err := w.s.controllers().Removed(); err != nil || len(left) != 0 {
		t.Fatalf("still recorded as to do: %+v (%v)", left, err)
	}
	if all, err := w.s.controllers().All(); err != nil || len(all) != 0 {
		t.Fatalf("machines that may act: %+v (%v)", all, err)
	}
}

// A removal whose event was set aside from the key log is written into it
// again, by the same revocation.
func TestARemovalSetAsideFromTheLogIsWrittenAgain(t *testing.T) {
	w, _, g := aMachineGranted(t)
	for i := range w.peers {
		w.reaches(t, i, false)
	}
	r := removesTheMachine(t, w.s, g.ControllerAID)
	before, _ := w.s.DataStore.GetEvents(w.aid)
	if err := w.s.DataStore.SetAsideEventsFrom(w.aid, len(before)-1); err != nil {
		t.Fatal(err)
	}
	if err := w.s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalNotInTheLog {
		t.Fatalf("set aside, the removals are %+v", got)
	}
	w.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) { return nil, nil }
	w.s.recordRemovalsNotInTheLog()
	w.s.recordRemovalsNotInTheLog()
	after, _ := w.s.DataStore.GetEvents(w.aid)
	if len(after) != len(before) || after[len(after)-1].CesrSignature == "" {
		t.Fatalf("%d events, want the %d there were, the last one signed", len(after), len(before))
	}
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalInTheLog || got[0].Credential != r.Credential {
		t.Fatalf("written again, the removals are %+v", got)
	}
}

// What the witnesses hold is asked at that moment: a check made before does not
// answer for it.
func TestARemovalIsNotWrittenLateOnACheckMadeBefore(t *testing.T) {
	w, disk, g := aMachineGranted(t)
	disk.refusing.Store(true)
	removesTheMachine(t, w.s, g.ControllerAID)
	disk.refusing.Store(false)
	if err := w.s.theLogKeptHereIsLevel(); err != nil {
		t.Fatal(err)
	}
	before, _ := w.s.DataStore.GetEvents(w.aid)
	w.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return nil, errors.New("too few witnesses answered")
	}
	w.s.recordRemovalsNotInTheLog()
	if after, _ := w.s.DataStore.GetEvents(w.aid); len(after) != len(before) {
		t.Fatal("the removal was written on a check made before")
	}
	if err := w.s.theLogKeptHereIsLevel(); err != nil {
		t.Fatalf("a removal still to be written stopped every machine being admitted: %v", err)
	}
}

// A machine removed twice, whose first removal is not in the key log, is listed
// by that one: it is the one no witness can hold yet.
func TestAMachineRemovedTwiceIsListedByTheRemovalStillToBeWritten(t *testing.T) {
	w, disk, g := aMachineGranted(t)
	disk.refusing.Store(true)
	first := removesTheMachine(t, w.s, g.ControllerAID)
	disk.refusing.Store(false)
	grantsTheMachine(t, w.s, g)
	if second := removesTheMachine(t, w.s, g.ControllerAID); second.Credential != first.Credential || second.State != removalNotInTheLog {
		t.Fatalf("the removal is answered as %+v, want the one of %s", second, first.Credential)
	}
	w.s.recordRemovalsNotInTheLog()
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalInTheLog {
		t.Fatalf("once both are written the removals are %+v", got)
	}
}

// A grant whose own event is no longer in the key log grants nothing there, so
// its removal leaves nothing to write or to hold.
func TestARemovalOfAGrantSetAsideFromTheLogLeavesNothingToHold(t *testing.T) {
	w, _, g := aMachineGranted(t)
	for i := range w.peers {
		w.reaches(t, i, false)
	}
	removesTheMachine(t, w.s, g.ControllerAID)
	all, _ := w.s.DataStore.GetEvents(w.aid)
	if err := w.s.DataStore.SetAsideEventsFrom(w.aid, len(all)-2); err != nil {
		t.Fatal(err)
	}
	if err := w.s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	w.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) { return nil, nil }
	w.s.recordRemovalsNotInTheLog()
	if after, _ := w.s.DataStore.GetEvents(w.aid); len(after) != len(all)-2 {
		t.Fatalf("%d events, want %d: something was written", len(after), len(all)-2)
	}
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].State != removalHasNoGrant {
		t.Fatalf("the removals are %+v", got)
	}
}

// A machine removed, granted again and removed again is one removal: its last.
func TestAMachineRemovedTwiceIsListedByItsLastRemoval(t *testing.T) {
	w, _, g := aMachineGranted(t)
	first := removesTheMachine(t, w.s, g.ControllerAID)
	grantsTheMachine(t, w.s, g)
	second := removesTheMachine(t, w.s, g.ControllerAID)
	if first.Credential == second.Credential {
		t.Fatal("the same grant was removed twice, so this proves nothing")
	}
	if got := listedRemovals(t, w.s); len(got) != 1 || got[0].Credential != second.Credential {
		t.Fatalf("the removals are %+v, want the one of %s", got, second.Credential)
	}
}

// A removal that was to be written here, where the key has since moved to
// another device, is asked of that device.
func TestARemovalNotWrittenBeforeTheKeyMovedIsAskedOfTheDevice(t *testing.T) {
	c := newTwoCores(t)
	g := grantFor(5, GradeEnrolled)
	if rec := c.requester.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rec.Code, rec.Body)
	}
	c.signAll(t)
	s := c.requester.s
	kept, _, _ := s.controllers().Get(g.ControllerAID)
	if err := s.controllers().Revoke(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.UpdateCredentialStatus(kept.CredentialSAID, "revoked"); err != nil {
		t.Fatal(err)
	}
	s.recordRemovalsNotInTheLog()
	c.signAll(t)
	if r, err := s.removalOf(g.ControllerAID); err != nil || r.State != removalInTheLog {
		t.Fatalf("the removal is %+v (%v)", r, err)
	}
}

// A witness that a rotation took out before it held the removal is said to be
// replaced: it may never hold it, and the count alone would look unfinished for
// good.
func TestAWitnessReplacedBeforeItHeldTheRemovalIsSaidToBe(t *testing.T) {
	w, _, g := aMachineGranted(t)
	w.reaches(t, 2, false)
	removesTheMachine(t, w.s, g.ControllerAID)
	if two := w.heldByNow(t, 2); len(two.Held.Replaced) != 0 {
		t.Fatalf("a witness still named is said to be replaced: %+v", two.Held)
	}
	keys, err := w.s.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	rot, err := w.s.KeriDriver.Rotate(drivers.RotationRequest{Name: w.aid, NewPublicKey: keys.Current, NewNextPublicKey: keys.Next,
		CutWitnesses: []string{w.peers[2].witnessKey}, Toad: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s.recordOwnRotation(rot); err != nil {
		t.Fatal(err)
	}
	got := listedRemovals(t, w.s)
	if len(got) != 1 || got[0].Held == nil || got[0].Held.ByAll || !slices.Equal(got[0].Held.Replaced, []string{w.peers[2].witnessKey}) {
		t.Fatalf("the removals are %+v", got)
	}
}
