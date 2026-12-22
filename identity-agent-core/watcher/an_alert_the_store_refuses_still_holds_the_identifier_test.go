package watcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// refusesAlerts is a store that takes no alert while it is told not to, for a
// reason that is not worth trying again at once.
type refusesAlerts struct {
	Store
	refusing atomic.Bool
}

func (s *refusesAlerts) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	if s.refusing.Load() {
		return 0, errors.New("the disk is full")
	}
	return s.Store.InsertDuplicityAlert(alert)
}

func watcherRefusingAlerts(t *testing.T) (*Service, *refusesAlerts) {
	t.Helper()
	ws, _ := migratedWatcher(t)
	store := &refusesAlerts{Store: ws.Store}
	store.refusing.Store(true)
	ws.Store = store
	return ws, store
}

// The rival is refused and its alert is not stored. The log kept first must not
// come back confirmed at the next check: it is refused while the alert waits,
// and by the open alert once the store has taken it, until the owner resolves it.
func TestAForkWhoseAlertCannotBeStoredStillHoldsTheIdentifier(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	if res := verifying(t, ws, rival); !res.Blocked {
		t.Fatalf("the rival was let through: %+v", res)
	}
	for range 3 {
		if res := verifying(t, ws, honest); !res.Duplicity() || res.OK {
			t.Fatalf("the log kept first came back %q with the alert not stored", res.OverallOutcome)
		}
	}
	if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != 0 {
		t.Fatalf("control: %d alerts are stored", n)
	}

	store.refusing.Store(false)
	if res := verifying(t, ws, honest); !res.Duplicity() {
		t.Fatalf("the log kept first came back %q once the alert was stored", res.OverallOutcome)
	}
	open := openDuplicityAlerts(t, ws, honest.AID)
	if len(open) != 1 || open[0].Evidence == "" {
		t.Fatalf("the alerts stored are %+v, want the one held, with its proof", open)
	}
	if err := ws.ResolveAlert(open[0].ID, "confirmed with them"); err != nil {
		t.Fatal(err)
	}
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("resolving the alert did not free the identifier: %+v", res)
	}
}

// A standing watcher that agrees with a log frees it from an open alert, but not
// from one that is not stored yet: the owner has not been able to see it.
func TestAWatcherThatAgreesDoesNotFreeAnIdentifierWhoseAlertIsNotStored(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	trusted := newTestWatcherKey(1)
	verifying(t, ws, honest)
	verifying(t, ws, rival)
	ws.L2 = clientTrusting(trusted)
	if err := setStanding(ws, aWatcherHolding(t, &trusted, honest).URL); err != nil {
		t.Fatal(err)
	}
	if res := verifying(t, ws, honest); !res.Duplicity() || res.OK {
		t.Fatalf("the log came back %q with the alert not stored", res.OverallOutcome)
	}
	store.refusing.Store(false)
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("control: the watcher does not free the log from the stored alert: %+v", res)
	}
}

// An alert that comes to be held while a check is under way counts as open in
// that check, and its verdict is not replaced by the check's own.
func TestAnAlertHeldWhileACheckIsUnderWayCountsAsOpen(t *testing.T) {
	ws, _ := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	verifying(t, ws, honest)
	if err := ws.RecordCheck(verifying(t, ws, rival)); err != nil {
		t.Fatal(err)
	}
	silent := []standingAnswer{{outcome: "unavailable"}}
	if a, err := ws.forkedByOpenAlert(context.Background(), presenting(t, honest, SourceOOBI), silent, 2); err != nil || a == nil {
		t.Fatalf("the alert held was not counted: %v, %v", a, err)
	}
	if err := ws.RecordCheck(&VerifyKelResult{AID: honest.AID, OverallOutcome: "unreadable"}); err != nil {
		t.Fatal(err)
	}
	if c, err := ws.Store.getContactCheck(honest.AID); err != nil || c == nil || c.Verdict != VerdictDuplicity {
		t.Fatalf("the check kept is now %+v, %v", c, err)
	}
}

// An alert nobody's check writes is written by the loop.
func TestTheLoopWritesTheAlertsHeld(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	verifying(t, ws, honest)
	verifying(t, ws, rival)
	stop := startPruneLoop(ws, time.Hour, time.Millisecond)
	defer stop()
	store.refusing.Store(false)
	for end := time.Now().Add(30 * time.Second); len(openDuplicityAlerts(t, ws, honest.AID)) == 0; {
		if time.Now().After(end) {
			t.Fatal("the alert was not written")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A fork a witness showed is reported once, when its alert is stored, whoever
// stores it, and holds the identifier before that.
func TestAWitnessedForkWhoseAlertCannotBeStoredIsReportedOnceItIs(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	hm, rm := honest.Messages(), rival.Messages()
	var reported atomic.Int32
	ws.OnEvent = func(kind string, payload map[string]interface{}) {
		if kind == "kel_duplicity_detected" && payload["reason"] == "two validly signed events at place 2 of this key log, one of them held by a witness" {
			reported.Add(1)
		}
	}
	for range 20 {
		if fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); err == nil || fresh {
			t.Fatalf("the alert was said to be kept (%v, %v)", fresh, err)
		}
	}
	if n := len(ws.heldFor(honest.AID)); n != 1 {
		t.Fatalf("one fork is held %d times", n)
	}
	if res := verifying(t, ws, honest); res.OK {
		t.Fatalf("the identifier was not held: %+v", res)
	}
	if reported.Load() != 0 {
		t.Fatal("an alert that is not stored was reported")
	}
	store.refusing.Store(false)
	ws.writeEveryHeldAlert()
	if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != 1 || reported.Load() != 1 {
		t.Fatalf("%d alerts are stored and %d were reported, want one of each", n, reported.Load())
	}
	if fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); err != nil || fresh || reported.Load() != 1 {
		t.Fatalf("the fork was reported again: %v %v, %d times", fresh, err, reported.Load())
	}
}

// A recovery rotation whose alert is not stored yet still stands over the log.
func TestARecoveryWhoseAlertCannotBeStoredIsStillProven(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	base, stale, recovered := aRecoveryAfterATheft(t)
	place := base.Len()
	sm, rm := stale.Messages(), recovered.Messages()
	if _, err := ws.RecordProvenRecovery(base.AID, sm[:place], sm[place], rm[place], "BWitness"); err == nil {
		t.Fatal("control: the alert was stored")
	}
	for _, when := range []string{"held", "stored"} {
		proven, err := ws.RecoveriesProvenOf(base.AID)
		if err != nil || len(proven) != 1 || proven[0].Place != place || proven[0].Rotation != recovered.SAID(place) {
			t.Fatalf("%s: the recoveries proven are %+v, %v", when, proven, err)
		}
		store.refusing.Store(false)
		ws.writeEveryHeldAlert()
	}
	if n := len(ws.heldFor(base.AID)); n != 0 {
		t.Fatalf("%d alerts are still held after the store took them", n)
	}
}

// An alert about a watcher holds nothing up while it waits, and is kept later.
func TestAnAlertAboutAWatcherThatCannotBeStoredHoldsNothingUp(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, _ := twoHistories(t)
	other, _ := twoHistories(t) // another identity's log
	trusted := newTestWatcherKey(1)
	w := aWatcherHolding(t, &trusted, other)
	ws.L2 = clientTrusting(trusted)
	ws.flagWatcher(context.Background(), honest.AID, 2, "ours", standingAnswer{w: StandingWatcher{URL: w.URL}}, "why", FaultLogDoesNotVerify, false)
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("an alert about a watcher held the contact: %+v", res)
	}
	store.refusing.Store(false)
	verifying(t, ws, honest)
	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil || len(alerts) != 1 || alerts[0].Kind != AlertKindWatcher {
		t.Fatalf("the alerts stored are %+v, %v", alerts, err)
	}
}

// refusesOneKind is a store that takes no alert of one kind.
type refusesOneKind struct {
	Store
	kind string
}

func (s *refusesOneKind) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	if alert.Kind == s.kind {
		return 0, errors.New("this row is refused")
	}
	return s.Store.InsertDuplicityAlert(alert)
}

// One alert the store goes on refusing does not keep the ones after it waiting.
func TestAnAlertThatIsRefusedDoesNotKeepTheNextOneWaiting(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	verifying(t, ws, honest)
	ws.flagWatcher(context.Background(), honest.AID, 2, "ours", standingAnswer{w: StandingWatcher{URL: "https://w.example"}}, "why", FaultLogDoesNotVerify, false)
	verifying(t, ws, rival)
	if n := len(ws.heldFor(honest.AID)); n != 2 {
		t.Fatalf("control: %d alerts are held", n)
	}
	ws.Store = &refusesOneKind{Store: store.Store, kind: AlertKindWatcher}
	ws.writeEveryHeldAlert()
	if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != 1 {
		t.Fatalf("%d duplicity alerts are stored, want the one behind the refused one", n)
	}
	if n := len(ws.heldFor(honest.AID)); n != 1 {
		t.Fatalf("%d alerts are still held, want the refused one", n)
	}
}

// Stopping the pruning writes what is still held, so an orderly stop loses none.
func TestStoppingThePruneLoopWritesTheAlertsStillHeld(t *testing.T) {
	ws, store := watcherRefusingAlerts(t)
	honest, rival := twoHistories(t)
	verifying(t, ws, honest)
	verifying(t, ws, rival)
	stop := StartPruneLoop(ws, time.Hour)
	store.refusing.Store(false)
	stop()
	if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != 1 {
		t.Fatalf("%d alerts are stored after the loop was stopped, want one", n)
	}
}
