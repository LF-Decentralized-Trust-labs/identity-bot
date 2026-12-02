package watcher

import (
	"sync"
	"testing"
	"time"
)

// An alert's time is kept to the second. A rival log refused, its alert
// resolved, and the same rival presented again within that second asks for an
// alert with the identity of the resolved one. The resolved alert holds
// nothing, so it must not be handed back as the alert kept: a new open one is
// stored, and the log kept first is held again.
func TestAnAlertResolvedInTheSameSecondIsNotHandedBackAsTheOpenAlert(t *testing.T) {
	ws, _ := migratedWatcher(t)
	fixed := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	ws.Now = func() time.Time { return fixed }
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	first := verifying(t, ws, rival)
	if !first.Blocked || first.duplicityAlert == nil {
		t.Fatalf("the rival log was not refused with an alert: %+v", first)
	}
	if err := ws.ResolveAlert(first.duplicityAlert.ID, "confirmed with them"); err != nil {
		t.Fatal(err)
	}

	again := verifying(t, ws, rival)
	if !again.Blocked {
		t.Fatalf("the rival log presented again was not refused: %+v", again)
	}
	if again.duplicityAlert == nil || again.duplicityAlert.ID == first.duplicityAlert.ID || again.duplicityAlert.Resolved {
		t.Fatalf("the alert handed back is not a new open one: %+v (the resolved one is %d)",
			again.duplicityAlert, first.duplicityAlert.ID)
	}
	open := openDuplicityAlerts(t, ws, honest.AID)
	if len(open) != 1 || open[0].ID != again.duplicityAlert.ID || open[0].Evidence == "" {
		t.Fatalf("the open duplicity alerts are %+v, want the new one with its evidence", open)
	}
	if !open[0].DetectedAt.Equal(fixed.Add(time.Second)) {
		t.Fatalf("the new alert is kept under %s, want the second after the resolved one", open[0].DetectedAt)
	}
	if res := verifying(t, ws, honest); !res.Blocked || res.OK {
		t.Fatalf("the log kept first came back %q with the rival refused a moment before", res.OverallOutcome)
	}

	// The same holds for an alert about a watcher: flagged, resolved and
	// flagged again in one second, it is open again.
	at := fixed.Add(time.Hour)
	flagged := DuplicityAlert{
		AID: honest.AID, SequenceNum: 2, OurDigest: "ours", TheirDigest: "theirs",
		SourceURL: "https://faulty", DetectedAt: at, Kind: AlertKindWatcher,
	}
	id, err := ws.Store.InsertDuplicityAlert(flagged)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Store.ResolveAlert(id, "the watcher was fixed", at); err != nil {
		t.Fatal(err)
	}
	reflagged, err := ws.Store.InsertDuplicityAlert(flagged)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := ws.Store.getAlert(reflagged)
	if err != nil || stored == nil {
		t.Fatalf("the alert about the watcher flagged again was not stored: %+v %v", stored, err)
	}
	if reflagged == id || stored.Resolved {
		t.Fatalf("the watcher flagged again was handed its resolved alert: %+v", stored)
	}
}

// writesAfterAnotherWriter is a store where another writer keeps an alert for
// the same presented log and rival after this caller's read found none and
// before its own write, as two checks of one rival log at once can go.
type writesAfterAnotherWriter struct {
	Store
	once  sync.Once
	other DuplicityAlert
}

func (s *writesAfterAnotherWriter) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	s.once.Do(func() {
		s.other = alert
		s.other.DetectedAt = alert.DetectedAt.Add(-time.Second)
		s.other.SourceURL = "https://the-other-writers-source"
		s.other.Evidence = "the other writer's evidence"
		_, _ = s.Store.InsertDuplicityAlert(s.other)
	})
	return s.Store.InsertDuplicityAlert(alert)
}

// When the store answers a write with the alert another writer kept, what is
// handed back is that alert as it is stored, not what this caller tried to
// write under the other writer's id.
func TestTheAlertHandedBackIsTheOneStored(t *testing.T) {
	ws, _ := aFreshService(t)
	ws.Store = &writesAfterAnotherWriter{Store: ws.Store}

	id, alert, err := ws.recordDuplicity("EStored", 1, "ours", "https://this-callers-source", nil, nil, "this caller's evidence")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := ws.Store.getAlert(id)
	if err != nil || stored == nil {
		t.Fatalf("no alert is stored under the id handed back: %+v %v", stored, err)
	}
	if alert == nil || *alert != *stored {
		t.Fatalf("the alert handed back is %+v, and the one stored is %+v", alert, stored)
	}
	if alert.Evidence != "the other writer's evidence" || alert.SourceURL != "https://the-other-writers-source" {
		t.Fatalf("the alert handed back is not the one the other writer kept: %+v", alert)
	}
	alerts, err := ws.DisclosableAlerts("EStored")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("%d alerts are stored, want the one the other writer kept: %+v", len(alerts), alerts)
	}
}

// An alert can be resolved by another writer at any moment. A write the store
// ignores, because an open alert for the same presented log and rival is
// already there, is answered with that alert in the same transaction as the
// write, so a resolve cannot fall between the two and leave the write with
// neither a row of its own nor one to hand back.
//
// This guards by repetition, not by construction: with the reads outside the
// write's transaction it fails in most runs, and in every run tried under the
// race detector, but not in every run.
func TestAWriteIsAnsweredWithAStoredAlertWhileAlertsAreBeingResolved(t *testing.T) {
	ws, _ := migratedWatcher(t)
	const aid = "EResolvedMeanwhile"
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			alerts, err := ws.Store.listDuplicityAlerts(aid)
			if err != nil {
				continue
			}
			for _, a := range alerts {
				if !a.Resolved {
					_ = ws.Store.ResolveAlert(a.ID, "resolved meanwhile", time.Now())
				}
			}
		}
	}()
	base := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	for i := 0; i < 4000; i++ {
		id, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{
			AID: aid, SequenceNum: 1, OurDigest: "ours", TheirDigest: "theirs",
			DetectedAt: base.Add(time.Duration(i) * time.Second),
		})
		if err != nil {
			close(stop)
			<-done
			t.Fatalf("write %d was left with no answer: %v", i, err)
		}
		if stored, err := ws.Store.getAlert(id); err != nil || stored == nil {
			close(stop)
			<-done
			t.Fatalf("write %d was answered with id %d, which is not stored: %v", i, id, err)
		}
	}
	close(stop)
	<-done
}
