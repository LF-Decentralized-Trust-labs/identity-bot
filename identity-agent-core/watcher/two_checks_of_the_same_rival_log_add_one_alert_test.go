package watcher

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// secondInsertAfterFirst lets both checks pass the read at the top of the
// attempt. It then releases the first write, and the second only once the
// first has committed, so both writes reach the store and only the index for
// one open alert can stop the second.
type secondInsertAfterFirst struct {
	Store
	mu        sync.Mutex
	arrived   int
	both      chan struct{}
	firstDone chan struct{}
}

func (s *secondInsertAfterFirst) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	s.mu.Lock()
	s.arrived++
	order := s.arrived
	if s.arrived == 2 {
		close(s.both)
	}
	s.mu.Unlock()
	<-s.both
	if order == 1 {
		id, err := s.Store.InsertDuplicityAlert(alert)
		close(s.firstDone)
		return id, err
	}
	<-s.firstDone
	return s.Store.InsertDuplicityAlert(alert)
}

// Two checks of the same rival log can both pass the pre-insert read and then
// write in different seconds. One open alert is enough, and resolving that one
// must free the log.
//
// One service keeps an alert one caller at a time (keepAlertOnTwoEvents), so
// the two checks here are made by two services over one store, as two
// processes over one database are: there only the store's index for one open
// alert stops the second write.
func TestTwoChecksOfTheSameRivalLogAddOneAlertAndOneResolveFreesTheLog(t *testing.T) {
	ws, _ := migratedWatcher(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}

	var ticks atomic.Int64
	base := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	ws.Now = func() time.Time { return base.Add(time.Duration(ticks.Add(1)) * time.Second) }
	ws.Store = &secondInsertAfterFirst{Store: ws.Store, both: make(chan struct{}), firstDone: make(chan struct{})}
	other := NewService(ws.Store)
	other.Now = ws.Now

	in := presenting(t, rival, SourceOOBI)
	type outcome struct {
		res *VerifyKelResult
		err error
	}
	done := make(chan outcome, 2)
	for _, svc := range []*Service{ws, other} {
		go func() {
			res, err := svc.VerifyKel(context.Background(), in)
			done <- outcome{res: res, err: err}
		}()
	}
	for range 2 {
		got := <-done
		if got.err != nil {
			t.Fatal(got.err)
		}
		if !got.res.Blocked {
			t.Fatalf("a concurrent check of the rival log got through: %+v", got.res)
		}
	}

	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	var open []DuplicityAlert
	for _, a := range alerts {
		if isDuplicity(a) && !a.Resolved {
			open = append(open, a)
		}
	}
	if len(open) != 1 {
		t.Fatalf("%d open duplicity alerts after two concurrent checks, want one: %+v", len(open), alerts)
	}
	if err := ws.ResolveAlert(open[0].ID, "confirmed with them"); err != nil {
		t.Fatal(err)
	}
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("resolving the one alert left the log held: %s", res.Reason)
	}
}
