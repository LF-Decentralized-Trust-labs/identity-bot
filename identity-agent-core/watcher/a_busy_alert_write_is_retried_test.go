package watcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"identity-agent-core/sqlitedb"
)

// aBusyDatabase is what the driver returns for a write to a database another
// connection has locked, made by one.
func aBusyDatabase(t *testing.T) error {
	t.Helper()
	_, db, path := aStoreThatDoesNotWait(t)
	released := writeLockHeld(t, path, 50*time.Millisecond)
	_, err := db.Exec(`INSERT INTO watcher_config (key, value) VALUES ('k', 'v')`)
	<-released
	if !sqlitedb.IsBusy(err) {
		t.Fatalf("a write to a locked database was answered %v", err)
	}
	return err
}

// busyInserts are inserts that fail with a busy database for the first n calls,
// then go to the real store.
type busyInserts struct {
	Store
	mu    sync.Mutex
	left  int
	calls int
	busy  error
}

func (s *busyInserts) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	s.mu.Lock()
	s.calls++
	busy := s.left > 0
	if busy {
		s.left--
	}
	s.mu.Unlock()
	if busy {
		return 0, s.busy
	}
	return s.Store.InsertDuplicityAlert(alert)
}

func (s *busyInserts) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// A busy alert write is tried again, and the check is refused meanwhile.
func TestABusyAlertWriteIsTriedAgain(t *testing.T) {
	ws, _ := migratedWatcher(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	store := &busyInserts{Store: ws.Store, left: 2, busy: aBusyDatabase(t)}
	ws.Store = store

	res, err := ws.VerifyKel(context.Background(), presenting(t, rival, SourceOOBI))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Blocked {
		t.Fatalf("a busy alert write let the rival through: %+v", res)
	}
	if got := store.callCount(); got != 3 {
		t.Fatalf("the alert write was attempted %d times, want 3", got)
	}
	if !ws.openAlertFor(honest.AID, 2, res.Digest) {
		t.Fatal("the retried alert was not kept")
	}
}

// anotherWriterWins is a store where another writer commits the same alert and
// this caller's own insert is refused as busy, as a lost race looks to them.
type anotherWriterWins struct {
	Store
	once sync.Once
	busy error
}

func (s *anotherWriterWins) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	s.once.Do(func() { _, _ = s.Store.InsertDuplicityAlert(alert) })
	return 0, s.busy
}

// The alert another writer committed before this write failed is kept, and it
// is the same one alert, found by the read at the top of the next attempt.
func TestAnAlertAnotherWriterCommittedIsKeptWhenThisWriteIsBusy(t *testing.T) {
	ws, _ := aFreshService(t)
	ws.Store = &anotherWriterWins{Store: ws.Store, busy: aBusyDatabase(t)}

	id, alert, err := ws.recordDuplicity("EAnotherWriter", 1, "ours", "", nil, nil, "evidence")
	if err != nil {
		t.Fatal(err)
	}
	if alert == nil || alert.ID != id || alert.OurDigest != "ours" {
		t.Fatalf("the alert another writer kept was lost: %+v (id %d)", alert, id)
	}
	alerts, err := ws.DisclosableAlerts("EAnotherWriter")
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("%d alerts after a lost write, want the one another writer kept: %+v", len(alerts), alerts)
	}
}

// insertThenBusy is an insert that stores the alert and then reports a busy
// database, as losing the race to another writer can look to the caller.
type insertThenBusy struct {
	Store
	mu    sync.Mutex
	calls int
	busy  error
}

func (s *insertThenBusy) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if first {
		if _, err := s.Store.InsertDuplicityAlert(alert); err != nil {
			return 0, err
		}
		return 0, s.busy
	}
	return s.Store.InsertDuplicityAlert(alert)
}

func (s *insertThenBusy) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// The read-back after a failed write finds the alert the write did store, so it
// is not written a second time.
func TestTheAlertWrittenBeforeABusyErrorIsReadBack(t *testing.T) {
	ws, _ := aFreshService(t)
	store := &insertThenBusy{Store: ws.Store, busy: aBusyDatabase(t)}
	ws.Store = store

	id, alert, err := ws.recordDuplicity("EReadBack", 1, "ours", "", nil, nil, "evidence")
	if err != nil {
		t.Fatal(err)
	}
	if alert == nil || alert.ID != id || alert.OurDigest != "ours" {
		t.Fatalf("the read-back returned %+v (id %d)", alert, id)
	}
	if got := store.callCount(); got != 1 {
		t.Fatalf("the alert write was attempted %d times, want the one that was read back", got)
	}
	if !ws.openAlertFor("EReadBack", 1, "ours") {
		t.Fatal("the alert the write stored was not found")
	}
}

// failInserts refuses every alert write with an error that is not a busy
// database, so it must not be tried again.
type failInserts struct {
	Store
	err   error
	mu    sync.Mutex
	calls int
}

func (s *failInserts) InsertDuplicityAlert(DuplicityAlert) (int64, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return 0, s.err
}

func (s *failInserts) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// A write that fails for any other reason is not retried, and this check is
// still refused. The alert is held in memory meanwhile
// (an_alert_the_store_refuses_still_holds_the_identifier_test.go).
func TestAnAlertWriteThatIsNotBusyIsNotTriedAgainAndTheRefusalStands(t *testing.T) {
	ws, _ := migratedWatcher(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	store := &failInserts{Store: ws.Store, err: errors.New("the disk is full")}
	ws.Store = store

	res, err := ws.VerifyKel(context.Background(), presenting(t, rival, SourceOOBI))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Blocked || res.OK {
		t.Fatalf("a failed alert write let the rival through: %+v", res)
	}
	if got := store.callCount(); got != 1 {
		t.Fatalf("a non-busy failure was attempted %d times, want once", got)
	}
	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range alerts {
		if isDuplicity(a) && !a.Resolved {
			t.Fatalf("an alert was recorded despite the failed write: %+v", a)
		}
	}
}
