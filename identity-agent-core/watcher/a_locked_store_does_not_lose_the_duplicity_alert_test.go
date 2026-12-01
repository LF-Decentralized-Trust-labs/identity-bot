package watcher

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"modernc.org/sqlite"

	"identity-agent-core/sqlitedb"
)

// writeLockHeld takes the database's write lock on a connection of its own, as
// another writer in the middle of a long transaction holds it, and lets it go
// after hold. The channel it returns is closed once the lock is released.
func writeLockHeld(t *testing.T, path string, hold time.Duration) <-chan struct{} {
	t.Helper()
	other, err := sqlitedb.Open(path, sqlitedb.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := other.Conn(context.Background())
	if err != nil {
		other.Close()
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		conn.Close()
		other.Close()
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(hold)
		_, _ = conn.ExecContext(context.Background(), "COMMIT")
		conn.Close()
		other.Close()
		close(released)
	}()
	t.Cleanup(func() { <-released })
	return released
}

func openDuplicityAlerts(t *testing.T, ws *Service, aid string) []DuplicityAlert {
	t.Helper()
	alerts, err := ws.DisclosableAlerts(aid)
	if err != nil {
		t.Fatal(err)
	}
	var open []DuplicityAlert
	for _, a := range alerts {
		if isDuplicity(a) && !a.Resolved {
			open = append(open, a)
		}
	}
	return open
}

// theAlertSurvivesAWriteLockHeldFor checks a rival log while another connection
// holds the store's write lock for hold. The rival must be refused, its alert
// must be kept once the lock is gone, and the log kept first must then be held.
func theAlertSurvivesAWriteLockHeldFor(t *testing.T, ws *Service, path string, hold time.Duration) {
	t.Helper()
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	released := writeLockHeld(t, path, hold)

	start := time.Now()
	res, err := ws.VerifyKel(context.Background(), presenting(t, rival, SourceOOBI))
	took := time.Since(start)
	if err != nil {
		t.Fatalf("the check of the rival log failed after %v: %v", took, err)
	}
	if !res.Blocked || res.OK {
		t.Fatalf("the rival log was not refused while the store was locked: %+v", res)
	}
	<-released
	if res.duplicityAlert == nil {
		t.Fatalf("no alert was handed back after %v with the store locked for %v", took, hold)
	}
	if open := openDuplicityAlerts(t, ws, honest.AID); len(open) != 1 || open[0].Evidence == "" {
		t.Fatalf("%d open duplicity alerts with evidence after the store was locked for %v (the check took %v), want one: %+v",
			len(open), hold, took, open)
	}
	if again := verifying(t, ws, honest); !again.Blocked || again.OK {
		t.Fatalf("the log kept first came back %q after the store was locked for %v", again.OverallOutcome, hold)
	}
}

// A write lock another connection holds for a while must not cost the alert.
// The store is opened as a running Identity Agent opens it, so a write waits
// for the lock for the store's busy timeout (five seconds).
//
// One and three seconds are inside that wait: the first attempt lands when the
// lock goes. Six seconds is past it: the first attempt is refused, and the
// retry lands.
func TestAWriteLockHeldForAWhileDoesNotCostTheDuplicityAlert(t *testing.T) {
	longer := time.Duration(sqlitedb.BusyTimeoutMS)*time.Millisecond + time.Second
	for _, hold := range []time.Duration{time.Second, 3 * time.Second, longer} {
		t.Run(fmt.Sprintf("held for %v", hold), func(t *testing.T) {
			t.Parallel()
			ws, _, path := migratedWatcherAt(t)
			theAlertSurvivesAWriteLockHeldFor(t, ws, path, hold)
		})
	}
}

// aStoreThatDoesNotWait is a watcher over a database opened with no busy
// timeout, which is not how a running Identity Agent opens it: a write that
// meets a locked database is refused at once. It is here so the retry is driven
// by the driver's own refusal and not only by a store that imitates one.
func aStoreThatDoesNotWait(t *testing.T) (*Service, *sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identity.db")
	if err := os.WriteFile(path, migratedDatabase(t), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ws := NewService(NewSQLiteStore(db))
	if err := ws.Store.SetConfig("default_l2_url", deadWatcherURL); err != nil {
		t.Fatal(err)
	}
	return ws, db, path
}

// A store that refuses a write at once, because it was opened with no busy
// timeout, is tried again until the lock goes.
func TestAStoreThatRefusesAtOnceIsTriedAgainUntilTheLockGoes(t *testing.T) {
	ws, _, path := aStoreThatDoesNotWait(t)
	theAlertSurvivesAWriteLockHeldFor(t, ws, path, 300*time.Millisecond)
}

// What the driver returns for a locked database is recognised by its own error
// code, also when another error wraps it, and an error that is not about a busy
// or locked database is not taken for one.
func TestTheDriversOwnBusyErrorIsRecognisedByItsCode(t *testing.T) {
	_, db, path := aStoreThatDoesNotWait(t)
	released := writeLockHeld(t, path, 200*time.Millisecond)
	_, err := db.Exec(`INSERT INTO duplicity_alerts (aid, sequence_num, our_digest, their_digest, detected_at)
		VALUES ('EBusy', 1, 'o', 't', '2026-01-01T00:00:00Z')`)
	<-released
	if err == nil {
		t.Fatal("a write to a locked database with no busy timeout was not refused")
	}
	var driverErr *sqlite.Error
	if !errors.As(err, &driverErr) {
		t.Fatalf("the refusal is not the driver's own error: %T %v", err, err)
	}
	if !hasBusyOrLockedCode(err) || !isBusyOrLocked(err) {
		t.Fatalf("the driver's refusal (code %d) was not recognised as busy: %v", driverErr.Code(), err)
	}
	if wrapped := fmt.Errorf("keeping the alert: %w", err); !hasBusyOrLockedCode(wrapped) {
		t.Fatalf("the driver's refusal was not recognised once wrapped: %v", wrapped)
	}

	_, err = db.Exec(`INSERT INTO duplicity_alerts (aid) VALUES ('ENotBusy')`)
	if err == nil {
		t.Fatal("a row with no sequence number was stored")
	}
	if hasBusyOrLockedCode(err) || isBusyOrLocked(err) {
		t.Fatalf("an error that is not about a locked database was taken for one: %v", err)
	}
}
