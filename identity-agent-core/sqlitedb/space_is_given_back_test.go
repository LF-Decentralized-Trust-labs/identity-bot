package sqlitedb

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sizeOf(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// fill writes n rows of about 100 KB each.
func fill(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS rows (id INTEGER PRIMARY KEY, body BLOB)`); err != nil {
		t.Fatal(err)
	}
	body := []byte(strings.Repeat("x", 100<<10))
	for i := 0; i < n; i++ {
		if _, err := db.Exec(`INSERT INTO rows (body) VALUES (?)`, body); err != nil {
			t.Fatal(err)
		}
	}
}

// Every connection of a database opened here limits its write-ahead log and
// frees the pages of deleted rows in steps.
func TestEveryConnectionLimitsItsLogAndFreesInSteps(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "x.db"), Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for i := 0; i < 3; i++ { // three connections open at once, so none is reused
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var limit, mode int64
		if err := c.QueryRowContext(ctx, "PRAGMA journal_size_limit").Scan(&limit); err != nil {
			t.Fatal(err)
		}
		if err := c.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
			t.Fatal(err)
		}
		if limit != WALLimitBytes || mode != 2 {
			t.Fatalf("connection %d has journal_size_limit %d and auto_vacuum %d, want %d and 2", i, limit, mode, WALLimitBytes)
		}
	}
}

// Without any timed step, a write-ahead log a large transaction grew is cut
// back to the limit the next time it starts over.
func TestALargeTransactionsLogIsCutBackToTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fill(t, db, 0)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(strings.Repeat("y", 100<<10))
	for i := 0; i < 200; i++ { // about 20 MB in one transaction
		if _, err := tx.Exec(`INSERT INTO rows (body) VALUES (?)`, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if wal := sizeOf(t, path+"-wal"); wal < 10<<20 {
		t.Fatalf("the transaction left only %d bytes of log; the test needs a large one", wal)
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO rows (body) VALUES ('small')`); err != nil { // the log starts over
		t.Fatal(err)
	}
	if wal := sizeOf(t, path+"-wal"); wal > WALLimitBytes {
		t.Fatalf("after starting over the log holds %d bytes, past %d", wal, WALLimitBytes)
	}
}

// A checkpoint does not hold writers up while a long read runs: it stops
// short and lets them in.
func TestACheckpointDoesNotHoldUpWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fill(t, db, 5)
	ctx := context.Background()
	reader, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var n int
	if err := reader.QueryRow(`SELECT COUNT(*) FROM rows`).Scan(&n); err != nil { // holds a snapshot
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO rows (body) VALUES ('after the snapshot')`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- GiveSpaceBack(db) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if _, err := db.Exec(`INSERT INTO rows (body) VALUES ('during the checkpoint')`); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a write waited %v behind the checkpoint", took)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// After a burst of 50 MB of writes the write-ahead log is emptied, and after
// rows are deleted the file gets smaller: the space goes back to the disk the
// other stores share.
func TestABurstAndADeleteGiveTheirSpaceBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fill(t, db, 500) // about 50 MB
	if err := GiveSpaceBack(db); err != nil {
		t.Fatal(err)
	}
	if wal := sizeOf(t, path+"-wal"); wal > WALLimitBytes {
		t.Fatalf("after the burst the write-ahead log holds %d bytes, past %d", wal, WALLimitBytes)
	}
	full := sizeOf(t, path)
	if _, err := db.Exec(`DELETE FROM rows WHERE id > 50`); err != nil {
		t.Fatal(err)
	}
	if err := GiveSpaceBack(db); err != nil {
		t.Fatal(err)
	}
	if after := sizeOf(t, path); after > full/5 {
		t.Fatalf("after deleting 90%% of the rows the file is %d bytes, was %d", after, full)
	}
	if wal := sizeOf(t, path+"-wal"); wal > WALLimitBytes {
		t.Fatalf("after the delete the write-ahead log holds %d bytes", wal)
	}
}

// Giving space back from a database with nothing to free writes nothing, so
// what is told of every write (a copy on the device falling behind) is not
// told of it.
func TestNothingToFreeWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	var told atomic.Int32
	db, forget, err := OpenAndTellOfEachWrite(path, Settings{}, func() { told.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { forget(); db.Close() }()
	fill(t, db, 3)
	told.Store(0)
	for i := 0; i < 3; i++ {
		if err := GiveSpaceBack(db); err != nil {
			t.Fatal(err)
		}
	}
	if n := told.Load(); n != 0 {
		t.Fatalf("giving nothing back was told as %d writes", n)
	}
}

// oldDatabase makes a database the way it was made before this package freed
// pages in steps, holding about 20 MB of which 18 MB is then deleted.
func oldDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	fill(t, db, 200)
	if _, err := db.Exec(`DELETE FROM rows WHERE id > 20`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	return path
}

// A database made before is made to free pages in steps once, when the disk
// has room for the copy that takes, and gives its free pages back then.
func TestAnOldDatabaseIsMadeToFreeInStepsWhenThereIsRoom(t *testing.T) {
	path := oldDatabase(t)
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var was int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&was); err != nil || was != 0 {
		t.Fatalf("opening an old database changed its auto_vacuum to %d (%v)", was, err)
	}
	before := sizeOf(t, path)
	done, err := FreeInStepsWhenThereIsRoom(db, path)
	if err != nil || !done {
		t.Fatalf("with room on the disk: done %v, %v", done, err)
	}
	if after := sizeOf(t, path); after > before/5 {
		t.Fatalf("after it the file is %d bytes, was %d", after, before)
	}
	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil || mode != 2 {
		t.Fatalf("auto_vacuum %d, %v", mode, err)
	}
}

// Without room for the copy, a database made before is left as it is: the
// VACUUM is never run to make room.
func TestAnOldDatabaseIsLeftAloneOnAFullDisk(t *testing.T) {
	path := oldDatabase(t)
	old := freeBytes
	freeBytes = func(string) (int64, error) { return 10 << 20, nil }
	t.Cleanup(func() { freeBytes = old })
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := sizeOf(t, path)
	done, err := FreeInStepsWhenThereIsRoom(db, path)
	if err != nil || done {
		t.Fatalf("on a full disk: done %v, %v", done, err)
	}
	if after := sizeOf(t, path); after != before {
		t.Fatalf("the file changed from %d to %d bytes on a full disk", before, after)
	}
}

// KeepSmall gives the space back on its own, and stops when asked.
func TestKeepSmallGivesSpaceBackUntilStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fill(t, db, 200)
	stop := KeepSmall(db, "x.db", 10*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for sizeOf(t, path+"-wal") > WALLimitBytes && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	stop() // a second stop is harmless
	if wal := sizeOf(t, path+"-wal"); wal > WALLimitBytes {
		t.Fatalf("KeepSmall left the write-ahead log at %d bytes", wal)
	}
}
