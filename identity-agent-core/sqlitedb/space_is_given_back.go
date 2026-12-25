package sqlitedb

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/diskspace"
)

// KeepSmallEvery is how often KeepSmall gives a database's space back.
const KeepSmallEvery = 5 * time.Minute

// spaceToSpare is what must still be free on the disk after a database is
// made to give space back in steps: VACUUM writes a whole new copy of the
// database, first in the temporary directory and then through its
// write-ahead log, before the old one goes.
const spaceToSpare = 64 << 20

// ConvertAtMostBytes is the largest database FreeInStepsWhenThereIsRoom
// converts. VACUUM holds the whole database while it runs and runs as a store
// opens, so a larger one would hold up the start (and, on a phone, the
// operating system's patience with it).
const ConvertAtMostBytes = 128 << 20

// freeBytes reads the room on the disk holding a directory; tests stand in for
// a full one.
var freeBytes = diskspace.FreeBytes

// KeepSmall gives the space a database no longer uses back to the disk every
// interval, from one interval after it is called, until stop is called. It
// writes nothing as the store opens, so a store that is opened and only read
// leaves its files as they were. Every store that keeps a
// database open for as long as the Identity Agent runs calls it once, after
// FreeInStepsWhenThereIsRoom, and calls stop before it closes the database.
func KeepSmall(db *sql.DB, name string, every time.Duration) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
			case <-done:
				return
			}
			if err := GiveSpaceBack(db); err != nil {
				log.Printf("[sqlitedb] %s: giving space back: %v", name, err)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done); wg.Wait() }) }
}

// GiveSpaceBack returns the pages of deleted rows to the disk, where the
// database frees them in steps, then checkpoints the write-ahead log and
// empties it on disk; the file itself gets smaller only at the checkpoint. It
// commits nothing when there is nothing to free, so a database that is not
// changing is not reported as changed.
func GiveSpaceBack(db *sql.DB) error {
	var mode, free int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return err
	}
	if mode == 2 {
		if err := db.QueryRow("PRAGMA freelist_count").Scan(&free); err != nil {
			return err
		}
		if free > 0 {
			if err := incrementalVacuum(db); err != nil {
				return err
			}
		}
	}
	_, err := checkpoint(db)
	return err
}

// EmptyTheLog moves the write-ahead log of db into the database and empties it
// on disk, for whoever must know that nothing replaced or deleted is left
// there. It waits for whoever is using the database, no longer than within, and
// is an error where they still are.
func EmptyTheLog(db *sql.DB, within time.Duration) error {
	for until := time.Now().Add(within); ; time.Sleep(50 * time.Millisecond) {
		stoppedShort, err := checkpoint(db)
		if err != nil && !IsBusy(err) {
			return err
		}
		if err == nil && !stoppedShort {
			return nil
		}
		if time.Now().After(until) {
			return fmt.Errorf("the database is in use, so its log cannot be emptied")
		}
	}
}

// checkpoint moves the write-ahead log into the database and empties it on
// disk. It runs on a connection of its own that does not wait: a TRUNCATE
// checkpoint holds the writer's lock while it waits for readers, so with the
// usual busy timeout every write would stall behind a long read (a backup's
// snapshot). A reader still holding an old snapshot makes it stop short; that
// is not an error, and the next try finishes it.
func checkpoint(db *sql.DB) (stoppedShort bool, err error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
		return false, err
	}
	// The connection goes back to the pool with the timeout every other has.
	defer conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", BusyTimeoutMS))
	// A checkpoint that cannot finish says so in its first column, not as an
	// error.
	var busy, logged, moved int
	err = conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved)
	return busy != 0, err
}

// incrementalVacuum frees every free page. The pragma frees one page each
// time it is stepped, so its rows are read to the end on one connection.
func incrementalVacuum(db *sql.DB) error {
	rows, err := db.Query("PRAGMA incremental_vacuum")
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

// FreeInStepsWhenThereIsRoom makes a database made before this package set it
// free the pages of deleted rows in steps. That takes one VACUUM, which writes
// a whole new copy of the database before the old one goes, so it runs only
// when the disk holding path has room for two copies and spaceToSpare more:
// it is never run to make room, and the temporary directory has room for one
// copy. VACUUM holds the whole database while it runs, so a store calls this
// as it opens, before anything else uses the database, and a database larger
// than ConvertAtMostBytes is left as it is. A database it cannot convert now is
// tried again at the next start. It reports whether the database now frees
// pages in steps.
func FreeInStepsWhenThereIsRoom(db *sql.DB, path string) (bool, error) {
	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return false, err
	}
	if mode == 2 {
		return true, nil
	}
	size := fileSize(path) + fileSize(path+"-wal")
	if size > ConvertAtMostBytes {
		return false, nil
	}
	free, err := freeBytes(filepath.Dir(path))
	if err != nil || free < 2*size+spaceToSpare {
		return false, nil // not now; the next start reads the disk again
	}
	// The copy is first written to the temporary directory, which may be
	// another, smaller disk (or memory).
	if tmp, err := freeBytes(os.TempDir()); err != nil || tmp < size+spaceToSpare {
		return false, nil
	}
	// The setting and the VACUUM that makes an existing database take it run
	// on one connection.
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "VACUUM"); err != nil {
		return false, err
	}
	if _, err := checkpoint(db); err != nil {
		return false, err
	}
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return false, err
	}
	return mode == 2, nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}
