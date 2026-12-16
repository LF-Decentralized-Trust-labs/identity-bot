package sqlitedb

import (
	"database/sql"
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
// database beside it, through its write-ahead log, before the old one goes.
const spaceToSpare = 64 << 20

// freeBytes reads the room on the disk holding a directory; tests stand in for
// a full one.
var freeBytes = diskspace.FreeBytes

// KeepSmall gives the space a database no longer uses back to the disk now
// and then every interval, until stop is called. Every store that keeps a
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
			if err := GiveSpaceBack(db); err != nil {
				log.Printf("[sqlitedb] %s: giving space back: %v", name, err)
			}
			select {
			case <-t.C:
			case <-done:
				return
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
	return checkpoint(db)
}

// checkpoint moves the write-ahead log into the database and empties it on
// disk. A reader still holding an old snapshot makes it stop short; that is
// not an error, and the next try finishes it.
func checkpoint(db *sql.DB) error {
	var busy, logged, moved int
	return db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved)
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
// it is never run to make room. VACUUM holds the whole database while it runs,
// so a store calls this as it opens, before anything else uses the database;
// a database it cannot convert now is tried again at the next start. It
// reports whether the database now frees pages in steps.
func FreeInStepsWhenThereIsRoom(db *sql.DB, path string) (bool, error) {
	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return false, err
	}
	if mode == 2 {
		return true, nil
	}
	size := fileSize(path) + fileSize(path+"-wal")
	free, err := freeBytes(filepath.Dir(path))
	if err != nil || free < 2*size+spaceToSpare {
		return false, nil // not now; the next try reads the disk again
	}
	// Every connection asked for INCREMENTAL when it opened (DSN); VACUUM is
	// what makes an existing database take it.
	if _, err := db.Exec("VACUUM"); err != nil {
		return false, err
	}
	if err := checkpoint(db); err != nil {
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
