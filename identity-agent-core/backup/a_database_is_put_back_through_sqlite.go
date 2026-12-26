package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"identity-agent-core/atomicfile"
	"identity-agent-core/sqlitedb"
)

// What a restore wrote into a database, taken out of it again while others may
// have the database open. RestoreFile says why such a database is never
// replaced or removed as a file: the connections already open would keep what
// was in it, and on Windows it cannot be done at all. So what was there before
// is brought back into it, or an empty database where there was none, and its
// write-ahead log is emptied on disk, since the log still holds the pages the
// restore wrote.

// BesideADatabase is what SQLite adds to a database's name for the files it
// keeps beside it. RestoreFile removes them where it writes a database that
// SQLite could not use there before.
var BesideADatabase = []string{"-wal", "-shm", "-journal"}

func removeWhatIsBeside(path string) error {
	for _, suffix := range BesideADatabase {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove what is beside %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

// SnapshotDatabaseAt is a complete copy of the database at path, which others
// may have open, made through a working folder in workDir. usable is false,
// with nothing copied, where there is no file at path or none SQLite can use:
// a restore replaces such a file as a file (RestoreFile).
func SnapshotDatabaseAt(path, workDir string) (snap []byte, usable bool, err error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	if !aUsableDatabase(path) {
		return nil, false, nil
	}
	db, err := sql.Open("sqlite", busyDSN(path))
	if err != nil {
		return nil, true, err
	}
	defer db.Close()
	var pages int
	if err := db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		return nil, true, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	if pages == 0 {
		// Opened, and nothing made in it yet: there is nothing to copy.
		snap, err = anEmptyDatabase(workDir)
		return snap, true, err
	}
	snap, err = SnapshotSQLite(db, workDir)
	return snap, true, err
}

// anEmptyDatabase is a database that holds nothing, as a file.
func anEmptyDatabase(workDir string) ([]byte, error) {
	tmp, err := os.MkdirTemp(workDir, restoringPrefix)
	if err != nil {
		return nil, fmt.Errorf("make room for an empty database: %w", err)
	}
	inUse(tmp)
	defer func() {
		noLongerInUse(tmp)
		os.RemoveAll(tmp)
	}()
	path := filepath.Join(tmp, "empty.db")
	db, err := sql.Open("sqlite", sqlitedb.URI(path))
	if err != nil {
		return nil, err
	}
	// Freeing space in steps, as every new database here does, and written by
	// the VACUUM.
	_, err = db.Exec("PRAGMA auto_vacuum = INCREMENTAL; VACUUM")
	db.Close()
	if err != nil {
		return nil, fmt.Errorf("make an empty database: %w", err)
	}
	return os.ReadFile(path)
}

// PutDatabaseBack makes the database at rel under dataDir hold what snap
// holds, and nothing on disk of what it held in between. Every connection open
// on it reads that from its next read on.
func PutDatabaseBack(dataDir, rel string, snap []byte) error {
	if err := RestoreFile(dataDir, rel, snap); err != nil {
		return err
	}
	return EmptyTheLogOf(dataDir, rel)
}

// ErrItHoldsWhatItShould is a database that is back, or emptied, and of which
// only what is beside it could not be cleared: it is not written over again.
var ErrItHoldsWhatItShould = errors.New("the database holds what it should, and what is beside it could not be cleared")

// EmptyTheLogOf is the second half of PutDatabaseBack: where only that failed,
// it alone is asked again.
func EmptyTheLogOf(dataDir, rel string) error {
	if err := emptyTheLogOf(filepath.Join(dataDir, rel)); err != nil {
		return fmt.Errorf("empty the log of %s: %w", rel, errors.Join(ErrItHoldsWhatItShould, err))
	}
	return nil
}

// TakeDatabaseAway removes the database at rel under dataDir and the files
// beside it. It is emptied first. One that somebody still has open, or that
// somebody may have open, is left where it is, empty: removed, it would take
// what they write to it from now on with it, and on Windows it cannot be
// removed. written says that the file holds anything but what was put there,
// which is what tells of somebody using a database that keeps no write-ahead
// log: SQLite cannot say who has one of those open.
func TakeDatabaseAway(dataDir, rel string, written bool) error {
	path := filepath.Join(dataDir, rel)
	emptied := false
	if _, err := os.Stat(path); err == nil && aUsableDatabase(path) {
		keepsALog := modeOf(path) == "wal"
		empty, err := anEmptyDatabase(dataDir)
		if err != nil {
			return err
		}
		if err := PutDatabaseBack(dataDir, rel, empty); err != nil {
			return err
		}
		if (written && !keepsALog) || somebodyHasItOpen(path) {
			return nil
		}
		emptied = true
	}
	// The database last, so one that stops here is still found by it.
	if err := removeWhatIsBeside(path); err != nil {
		if emptied {
			err = errors.Join(ErrItHoldsWhatItShould, err)
		}
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) && !emptied {
		return fmt.Errorf("remove %s: %w", rel, err)
	}
	return nil
}

// ReplaceDatabaseWithFile puts body, a file SQLite cannot use as a database, in
// the place of the database at rel under dataDir.
func ReplaceDatabaseWithFile(dataDir, rel string, body []byte) error {
	if err := TakeDatabaseAway(dataDir, rel, false); err != nil {
		return err
	}
	path := filepath.Join(dataDir, rel)
	if err := removeWhatIsBeside(path); err != nil {
		return err
	}
	return atomicfile.Write(path, body, 0o600)
}

// modeOf is the journal mode of the database at path, "" where it cannot be
// read.
func modeOf(path string) (mode string) {
	db, err := sql.Open("sqlite", busyDSN(path))
	if err != nil {
		return ""
	}
	defer db.Close()
	_ = db.QueryRow("PRAGMA journal_mode").Scan(&mode)
	return mode
}

// emptyTheLogOf moves the write-ahead log of the database at path into it and
// empties the log on disk, waiting for whoever is using the database no longer
// than a restore waits. A database that keeps no such log has nothing to empty.
func emptyTheLogOf(path string) error {
	db, err := sql.Open("sqlite", busyDSN(path))
	if err != nil {
		return err
	}
	defer db.Close()
	return sqlitedb.EmptyTheLog(db, RestoreWaitsForABusyDatabase)
}

// somebodyHasItOpen is whether another connection has the database at path
// open: only the last one can take a database out of write-ahead logging, which
// also removes the log. A database that does not keep such a log, or one that
// cannot be asked, answers no.
func somebodyHasItOpen(path string) bool {
	db, err := sql.Open("sqlite", sqlitedb.URI(path, "_pragma=busy_timeout(0)"))
	if err != nil {
		return false
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return false
	}
	defer conn.Close()
	var mode string
	err = conn.QueryRowContext(context.Background(), "PRAGMA journal_mode = DELETE").Scan(&mode)
	return sqlitedb.IsBusy(err) || mode == "wal"
}
