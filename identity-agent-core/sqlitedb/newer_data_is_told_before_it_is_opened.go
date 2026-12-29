package sqlitedb

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// A database's schema is numbered: each change made to it is recorded, by its
// number, in a table of its own. A program that opens a database changed under
// a number it does not know would start, look well, and fail wherever it meets
// what changed. So the numbers are read before the database is opened for use,
// in a way that changes nothing (ADR-026 Amendment 1).

// ErrNewerData is that a newer version of this software has changed the data.
// Its text is a fixed code, for a front end to match; the words around it are
// for a person.
var ErrNewerData = errors.New("data_from_a_newer_version")

// ErrCannotTellVersion is that a database is there and which version of this
// software changed it last cannot be read. It is never taken for an old one.
var ErrCannotTellVersion = errors.New("data_version_unreadable")

// NewerData is the refusal of the database at path, which was changed under
// number, by a program that does not know that number.
func NewerData(path string, number int) error {
	return fmt.Errorf("%w: a newer version of this software has already changed the data kept here, "+
		"and this older version cannot use it. It did not start, and nothing was changed. "+
		"Start the newer version again (%s has change number %d, which this version does not know)",
		ErrNewerData, path, number)
}

func cannotTell(path string, why error) error {
	return fmt.Errorf("%w: which version of this software last changed %s could not be read, so it was "+
		"not opened and nothing was changed. If a newer version was used here, start that one again; "+
		"otherwise the file is damaged and is brought back from a backup: %w", ErrCannotTellVersion, path, why)
}

// RecordedNumbers returns the numbers of the changes made to the database at
// path, as its table records them, without changing the database. None is a
// database that is not there yet, or that nothing was ever kept in. One that
// holds anything and does not say its numbers is ErrCannotTellVersion.
func RecordedNumbers(path, table string) (map[int]bool, error) {
	switch fi, err := os.Stat(path); {
	// A path that leads through a file has no database at its end either.
	// Windows says that as "does not exist", other systems as ENOTDIR.
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return nil, nil
	case err != nil:
		return nil, cannotTell(path, err)
	case fi.Size() == 0:
		return nil, nil
	}
	recorded, err := readNumbers(path, table)
	if err != nil {
		return nil, cannotTell(path, err)
	}
	return recorded, nil
}

func readNumbers(path, table string) (map[int]bool, error) {
	dsn, err := onlyToRead(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var tables, itsOwn int
	if err := db.QueryRow(`SELECT COUNT(*), COUNT(CASE WHEN name = ? THEN 1 END) FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\'`, table).Scan(&tables, &itsOwn); err != nil {
		return nil, err
	}
	if tables == 0 {
		return nil, nil
	}
	if itsOwn == 0 {
		return nil, fmt.Errorf("it holds data and has no table %s", table)
	}
	rows, err := db.Query(`SELECT version FROM "` + table + `"`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	recorded := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		recorded[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The first change makes the first tables and is recorded with them in
	// one step, so tables with no number are not a start that was cut short.
	if len(recorded) == 0 && tables > 1 {
		return nil, fmt.Errorf("it holds data and %s names no number", table)
	}
	return recorded, nil
}

// onlyToRead is the connection string that opens the database at path to read
// it as it was last committed, and leaves it as it is.
//
// What lies beside the file decides how. Nothing: it is read as a file that
// does not change, so SQLite makes none of its own files beside it. A
// write-ahead log, left by a program that was killed: the newest changes may
// be only there, so it is read too, and neither is written. A rollback
// journal: the last change was cut short, and SQLite reads the database only
// once it has taken that change back, as every opening of it does.
func onlyToRead(path string) (string, error) {
	there := func(suffix string) (bool, error) {
		_, err := os.Stat(path + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	journal, err := there("-journal")
	if err != nil {
		return "", err
	}
	wal, err := there("-wal")
	if err != nil {
		return "", err
	}
	params := []string{fmt.Sprintf("_pragma=busy_timeout(%d)", BusyTimeoutMS)}
	switch {
	case journal:
		params = append(params, "mode=rw")
	case wal:
		params = append(params, "mode=ro")
	default:
		params = append(params, "mode=ro", "immutable=1")
	}
	return URI(path, params...), nil
}
