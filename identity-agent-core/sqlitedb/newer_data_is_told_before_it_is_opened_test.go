package sqlitedb

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func namesIn(t *testing.T, dir string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// numbered makes a database at path as statements leave it.
func numbered(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

const numbers = `CREATE TABLE changes (version INTEGER PRIMARY KEY)`

// The numbers are read as they are, whatever the folder is called, and no file
// is made beside the database.
func TestTheNumbersAreReadAndNothingIsWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a folder #1 100%25")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "a.db")
	numbered(t, path, numbers, `INSERT INTO changes VALUES (1), (77)`)
	before := read(t, path)
	got, err := RecordedNumbers(path, "changes")
	if err != nil || len(got) != 2 || !got[1] || !got[77] {
		t.Fatalf("read %v, %v", got, err)
	}
	if string(read(t, path)) != string(before) {
		t.Error("reading the numbers changed the database")
	}
	if names := namesIn(t, dir); len(names) != 1 {
		t.Errorf("reading the numbers left files beside the database: %v", names)
	}
}

// Where nothing was ever kept there is no number, and that is no refusal: no
// file, an empty one, a database with no table, and one that stopped before
// its first change.
func TestAnEmptyDatabaseHasNoNumber(t *testing.T) {
	dir := t.TempDir()
	for name, make := range map[string]func(string){
		"absent":        func(string) {},
		"empty":         func(p string) { write(t, p, nil) },
		"no table":      func(p string) { numbered(t, p) },
		"only its list": func(p string) { numbered(t, p, numbers) },
	} {
		path := filepath.Join(dir, name)
		make(path)
		if got, err := RecordedNumbers(path, "changes"); err != nil || len(got) != 0 {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// A database that holds something and does not say its number is refused as
// that, never taken for one with no number.
func TestANumberThatCannotBeReadIsNotNone(t *testing.T) {
	dir := t.TempDir()
	for name, make := range map[string]func(string){
		"not a database": func(p string) { write(t, p, []byte("this is not a database, and is longer than a header is")) },
		"no list":        func(p string) { numbered(t, p, `CREATE TABLE people (name TEXT)`) },
		"an empty list":  func(p string) { numbered(t, p, numbers, `CREATE TABLE people (name TEXT)`) },
		"a list of another shape": func(p string) {
			numbered(t, p, `CREATE TABLE changes (applied TEXT)`, `INSERT INTO changes VALUES ('77')`)
		},
		"a number that is none": func(p string) {
			numbered(t, p, `CREATE TABLE changes (version TEXT)`, `INSERT INTO changes VALUES ('seventy-seven')`)
		},
		"cut short": func(p string) {
			numbered(t, p, numbers, `INSERT INTO changes VALUES (77)`)
			write(t, p, read(t, p)[:5000])
		},
		"a folder": func(p string) { os.Mkdir(p, 0o700) },
	} {
		path := filepath.Join(dir, name)
		make(path)
		if got, err := RecordedNumbers(path, "changes"); !errors.Is(err, ErrCannotTellVersion) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// A path that leads through a file has no database at its end: there is no
// number, as where nothing is there yet, and making the directory says what is
// wrong.
func TestAPathThroughAFileHasNoDatabase(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a file")
	write(t, file, []byte("something"))
	for _, path := range []string{filepath.Join(file, "a.db"), filepath.Join(file, "data", "a.db")} {
		if got, err := RecordedNumbers(path, "changes"); err != nil || len(got) != 0 {
			t.Errorf("%s: %v, %v", path, got, err)
		}
	}
}

// A database that this program may not read, or whose directory it may not
// look into, is refused and never taken for one that is not there.
func TestADatabaseThatMayNotBeReadIsRefused(t *testing.T) {
	for name, closed := range map[string]func(path string) string{
		"the file":      func(path string) string { return path },
		"its directory": filepath.Dir,
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "a.db")
			numbered(t, path, numbers, `INSERT INTO changes VALUES (77)`)
			if err := os.Chmod(closed(path), 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(closed(path), 0o700) })
			if f, err := os.Open(path); err == nil {
				f.Close()
				t.Skip("this user or system reads it whatever its mode says")
			}
			if got, err := RecordedNumbers(path, "changes"); !errors.Is(err, ErrCannotTellVersion) {
				t.Errorf("%v, %v", got, err)
			}
		})
	}
}

// A program that was killed leaves its newest changes in the write-ahead log
// alone. They are read there, and neither file is changed.
func TestANumberOnlyInTheWriteAheadLogIsRead(t *testing.T) {
	from := filepath.Join(t.TempDir(), "a.db")
	numbered(t, from, numbers, `INSERT INTO changes VALUES (1)`)
	db, err := Open(from, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO changes VALUES (77)`); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a.db")
	file, wal := read(t, from), read(t, from+"-wal")
	write(t, path, file)
	if got, err := RecordedNumbers(path, "changes"); err != nil || got[77] {
		t.Fatalf("the number is in the file already, so this shows nothing: %v, %v", got, err)
	}
	write(t, path+"-wal", wal)
	if got, err := RecordedNumbers(path, "changes"); err != nil || !got[77] {
		t.Fatalf("read %v, %v", got, err)
	}
	if string(read(t, path)) != string(file) || string(read(t, path+"-wal")) != string(wal) {
		t.Error("reading the numbers changed the database or its log")
	}
}

// A database whose last change was cut short, with its rollback journal still
// beside it, is read as it was before that change and is not refused.
func TestADatabaseWithARollbackJournalIsRead(t *testing.T) {
	from := filepath.Join(t.TempDir(), "a.db")
	numbered(t, from, `PRAGMA journal_mode=DELETE`, numbers, `INSERT INTO changes VALUES (1)`,
		`CREATE TABLE filler (b BLOB)`)
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sql.Open("sqlite", from)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// A cache of one page writes the change to the file before it is
	// committed, which is what a journal is there to take back.
	for _, s := range []string{`PRAGMA cache_size=1`, `BEGIN`, `INSERT INTO changes VALUES (77)`,
		`INSERT INTO filler VALUES (zeroblob(400000))`} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	write(t, path, read(t, from))
	write(t, path+"-journal", read(t, from+"-journal"))
	if _, err := db.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if got, err := RecordedNumbers(path, "changes"); err != nil || !got[1] || got[77] {
		t.Fatalf("read %v, %v", got, err)
	}
}
