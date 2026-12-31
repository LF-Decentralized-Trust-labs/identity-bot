package sqlitedb

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func marked(t *testing.T, c *Changes) string {
	t.Helper()
	m, err := c.Mark()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func opened(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func run(t *testing.T, db interface {
	Exec(string, ...any) (sql.Result, error)
}, q string) {
	t.Helper()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

func TestACommitShowsInTheMarkAndNothingElseDoes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db := opened(t, path)
	run(t, db, "CREATE TABLE k (n INTEGER, b TEXT)")
	run(t, db, "INSERT INTO k VALUES (1, 'as it was')")
	c := ChangesOf(path)
	defer c.Close()
	last := marked(t, c)
	same := func(what string) {
		t.Helper()
		if now := marked(t, c); now != last {
			t.Fatalf("%s changed the mark", what)
		}
	}
	differs := func(what string) {
		t.Helper()
		now := marked(t, c)
		if now == last {
			t.Fatalf("%s didn't change the mark", what)
		}
		last = now
	}
	same("asking again")
	var b string
	if err := db.QueryRow("SELECT b FROM k").Scan(&b); err != nil {
		t.Fatal(err)
	}
	same("reading")
	run(t, db, "UPDATE k SET b = 'as it is!'")
	differs("a write of this program")
	run(t, db, "UPDATE k SET b = 'as it was'")
	differs("putting it back")

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	run(t, tx, "DELETE FROM k")
	during := marked(t, c)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if now := marked(t, c); now == during || now == last {
		t.Fatal("a commit didn't change the mark taken while it was being written")
	} else {
		last = now
	}
	other := opened(t, path)
	run(t, other, "INSERT INTO k VALUES (2, 'another handle')")
	differs("a write through another handle")
}

// SQLite's own count shows every commit by itself. The files' size and time hide
// it when it's missing, and can't be relied on where a file system keeps time
// coarsely.
func TestSQLitesOwnCountShowsEveryCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db := opened(t, path)
	run(t, db, "CREATE TABLE k (n INTEGER)")
	run(t, db, "INSERT INTO k VALUES (0)")
	c := ChangesOf(path)
	defer c.Close()
	count := func() string {
		t.Helper()
		parts := strings.Fields(marked(t, c))
		if len(parts) < 2 {
			t.Fatalf("the mark is %q", parts)
		}
		return parts[1]
	}
	seen := map[string]bool{count(): true}
	for i := range 200 {
		run(t, db, "UPDATE k SET n = 1 - n")
		now := count()
		if seen[now] {
			t.Fatalf("after commit %d the count is %s once more", i+1, now)
		}
		seen[now] = true
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	run(t, tx, "DELETE FROM k")
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if !seen[count()] {
		t.Fatal("a write that was taken back moved the count")
	}
}

// A connection left open would keep the file from being replaced or deleted on
// Windows.
func TestCloseLetsTheFileGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	run(t, opened(t, path), "CREATE TABLE k (n INTEGER)")
	c := ChangesOf(path)
	marked(t, c)
	db := c.db
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n := db.Stats().OpenConnections; n != 0 {
		t.Fatalf("%d connections are still open", n)
	}
	if err := db.Ping(); err == nil {
		t.Fatal("the database is still open")
	}
}

// The mark must not move before what was committed can be read: whoever read on
// it would keep the old state as the new one.
func TestTheMarkNeverRunsAheadOfWhatCanBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db := opened(t, path)
	run(t, db, "CREATE TABLE k (n INTEGER)")
	run(t, db, "INSERT INTO k VALUES (0)")
	c := ChangesOf(path)
	defer c.Close()
	const writes = 300
	done := make(chan error, 1)
	go func() {
		for range writes {
			if _, err := db.Exec("UPDATE k SET n = n + 1"); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	read := func() (n int) {
		if err := db.QueryRow("SELECT n FROM k").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	kept, at := -1, ""
	for ended := false; ; {
		if m := marked(t, c); m != at {
			at, kept = m, read()
		} else if ended {
			break
		} else {
			// Nothing was committed between the two looks: what is kept stands.
			if n := read(); n != kept && marked(t, c) == at {
				t.Fatalf("kept %d under a mark that stands for %d", kept, n)
			}
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			ended = true
		default:
		}
	}
	if kept != writes {
		t.Fatalf("kept %d after %d writes", kept, writes)
	}
}

func TestAFileChangedPastSQLiteShowsInTheMark(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db := opened(t, path)
	run(t, db, "CREATE TABLE k (n INTEGER)")
	c := ChangesOf(path)
	defer c.Close()
	was := marked(t, c)
	f, err := os.OpenFile(path+"-wal", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if marked(t, c) == was {
		t.Fatal("the mark is the same")
	}
}

func TestMarksOfTwoOpeningsAreNeverTheSame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	run(t, opened(t, path), "CREATE TABLE k (n INTEGER)")
	a, b := ChangesOf(path), ChangesOf(path)
	defer b.Close()
	if marked(t, a) == marked(t, b) {
		t.Fatal("two connections count apart, and their marks are the same")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Mark(); err == nil {
		t.Fatal("a closed one answered")
	}
}

func TestADatabaseThatIsNotThereHasNoMarkAndIsNotMade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	c := ChangesOf(path)
	defer c.Close()
	if m, err := c.Mark(); err == nil {
		t.Fatalf("marked %q", m)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("asking made the file")
	}
}

func BenchmarkMark(b *testing.B) {
	path := filepath.Join(b.TempDir(), "a.db")
	db, err := Open(path, Settings{})
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE k (n INTEGER)"); err != nil {
		b.Fatal(err)
	}
	c := ChangesOf(path)
	defer c.Close()
	for b.Loop() {
		if _, err := c.Mark(); err != nil {
			b.Fatal(err)
		}
	}
}
