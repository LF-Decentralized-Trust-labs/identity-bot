package sqlitedb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

// What the driver returns for a locked database is recognised by its own code,
// also through an error that wraps it. An error about anything else is not, and
// nor is one that only says the words.
func TestABusyDatabaseIsRecognisedByItsCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "busy.db")
	holder, err := Open(path, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.Exec(`CREATE TABLE t (n INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	conn, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	// Opened with no wait for a busy database, so the refusal comes at once.
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	_, busy := other.Exec(`INSERT INTO t (n) VALUES (1)`)
	if busy == nil {
		t.Fatal("a write to a locked database was not refused")
	}
	if !IsBusy(busy) || !IsBusy(fmt.Errorf("keeping it: %w", busy)) {
		t.Fatalf("the driver's refusal was not recognised: %v", busy)
	}
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	_, broken := other.Exec(`INSERT INTO t (n) VALUES (NULL)`)
	if broken == nil {
		t.Fatal("a row the table refuses was stored")
	}
	for _, err := range []error{nil, broken, errors.New("database is locked (5) (SQLITE_BUSY)")} {
		if IsBusy(err) {
			t.Fatalf("taken for a busy database: %v", err)
		}
	}
}
