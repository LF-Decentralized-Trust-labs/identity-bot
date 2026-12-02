package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// aDatabaseWhoseIdentityRecordNames is the identity database db, as an
// archive carries it, with its identity record's key replaced by key, its
// generation set to 5 and its keys marked as handed to owners: what somebody
// who can write an archive could put there.
func aDatabaseWhoseIdentityRecordNames(t *testing.T, db []byte, key string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identity.db")
	if err := os.WriteFile(path, db, 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := conn.Exec(`UPDATE identity SET public_key = ?, key_generation = 5, handed_over = 1`, key)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("the backup's database holds %d identity records", n)
	}
	if _, err := conn.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
