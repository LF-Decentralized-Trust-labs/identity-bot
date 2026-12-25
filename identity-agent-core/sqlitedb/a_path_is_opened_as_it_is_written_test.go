package sqlitedb

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A database is opened at exactly the path given, whatever its name holds.
func TestAPathIsOpenedAsItIsWritten(t *testing.T) {
	names := []string{"plain.db", "a#b.db", "a%20b.db", "a%3Fb.db", "a b.db", "a&b=c.db", "ä.db"}
	if runtime.GOOS != "windows" {
		names = append(names, "a.db?x", "a.db?mode=memory", "?.db")
	}
	for _, name := range names {
		dir := filepath.Join(t.TempDir(), "in "+name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		db, err := Open(filepath.Join(dir, name), Settings{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE t (x)`); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if got, err := InForce(db, 2); err != nil || got[1] != "5000 wal 1 0" {
			t.Fatalf("%q: the settings are %v (%v)", name, got, err)
		}
		db.Close()
		found, err := os.ReadDir(dir)
		if err != nil || len(found) != 1 || found[0].Name() != name {
			t.Fatalf("%q was opened as %v (%v)", name, found, err)
		}
	}
}
