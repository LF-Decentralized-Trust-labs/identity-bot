package recovery

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/store"

	_ "modernc.org/sqlite"
)

// The copy a device writes of itself, a section at a time, comes back whole
// through the restore, from a data directory far larger than anything else
// here restores: every file byte for byte, and the database with the write
// it had not checkpointed.
func TestALargeCopyOnTheDeviceComesBackWhole(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a data directory of 24 MiB")
	}
	oldDir, oldStore := machineWithAnIdentity(t)

	files := map[string][]byte{}
	for rel, n := range map[string]int{
		"a-large-file.bin":                            12 << 20,
		filepath.Join("kept-by-something", "a.bin"):   3 << 20,
		filepath.Join("kept-by-something", "b.json"):  1,
		filepath.Join("kept-by-something", "empty"):   0,
		filepath.Join("deep", "er", "still", "c.bin"): 65<<10 + 7,
	} {
		data := make([]byte, n)
		rand.Read(data)
		path := filepath.Join(oldDir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		files[rel] = data
	}
	db, err := sql.Open("sqlite", filepath.Join(oldDir, "a-large.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; CREATE TABLE b (n INTEGER, v BLOB)`); err != nil {
		t.Fatal(err)
	}
	row := make([]byte, 64<<10)
	for i := 0; i < 128; i++ {
		rand.Read(row)
		if _, err := db.Exec(`INSERT INTO b (n, v) VALUES (?, ?)`, i, row); err != nil {
			t.Fatal(err)
		}
	}

	// The copy, as the Identity Agent writes it on this device.
	bs := backup.NewService(oldDir, oldStore)
	bs.Kind = devicekind.PersonsDevice
	bs.TheSeedMakesTheIdentitysKey = func() bool { return true }
	bs.TheSeedIsATwentyFourWordPhrases = func() bool { return true }
	bs.ArchiveSigner = theTestPhraseSigner(t, oldStore)
	if _, err := bs.WriteACopyOnThisDevice(testPhrase, "", "", "large.iab", nil); err != nil {
		t.Fatal(err)
	}
	archive, err := os.ReadFile(filepath.Join(oldDir, "exports", "large.iab"))
	if err != nil {
		t.Fatal(err)
	}
	oldStore.Close()

	newDir := t.TempDir()
	newStore, err := store.NewSQLiteStore(newDir)
	if err != nil {
		t.Fatal(err)
	}
	defer newStore.Close()
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testPhrase})
	if err != nil {
		t.Fatalf("the copy does not open for a restore: %v", err)
	}
	if err := aServiceOnAPersonsDevice(newDir, newStore, nil).applyPayload(payload); err != nil {
		t.Fatalf("the restore failed: %v", err)
	}

	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(newDir, rel))
		if err != nil {
			t.Fatalf("%s did not come back: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s came back different: %d bytes, was %d", rel, len(got), len(want))
		}
	}
	restored, err := sql.Open("sqlite", filepath.Join(newDir, "a-large.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var n, last int
	if err := restored.QueryRow(`SELECT COUNT(*), MAX(n) FROM b`).Scan(&n, &last); err != nil {
		t.Fatalf("the database did not come back: %v", err)
	}
	if n != 128 || last != 127 {
		t.Fatalf("the database came back with %d rows, the last %d", n, last)
	}
	if id, err := newStore.GetIdentity(); err != nil || id == nil || id.AID != testRecoveryAID {
		t.Fatalf("the identity did not come back: %v %+v", err, id)
	}
}
