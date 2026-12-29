package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// aStoreThatWasKilled is a data directory as a program that was killed leaves
// it, after statements were its last writes: they are in the write-ahead log.
func aStoreThatWasKilled(t *testing.T, statements ...string) string {
	t.Helper()
	from, s := openStore(t)
	for _, q := range statements {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	for _, name := range []string{"identity.db", "identity.db-wal"} {
		b, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func databaseFiles(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	for _, name := range []string{"identity.db", "identity.db-wal"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&all, "%s %d\n%s", name, len(b), b)
	}
	return all.String()
}

func recordedAs(n int) string {
	return fmt.Sprintf(`INSERT INTO identity_schema_migrations (version, description) VALUES (%d, 'from a newer version')`, n)
}

// A store a newer version has changed is not opened, and neither the database
// nor its write-ahead log is changed. The number that says so may be the
// highest, or one that landed late, below the newest this build lists. One that
// says no number is not opened either.
func TestAStoreANewerVersionHasChangedIsNotOpened(t *testing.T) {
	late := 0
	for n := everyUnrecordedMigrationRunsFrom; n < newestKnownMigration() && late == 0; n++ {
		if unknownAmong(map[int]bool{n: true}) == n {
			late = n
		}
	}
	cases := map[string]struct{ last, code string }{
		"a higher number":       {recordedAs(newestKnownMigration() + 1), "data_from_a_newer_version"},
		"a far higher number":   {recordedAs(100000), "data_from_a_newer_version"},
		"no number at all":      {`DELETE FROM identity_schema_migrations`, "data_version_unreadable"},
		"no list of the number": {`DROP TABLE identity_schema_migrations`, "data_version_unreadable"},
	}
	if late != 0 { // every number below the newest may have landed by now
		cases["a number that landed late"] = struct{ last, code string }{recordedAs(late), "data_from_a_newer_version"}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := aStoreThatWasKilled(t, c.last)
			before := databaseFiles(t, dir)
			s, err := NewSQLiteStore(dir)
			if err == nil {
				s.Close()
				t.Fatal("it was opened")
			}
			if !strings.Contains(err.Error(), c.code) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Errorf("the refusal does not say what happened: %v", err)
			}
			if databaseFiles(t, dir) != before {
				t.Error("the database was changed")
			}
		})
	}
}

// What opened before still opens: an empty directory, one whose first start
// was cut short, this version's own data after it was killed, and an older
// version's, which is brought forward.
func TestAStoreThatIsNotNewerOpens(t *testing.T) {
	newest := newestKnownMigration()
	cutShort := t.TempDir()
	if err := os.WriteFile(filepath.Join(cutShort, "identity.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"an empty directory":      t.TempDir(),
		"a first start cut short": cutShort,
		"this version's own":      aStoreThatWasKilled(t, `CREATE TABLE something (a TEXT)`),
		"an older version's": aStoreThatWasKilled(t,
			fmt.Sprintf(`DELETE FROM identity_schema_migrations WHERE version = %d`, newest)),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := NewSQLiteStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if recorded, err := identityRecordedVersions(s.db); err != nil || !recorded[newest] {
				t.Fatalf("it was not brought to this version: %v", err)
			}
		})
	}
}

// A data directory that cannot be made, because its path leads through a file,
// is told as that and not as data that cannot be read.
func TestADataDirectoryInsideAFileIsToldAsThat(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewSQLiteStore(filepath.Join(file, "data"))
	if err == nil {
		s.Close()
		t.Fatal("it was opened")
	}
	if !strings.Contains(err.Error(), "failed to create store directory") {
		t.Errorf("the refusal does not say what happened: %v", err)
	}
}
