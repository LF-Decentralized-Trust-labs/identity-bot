package run

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/server"
)

// everyFile is what a data directory holds: each file by its digest.
func everyFile(t *testing.T, dir string) map[string]string {
	t.Helper()
	held := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		held[path] = fmt.Sprintf("%x", sha256.Sum256(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// A core put back over data a newer version has changed does not start: it
// serves nothing, says what happened and what to do, and leaves every file as
// it was. Either numbered database stops it. With the newer number gone, the
// same data starts, so nothing else was what stopped it.
func TestACoreDoesNotStartOnDataANewerVersionHasChanged(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for file, table := range map[string]string{
		"identity.db": "identity_schema_migrations",
		"activity.db": "schema_migrations",
	} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("AGENT_DATA_DIR", dir)
			t.Setenv(server.LocalOwnerSecretEnv, "")
			t.Setenv("RELAY_BASE_URL", "")
			t.Setenv("PUBLIC_RELAY_BASE_URL", "")
			t.Setenv(devicekind.EnvVar, string(devicekind.Machine))
			serves := func() (served bool, err error) {
				t.Setenv("PORT", fmt.Sprint(freePort(t)))
				err = start(Options{}, nil, func() { served = true })
				return served, err
			}
			change := func(q string) {
				db, err := sql.Open("sqlite", filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if served, err := serves(); err != nil || !served {
				t.Fatalf("an empty directory did not start: %v", err)
			}
			change(`INSERT INTO ` + table + ` (version, description) VALUES (100000, 'from a newer version')`)
			before := everyFile(t, dir)
			served, err := serves()
			if err == nil || served {
				t.Fatalf("it started on data from a newer version: served %v, %v", served, err)
			}
			for _, says := range []string{"data_from_a_newer_version", "a newer version of this software",
				"nothing was changed", "Start the newer version again", file, "100000"} {
				if !strings.Contains(err.Error(), says) {
					t.Errorf("the refusal does not say %q: %v", says, err)
				}
			}
			after := everyFile(t, dir)
			for path, digest := range after {
				if before[path] != digest {
					t.Errorf("%s was written", path)
				}
			}
			for path := range before {
				if _, there := after[path]; !there {
					t.Errorf("%s was removed", path)
				}
			}
			change(`DELETE FROM ` + table + ` WHERE version = 100000`)
			if served, err := serves(); err != nil || !served {
				t.Fatalf("the same data without the newer number did not start: %v", err)
			}
		})
	}
}
