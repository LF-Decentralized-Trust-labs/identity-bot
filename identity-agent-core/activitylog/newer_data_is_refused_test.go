package activitylog_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/activitylog"
)

// A log a newer version has changed is not opened, renamed or changed, under
// its own name or its old one; nor is one that says no number.
func TestALogANewerVersionHasChangedIsNotOpened(t *testing.T) {
	for name, c := range map[string]struct{ last, file, code string }{
		"newer":                    {`INSERT INTO schema_migrations (version, description) VALUES (100000, 'newer')`, activitylog.FileName, "data_from_a_newer_version"},
		"newer, with its old name": {`INSERT INTO schema_migrations (version, description) VALUES (100000, 'newer')`, activitylog.LegacyFileName, "data_from_a_newer_version"},
		"no number":                {`DROP TABLE schema_migrations`, activitylog.FileName, "data_version_unreadable"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			l, err := activitylog.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.DB().Exec(c.last); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, c.file)
			if err := os.Rename(filepath.Join(dir, activitylog.FileName), path); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if l, err := activitylog.Open(dir); err == nil {
				l.Close()
				t.Fatal("it was opened")
			} else if !strings.Contains(err.Error(), c.code) {
				t.Errorf("the refusal does not say what happened: %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
				t.Errorf("the log was changed or moved: %v", err)
			}
		})
	}
}
