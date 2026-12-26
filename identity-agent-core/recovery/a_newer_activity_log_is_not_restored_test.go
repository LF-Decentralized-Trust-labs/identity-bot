package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/store"
)

// anActivityLogChangedBy is an activity log's file after statement ran on it.
func anActivityLogChangedBy(t *testing.T, statement string) []byte {
	t.Helper()
	dir := t.TempDir()
	l, err := activitylog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.DB().Exec(statement); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, activitylog.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A backup whose activity log a newer version has changed is refused before
// anything is written, by the restore and by the check made before one: the
// Identity Agent would not start again on it. Under the log's old name too. A
// backup with this version's log passes both.
func TestABackupWithANewerActivityLogIsRefused(t *testing.T) {
	newer := anActivityLogChangedBy(t, `INSERT INTO schema_migrations (version, description) VALUES (100000, 'newer')`)
	ours := anActivityLogChangedBy(t, `CREATE TABLE something (a TEXT)`)
	for name, c := range map[string]struct {
		section string
		raw     []byte
		refused bool
	}{
		"newer":                    {"file:activity.db", newer, true},
		"newer, with its old name": {"file:sandbox.db", newer, true},
		"this version's":           {"file:activity.db", ours, false},
	} {
		t.Run(name, func(t *testing.T) {
			payload := func() *RestoredPayload {
				return &RestoredPayload{Bundle: &backup.PayloadBundle{Sections: map[string][]byte{
					c.section: append([]byte(nil), c.raw...)}}}
			}
			dir := t.TempDir()
			st, err := store.NewSQLiteStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			_, restore := (&Service{DataDir: dir, Store: st}).checkBeforeWriting(payload())
			check := CheckItWouldRestore(filepath.Join(t.TempDir(), "scratch"), payload())
			for what, err := range map[string]error{"the restore": restore, "the check": check} {
				if !c.refused {
					if err != nil {
						t.Errorf("%s: %v", what, err)
					}
					continue
				}
				if err == nil || !strings.Contains(err.Error(), "newer version") || !strings.Contains(err.Error(), "update the software") {
					t.Errorf("%s did not refuse it with what to do: %v", what, err)
				}
			}
			left, _ := filepath.Glob(filepath.Join(dir, backup.RestoringPrefix+"*"))
			if _, err := os.Stat(filepath.Join(dir, activitylog.FileName)); err == nil || len(left) != 0 {
				t.Errorf("the check left something in the data directory: %v", left)
			}
		})
	}
}
