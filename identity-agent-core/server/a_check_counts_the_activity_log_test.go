package server

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/store"
)

// anArchiveWithALongActivityLog replaces the world's archive with one whose
// activity log is more than atLeast bytes, and marked as a newer version's
// where newer says so. It answers the sizes of the log and the database in it.
func (w *aCheckWorld) anArchiveWithALongActivityLog(t *testing.T, atLeast int64, newer bool) (logSize, dbSize int64) {
	t.Helper()
	al, err := activitylog.Open(w.machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	do := []string{`CREATE TABLE a_long_log (what BLOB)`, fmt.Sprintf(`INSERT INTO a_long_log VALUES (zeroblob(%d))`, atLeast)}
	if newer {
		do = append(do, `INSERT INTO schema_migrations (version, description) VALUES (100000, 'newer')`)
	}
	for _, stmt := range do {
		if _, err := al.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	size := func(name string) int64 {
		fi, err := os.Stat(filepath.Join(w.machine.DataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	w.archive = aScheduledArchiveAsOwner(t, w.machine, w.ownerSeed, w.ownerAID)
	return size(activitylog.FileName), size("identity.db")
}

// The activity log is counted before it is unpacked on a sealed volume: where
// the volume has room for the database and not for the log, the check is refused
// no_room before a byte is written, and nothing is left. With room for the log
// it passes, and a log a newer version changed is refused as newer, not as
// damaged.
func TestACheckOnASealedVolumeCountsTheActivityLog(t *testing.T) {
	setFor(t, dataDirIsOnTheSealedVolume, func(string) bool { return true })
	for name, c := range map[string]struct {
		newer, room bool
		state, code string
	}{
		"no room for the log":        {false, false, restoreStateRefused, "no_room"},
		"room for the log":           {false, true, restoreStatePassed, ""},
		"room for a newer one's log": {true, true, restoreStateRefused, backup.CodeNewerThanThisSoftware},
	} {
		t.Run(name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			logSize, dbSize := w.anArchiveWithALongActivityLog(t, restoreScratchMargin+(16<<20), c.newer)
			// Room for all the database needs, and less than the log alone.
			free := 2*dbSize + restoreScratchMargin
			if free >= logSize {
				t.Fatalf("the log of %d bytes would fit in %d: this proves nothing", logSize, free)
			}
			if c.room {
				free = logSize + restoreScratchMargin
			}
			setFor(t, restoreFreeBytes, func(string) (int64, error) { return free, nil })
			w.told(t, store.ExchangeKindBackupCheck)
			state, code := w.approveAndSettle(t)
			if state != c.state || code != c.code {
				t.Errorf("a log of %d bytes with %d free ended %s (%s), want %s (%s)", logSize, free, state, code, c.state, c.code)
			}
			// A check that writes makes restore-scratch first and leaves it
			// there, empty: where it is missing, nothing was written.
			scratch := filepath.Join(w.fresh.DataDir, "restore-scratch")
			_, err := os.Stat(scratch)
			if wrote := err == nil; wrote != c.room {
				t.Errorf("the check wrote on the volume: %v, want %v", wrote, c.room)
			}
			if entries, _ := os.ReadDir(scratch); len(entries) != 0 {
				t.Errorf("the scratch place kept %d entries", len(entries))
			}
			if left, _ := filepath.Glob(filepath.Join(w.fresh.DataDir, backup.RestoringPrefix+"*")); len(left) != 0 {
				t.Errorf("the check left %v", left)
			}
		})
	}
}
