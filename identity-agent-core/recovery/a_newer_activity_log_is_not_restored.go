package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/sqlitedb"
)

// refuseANewerActivityLog refuses an archive whose activity log a newer version
// of this software has changed, as PrepareSnapshotForImport refuses its
// identity database. An Identity Agent does not start on such a log, so one
// restored here would be locked out at its next start. The log is unpacked in
// workDir to be read, and the copy is removed before this returns.
//
// A log that does not say which version changed it is passed over here: it is
// restored as it is, and not opened at the next start.
func refuseANewerActivityLog(workDir string, files []fileSection) error {
	for _, f := range files {
		// Without regard to case, as a file system that ignores case opens it.
		if !strings.EqualFold(filepath.ToSlash(f.rel), activitylog.FileName) {
			continue
		}
		dir, err := os.MkdirTemp(workDir, backup.RestoringPrefix)
		if err != nil {
			return fmt.Errorf("make room for the backed-up activity log: %w", err)
		}
		backup.InUse(dir)
		defer func() {
			backup.NoLongerInUse(dir)
			os.RemoveAll(dir)
		}()
		path := filepath.Join(dir, activitylog.FileName)
		if err := os.WriteFile(path, f.raw, 0o600); err != nil {
			return fmt.Errorf("unpack the backed-up activity log: %w", err)
		}
		if err := activitylog.RefuseANewerLog(path); errors.Is(err, sqlitedb.ErrNewerData) {
			return fmt.Errorf("this backup was made by a newer version of the software (its activity log " +
				"has a change this build does not know) — update the software and run the recovery again")
		}
	}
	return nil
}
