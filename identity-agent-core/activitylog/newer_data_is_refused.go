package activitylog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"identity-agent-core/sqlitedb"
)

// RefuseNewerData refuses a data directory whose activity log a newer version
// of this software has changed (sqlitedb.ErrNewerData), or that does not say
// which version did (sqlitedb.ErrCannotTellVersion), and changes nothing. A log
// still under its old name is judged under that name (AdoptTheLegacyName).
func RefuseNewerData(dataDir string) error {
	path := filepath.Join(dataDir, FileName)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		path = filepath.Join(dataDir, LegacyFileName)
	}
	return RefuseANewerLog(path)
}

// RefuseANewerLog is RefuseNewerData for the log kept at path, such as one
// taken out of a backup.
func RefuseANewerLog(path string) error {
	recorded, err := sqlitedb.RecordedNumbers(path, "schema_migrations")
	if err != nil {
		return err
	}
	newest := 0
	for _, m := range migrations {
		newest = max(newest, m.Version)
	}
	above := 0
	for v := range recorded {
		above = max(above, v)
	}
	if above > newest {
		return sqlitedb.NewerData(path, above)
	}
	return nil
}
