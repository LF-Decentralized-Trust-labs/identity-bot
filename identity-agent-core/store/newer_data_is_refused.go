package store

import (
	"path/filepath"

	"identity-agent-core/sqlitedb"
)

// RefuseNewerData refuses a data directory whose identity.db a newer version
// of this software has changed (sqlitedb.ErrNewerData), or that does not say
// which version did (sqlitedb.ErrCannotTellVersion), and changes nothing. A
// directory with no database yet is accepted, and so is an older database,
// which NewSQLiteStore brings forward.
//
// Newer is judged as a backup's database is (unknownMigrationIn): by a number
// this build does not list, not by the highest alone, since migrations can
// land out of order.
func RefuseNewerData(dir string) error {
	path := filepath.Join(dir, "identity.db")
	recorded, err := sqlitedb.RecordedNumbers(path, "identity_schema_migrations")
	if err != nil {
		return err
	}
	if n := unknownAmong(recorded); n != 0 {
		return sqlitedb.NewerData(path, n)
	}
	return nil
}
