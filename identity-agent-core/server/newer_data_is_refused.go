package server

import (
	"errors"

	"identity-agent-core/activitylog"
	"identity-agent-core/sqlitedb"
	"identity-agent-core/store"
)

// refuseNewerData refuses to start on data a newer version of this software
// has changed (ADR-026 Amendment 1). It is the first thing New does, so an
// older program put back over a newer one writes nothing, signs nothing and
// reaches nobody.
//
// Only a number that was read stops the start here. One that cannot be read is
// left to whichever store opens that database, which refuses it too: the
// identity's then ends the start, and the activity log's leaves the Identity
// Agent without its log, as any log that does not open does. It is not decided
// here because on a full black box a database may be unreadable only until
// the storage reserve is given back, which comes next.
func refuseNewerData(dataDir string) error {
	for _, refuse := range []func(string) error{store.RefuseNewerData, activitylog.RefuseNewerData} {
		if err := refuse(dataDir); errors.Is(err, sqlitedb.ErrNewerData) {
			return err
		}
	}
	return nil
}
