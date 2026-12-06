package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// State from before the key derivation contract's Amendment 1 is not
// supported (ADR-089 Amendment 1, decision 14): a contact whose identifier of
// ours, or an owner identity whose key, was made at an index of the earlier
// tree (key scheme 0) is never read. A store that holds one is refused as a
// whole, where it is opened and where a backup of it would be restored, rather
// than each such row failing on its own where its key is next wanted.

// ErrStateFromBeforeThisKeyDesign refuses a store, or a backup of one, that
// holds state made before this key design. The Identity Agent that holds it is
// founded again: a person's device from its recovery words, which make the
// same identity, and a machine by its owner.
var ErrStateFromBeforeThisKeyDesign = errors.New("state_from_before_this_key_design")

// EarlierSchemeRows names what this store holds that was made at an index of
// the earlier tree, one line per kind of row. None is the supported case.
func (s *SQLiteStore) EarlierSchemeRows() ([]string, error) {
	return earlierSchemeRowsIn(s.db, "main")
}

// earlierSchemeRowsIn is EarlierSchemeRows for the database attached as
// schema, or opened on its own as main.
func earlierSchemeRowsIn(db *sql.DB, schema string) ([]string, error) {
	checks := []struct{ what, query string }{
		{"contacts whose identifier of ours was made at an index",
			`SELECT COUNT(*) FROM ` + schema + `.contacts WHERE key_scheme = 0 AND relationship_aid <> ''`},
		{"owner identities made at an index",
			`SELECT COUNT(*) FROM ` + schema + `.machine_owner_identities WHERE key_scheme = 0`},
	}
	var found []string
	for _, c := range checks {
		var n int
		if err := db.QueryRow(c.query).Scan(&n); err != nil {
			return nil, fmt.Errorf("whether this store holds %s could not be read: %w", c.what, err)
		}
		if n > 0 {
			found = append(found, fmt.Sprintf("%s (%d)", c.what, n))
		}
	}
	return found, nil
}
