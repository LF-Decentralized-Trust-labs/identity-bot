package store

import (
	"context"
	"database/sql"
	"fmt"
)

// PutBack makes this database hold exactly what the snapshot at path held:
// every row of every table is removed and the snapshot brought in as a restore
// brings one in, in one transaction, so nobody reading the database ever finds
// it emptied and not yet filled, and a put-back that fails leaves it as it was.
// It is how an abandoned restore leaves the database as it found it, from a
// snapshot taken before it wrote anything. The schema history is kept, and a
// table a virtual table stores itself in is emptied through that virtual
// table, never directly.
func (s *SQLiteStore) PutBack(path string) error {
	// Every row, the exchanges still live included: this is this machine's
	// own database as it was.
	return s.importSnapshot(path, &ImportReport{}, true)
}

// emptyEveryTable removes every row of every table of main, in tx, but the
// schema history and the tables a virtual table stores itself in.
func emptyEveryTable(ctx context.Context, conn *sql.Conn, tx *sql.Tx) error {
	objects, err := objectsIn(ctx, conn, "main")
	if err != nil {
		return err
	}
	var virtual []object
	for _, o := range objects {
		if o.kind == "table" && o.virtual {
			virtual = append(virtual, o)
		}
	}
	shadow, err := shadowTablesOf(virtual)
	if err != nil {
		return err
	}
	for _, o := range objects {
		if o.kind != "table" || shadow[o.name] || o.name == "identity_schema_migrations" {
			continue
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %q`, o.name)); err != nil {
			return fmt.Errorf("empty %s: %w", o.name, err)
		}
	}
	return nil
}
