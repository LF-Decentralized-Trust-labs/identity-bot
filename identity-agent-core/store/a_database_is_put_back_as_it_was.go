package store

import (
	"context"
	"fmt"
)

// PutBack makes this database hold exactly what the snapshot at path held:
// every row of every table is removed, then the snapshot is brought in as a
// restore brings one in (ImportSnapshot). It is how an abandoned restore
// leaves the database as it found it, from a snapshot taken before it wrote
// anything. The schema history is kept, and a table a virtual table stores
// itself in is emptied through that virtual table, never directly.
func (s *SQLiteStore) PutBack(path string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("put the database back: %w", err)
	}
	defer conn.Close()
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
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("put the database back: %w", err)
	}
	defer tx.Rollback()
	for _, o := range objects {
		if o.kind != "table" || shadow[o.name] || o.name == "identity_schema_migrations" {
			continue
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %q`, o.name)); err != nil {
			return fmt.Errorf("empty %s: %w", o.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("put the database back: %w", err)
	}
	conn.Close()
	// Every row, the exchanges still live included: this is this machine's
	// own database as it was.
	return s.importSnapshot(path, &ImportReport{}, true)
}
