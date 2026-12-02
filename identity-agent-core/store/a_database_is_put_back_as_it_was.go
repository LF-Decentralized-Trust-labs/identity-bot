package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PutBack makes this database hold exactly what the snapshot at path held:
// every row of every table is removed, then the snapshot is brought in as a
// restore brings one in (ImportSnapshot). It is how an abandoned restore
// leaves the database as it found it, from a snapshot taken before it wrote
// anything. The schema history is kept, and a table a virtual table stores
// itself in is emptied through that virtual table, never directly.
//
// The identity record is not emptied and copied like the rest, since it is
// written only behind proof (the_first_identity_record_needs_proof.go). A
// put-back is allowed only where no identity was held before the restore, so
// the snapshot holds none, and the record the restore wrote is removed
// (removeTheIdentityRecordOfARestorePutBack). A snapshot that does hold an
// identity is put back only over that same identity, whose record stays and
// is updated from the snapshot's; over any other, nothing is changed.
func (s *SQLiteStore) PutBack(path string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("put the database back: %w", err)
	}
	defer conn.Close()
	before, err := identifierInSnapshot(ctx, conn, path)
	if err != nil {
		return err
	}
	var now string
	if err := conn.QueryRowContext(ctx, `SELECT aid FROM identity ORDER BY rowid LIMIT 1`).Scan(&now); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("put the database back: %w", err)
	}
	if before != "" && before != now {
		return fmt.Errorf("%w: the snapshot to put back holds %s and this database does not, and an identity "+
			"record is not written without its proof, so nothing was put back", ErrIdentifierMayNotChange, before)
	}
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
		if o.name == identityTable {
			if before == "" {
				if err := removeTheIdentityRecordOfARestorePutBack(ctx, tx); err != nil {
					return err
				}
			}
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
	return s.ImportSnapshot(path)
}

// removeTheIdentityRecordOfARestorePutBack removes the identity record an
// abandoned restore wrote, where the database held none before it.
func removeTheIdentityRecordOfARestorePutBack(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM identity`); err != nil {
		return fmt.Errorf("remove the identity record the restore wrote: %w", err)
	}
	return nil
}

// identifierInSnapshot is the identifier of the identity record the database
// snapshot at path holds, or empty where it holds none.
func identifierInSnapshot(ctx context.Context, conn *sql.Conn, path string) (string, error) {
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS putback", path); err != nil {
		return "", fmt.Errorf("open the snapshot to put back: %w", err)
	}
	defer conn.ExecContext(ctx, "DETACH DATABASE putback")
	var present int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM putback.sqlite_master
		  WHERE type='table' AND name='identity'`).Scan(&present); err != nil {
		return "", fmt.Errorf("read the snapshot to put back: %w", err)
	}
	if present == 0 {
		return "", nil
	}
	var aid string
	err := conn.QueryRowContext(ctx, `SELECT aid FROM putback.identity ORDER BY rowid LIMIT 1`).Scan(&aid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read the snapshot to put back: %w", err)
	}
	return aid, nil
}
