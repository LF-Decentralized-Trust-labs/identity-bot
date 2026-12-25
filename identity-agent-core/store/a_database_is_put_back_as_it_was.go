package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"identity-agent-core/sqlitedb"
)

// ErrSnapshotHoldsAnIdentity refuses a put-back from a snapshot that holds
// an identity record.
var ErrSnapshotHoldsAnIdentity = errors.New("a database is put back only from a snapshot that holds no identity")

// PutBack makes this database hold exactly what the snapshot at path held:
// every row of every table is removed and the snapshot brought in as a restore
// brings one in, in one transaction, so nobody reading the database ever finds
// it emptied and not yet filled, and a put-back that fails leaves it as it was.
// It is how an abandoned restore leaves the database as it found it, from a
// snapshot taken before it wrote anything. The schema history is kept, and a
// table a virtual table stores itself in is emptied through that virtual
// table, never directly.
//
// The identity record is not emptied and copied like the rest, since it is
// written only behind proof (the_first_identity_record_needs_proof.go). A
// put-back is allowed only from a snapshot that holds no identity: one taken
// before a restore onto a device that held none, which is the only put-back
// there is. The record that restore wrote is removed
// (removeTheIdentityRecordOfARestorePutBack). A snapshot that holds an
// identity is refused with ErrSnapshotHoldsAnIdentity and nothing is changed,
// whatever this database holds: over another identity it would write a record
// with no proof, and over the same one it would empty that identity's key log,
// which the merge then does not take back from the snapshot (copyTable takes
// no key log row of the identity held).
func (s *SQLiteStore) PutBack(path string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("put the database back: %w", err)
	}
	before, err := identifierInSnapshot(ctx, conn, path)
	conn.Close()
	if err != nil {
		return err
	}
	if before != "" {
		return fmt.Errorf("%w: the snapshot to put back holds %s, so nothing was put back", ErrSnapshotHoldsAnIdentity, before)
	}
	// Every row, the exchanges still live included: this is this machine's
	// own database as it was.
	return s.importSnapshot(path, SeedAndKind{}, &ImportReport{}, true)
}

// aPutBackWaits is how long a put-back waits for whoever is using the database.
const aPutBackWaits = 30 * time.Second

// KeepNothingRemoved takes what PutBack removed off the disk too, and is called
// once after it. The rows PutBack deletes are overwritten as they go
// (importSnapshot); the pages freed before it, and the write-ahead log, still
// hold what the restore wrote.
func (s *SQLiteStore) KeepNothingRemoved() error {
	err := sqlitedb.GiveSpaceBack(s.db)
	var free int
	if err == nil {
		err = s.db.QueryRow("PRAGMA freelist_count").Scan(&free)
	}
	if err == nil && free > 0 {
		// A database that does not free its pages in steps.
		_, err = s.db.Exec("VACUUM")
	}
	if err == nil {
		err = sqlitedb.EmptyTheLog(s.db, aPutBackWaits)
	}
	if err != nil {
		return fmt.Errorf("take what was removed from the database off the disk: %w", err)
	}
	return nil
}

// emptyEveryTable removes every row of every table of main, in tx, but the
// schema history and the tables a virtual table stores itself in. The
// identity record goes by removeTheIdentityRecordOfARestorePutBack.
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
		if o.name == identityTable {
			if err := removeTheIdentityRecordOfARestorePutBack(ctx, tx); err != nil {
				return err
			}
			continue
		}
		if o.name == "credentials" {
			if err := removeEveryCredential(tx); err != nil {
				return err
			}
			continue
		}
		if err := notTheCredentialsTable(o.name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %q`, o.name)); err != nil {
			return fmt.Errorf("empty %s: %w", o.name, err)
		}
	}
	return nil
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
