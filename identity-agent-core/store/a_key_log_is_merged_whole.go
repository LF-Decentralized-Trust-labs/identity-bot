package store

import (
	"context"
	"database/sql"
	"fmt"
)

// mergeContactLogs merges the key log of our own identifier with each contact,
// whole, as an owner identity's is (ownerLogToTake): the backup's events are
// taken where they carry on the log held here, or replace one here that does
// not verify. Otherwise the log held here stands. So does one that does not
// verify where the backup's is shorter: its events show that later places were
// used, and without them the next event would take one of those places again.
//
// Where none is held here the backup's is taken as it is, damaged or not: one
// that does not verify is never extended, and with none kept the next event
// would take the place of one the contact may have been shown.
//
// It runs once the contacts are merged and reads theirs alone: the log of an
// identifier no contact kept here names is not brought back.
func mergeContactLogs(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT relationship_aid FROM main.contacts
		WHERE relationship_aid <> '' AND relationship_aid NOT IN (SELECT aid FROM restored.machine_owner_identities
			UNION SELECT aid FROM main.machine_owner_identities
			UNION SELECT aid FROM main.identity)
		ORDER BY relationship_aid`)
	if err != nil {
		return fmt.Errorf("list our identifiers with contacts: %w", err)
	}
	var ours []string
	for rows.Next() {
		var aid string
		if err := rows.Scan(&aid); err != nil {
			rows.Close()
			return fmt.Errorf("list our identifiers with contacts: %w", err)
		}
		ours = append(ours, aid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list our identifiers with contacts: %w", err)
	}
	for _, aid := range ours {
		held, err := logIn(ctx, tx, "main", aid)
		if err != nil {
			return err
		}
		offered, err := logIn(ctx, tx, "restored", aid)
		if err != nil {
			return err
		}
		from, _ := ownerLogToTake(aid, held, offered)
		switch {
		case len(offered) == 0:
		case len(held) == 0:
			from = 0
		case offered[len(offered)-1].SequenceNumber < held[len(held)-1].SequenceNumber:
			from = -1
		}
		if from >= 0 {
			if err := takeLogFrom(ctx, tx, aid, from, offered); err != nil {
				return err
			}
		}
	}
	return nil
}

// logIn is the key log one of the two databases holds for aid.
func logIn(ctx context.Context, tx *sql.Tx, schema, aid string) ([]EventRecord, error) {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(
		`SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		        timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		   FROM %s.kel WHERE aid = ? ORDER BY seq_num ASC`, schema), aid)
	if err != nil {
		return nil, fmt.Errorf("read the key log of %s: %w", aid, err)
	}
	defer rows.Close()
	events, err := scanEvents(rows)
	if err != nil {
		return nil, fmt.Errorf("read the key log of %s: %w", aid, err)
	}
	return events, nil
}

// takeLogFrom puts the backup's events of aid's key log, from place from on,
// in place of every one held here from there on.
func takeLogFrom(ctx context.Context, tx *sql.Tx, aid string, from int, offered []EventRecord) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.kel WHERE aid = ? AND seq_num >= ?`, aid, from); err != nil {
		return fmt.Errorf("restore the key log of %s: %w", aid, err)
	}
	for _, ev := range offered[from:] {
		if err := insertEvent(tx, ev); err != nil {
			return fmt.Errorf("restore the key log of %s: %w", aid, err)
		}
	}
	return nil
}
