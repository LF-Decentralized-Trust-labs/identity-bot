package watcher

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"identity-agent-core/store"
)

// SQLiteStore implements Store against identity.db watcher tables.
type SQLiteStore struct {
	db *sql.DB
}

func NewSQLiteStore(db *sql.DB) *SQLiteStore {
	return &SQLiteStore{db: db}
}

func (s *SQLiteStore) RecordFirstSeen(rec FirstSeenRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO kel_first_seen (
			aid, sequence_num, kel_digest, first_seen_at, last_confirmed_at,
			seen_count, source_type, source_url, proven
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(aid, sequence_num) DO UPDATE SET
			kel_digest = CASE WHEN kel_first_seen.proven = 1 AND excluded.proven = 0
				THEN kel_first_seen.kel_digest ELSE excluded.kel_digest END,
			proven = MAX(kel_first_seen.proven, excluded.proven),
			last_confirmed_at = excluded.last_confirmed_at,
			seen_count = kel_first_seen.seen_count + 1`,
		rec.AID, rec.SequenceNum, rec.KelDigest,
		rec.FirstSeenAt.UTC().Format(time.RFC3339),
		rec.LastConfirmedAt.UTC().Format(time.RFC3339),
		rec.SeenCount, string(rec.SourceType), rec.SourceURL, boolToInt(rec.Proven),
	)
	return err
}

func (s *SQLiteStore) getFirstSeen(aid string, seq int) (*FirstSeenRecord, error) {
	row := s.db.QueryRow(`
		SELECT aid, sequence_num, kel_digest, first_seen_at, last_confirmed_at,
		       seen_count, source_type, COALESCE(source_url, ''), proven
		FROM kel_first_seen WHERE aid = ? AND sequence_num = ?`, aid, seq)
	return scanFirstSeen(row)
}

func (s *SQLiteStore) listFirstSeen(aid string) ([]FirstSeenRecord, error) {
	rows, err := s.db.Query(`
		SELECT aid, sequence_num, kel_digest, first_seen_at, last_confirmed_at,
		       seen_count, source_type, COALESCE(source_url, ''), proven
		FROM kel_first_seen WHERE aid = ? ORDER BY sequence_num`, aid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirstSeenRecord
	for rows.Next() {
		rec, err := scanFirstSeenRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) InsertDuplicityAlert(alert DuplicityAlert) (int64, error) {
	return s.InsertDuplicityAlertContext(context.Background(), alert)
}

// alertSecondsMoved bounds how far an alert's time is moved to keep it apart
// from resolved alerts with its identity (see InsertDuplicityAlertContext).
const alertSecondsMoved = 60

// InsertDuplicityAlertContext is InsertDuplicityAlert under the caller's
// context. A context with no deadline leaves the wait for a busy database to
// the store's own busy timeout.
//
// It returns the id of the alert that now stands for what was asked: the row
// it wrote, or the row already stored that made the store ignore the write.
func (s *SQLiteStore) InsertDuplicityAlertContext(ctx context.Context, alert DuplicityAlert) (int64, error) {
	if alert.Kind == "" {
		alert.Kind = AlertKindDuplicity
	}
	// One transaction: its first statement is the write, which takes the
	// store's write lock, so no other writer resolves or adds an alert between
	// an ignored write and the reads that find the row it was ignored for.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	at := alert.DetectedAt.UTC()
	for moved := 0; moved <= alertSecondsMoved; moved++ {
		detectedAt := at.Format(time.RFC3339)
		// An alert is identified by what it says, when, and what kind it is,
		// and an alert about a watcher also by that watcher's address
		// (migration 68). So the same one seen again within the same second is
		// the same alert, a duplicity never collides with a watcher alert, and
		// two watchers flagged in one second are two alerts.
		res, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO duplicity_alerts (
				aid, sequence_num, our_digest, their_digest, source_url, detected_at, resolved, resolution_note, kind, evidence_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			alert.AID, alert.SequenceNum, alert.OurDigest, alert.TheirDigest,
			alert.SourceURL, detectedAt,
			boolToInt(alert.Resolved), alert.ResolutionNote, alert.Kind, alert.Evidence,
		)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			id, err := res.LastInsertId()
			if err != nil {
				return 0, err
			}
			return id, tx.Commit()
		}
		// The write was ignored. Read back the row with this identity; another
		// kind, or another watcher, with the same values is not the alert that
		// was asked for.
		var id int64
		var resolved int
		err = tx.QueryRowContext(ctx, `
			SELECT id, COALESCE(resolved, 0) FROM duplicity_alerts
			 WHERE aid = ? AND sequence_num = ? AND our_digest = ? AND their_digest = ? AND detected_at = ?
			   AND COALESCE(kind, 'duplicity') = ?
			   AND (COALESCE(kind, 'duplicity') <> 'watcher' OR COALESCE(source_url, '') = ?)`,
			alert.AID, alert.SequenceNum, alert.OurDigest, alert.TheirDigest, detectedAt, alert.Kind, alert.SourceURL).Scan(&id, &resolved)
		if err == nil {
			if resolved == 0 || alert.Resolved {
				return id, tx.Commit()
			}
			// The alert with this identity was resolved within this same
			// second, and a resolved alert holds nothing. What was asked for
			// is an open one, and the second is the finest an alert's time
			// goes, so the new alert is kept under the next second.
			at = at.Add(time.Second)
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		// The open-alert index can ignore a write for the same fork made in
		// another second, or from the fork's other side. That alert is the one
		// that was asked for.
		err = tx.QueryRowContext(ctx, `
			WITH asked (sequence_num, our_digest, their_digest, evidence_json) AS (VALUES (?, ?, ?, ?))
			SELECT d.id FROM duplicity_alerts d, asked
			 WHERE d.aid = ? AND `+store.ForkKeySQL("d.")+` = `+store.ForkKeySQL("asked.")+`
			   AND d.kind = 'duplicity' AND ? = 'duplicity' AND COALESCE(d.resolved, 0) = 0`,
			alert.SequenceNum, alert.OurDigest, alert.TheirDigest, alert.Evidence, alert.AID, alert.Kind).Scan(&id)
		if err == nil {
			return id, tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		return 0, fmt.Errorf("the %s alert for %s at %d was not stored, and no stored alert accounts for it",
			alert.Kind, alert.AID, alert.SequenceNum)
	}
	return 0, fmt.Errorf("the %s alert for %s at %d was not stored: an alert with its identity was resolved in each of the %d seconds from %s",
		alert.Kind, alert.AID, alert.SequenceNum, alertSecondsMoved+1, alert.DetectedAt.UTC().Format(time.RFC3339))
}

func (s *SQLiteStore) giveAlertProof(id int64, evidence string) error {
	res, err := s.db.Exec(`UPDATE duplicity_alerts SET evidence_json = ?
		 WHERE id = ? AND evidence_json = '' AND COALESCE(resolved, 0) = 0`, evidence, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(errAlertChanged, err)
	}
	return nil
}

func (s *SQLiteStore) listDuplicityAlerts(aid string) ([]DuplicityAlert, error) {
	rows, err := s.db.Query(`
		`+alertColumns+`
		FROM duplicity_alerts WHERE aid = ? ORDER BY detected_at DESC, id DESC`, aid)
	if err != nil {
		return nil, err
	}
	return scanAlerts(rows)
}

const alertColumns = `SELECT id, aid, sequence_num, our_digest, their_digest, COALESCE(source_url, ''),
		       detected_at, COALESCE(resolved, 0), COALESCE(resolution_note, ''), COALESCE(kind, 'duplicity'), COALESCE(evidence_json, ''),
		       COALESCE((SELECT acknowledged_at FROM watcher_alert_ack WHERE alert_id = duplicity_alerts.id), '')`

func (s *SQLiteStore) listAllAlerts() ([]DuplicityAlert, error) {
	rows, err := s.db.Query(alertColumns + ` FROM duplicity_alerts ORDER BY detected_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	return scanAlerts(rows)
}

func (s *SQLiteStore) getAlert(id int64) (*DuplicityAlert, error) {
	rows, err := s.db.Query(alertColumns+` FROM duplicity_alerts WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	found, err := scanAlerts(rows)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func scanAlerts(rows *sql.Rows) ([]DuplicityAlert, error) {
	defer rows.Close()
	var out []DuplicityAlert
	for rows.Next() {
		var a DuplicityAlert
		var detected, acked string
		var resolved int
		if err := rows.Scan(&a.ID, &a.AID, &a.SequenceNum, &a.OurDigest, &a.TheirDigest,
			&a.SourceURL, &detected, &resolved, &a.ResolutionNote, &a.Kind, &a.Evidence, &acked); err != nil {
			return nil, err
		}
		a.DetectedAt, _ = time.Parse(time.RFC3339, detected)
		a.AcknowledgedAt, _ = time.Parse(time.RFC3339, acked)
		a.Resolved = resolved != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// AcknowledgeAlert records that the owner has seen an alert. The first time
// stands: acknowledging again does not move it.
func (s *SQLiteStore) AcknowledgeAlert(id int64, at time.Time) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (?, ?)`,
		id, at.UTC().Format(time.RFC3339))
	return err
}

// ResolveAlert closes an alert with the owner's note. It also counts as seen.
// It returns ErrAlertAlreadyResolved when no open alert has that id.
func (s *SQLiteStore) ResolveAlert(id int64, note string, at time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// One statement decides: of two resolves at once, only one changes a row.
	res, err := tx.Exec(`UPDATE duplicity_alerts SET resolved = 1, resolution_note = ?
		 WHERE id = ? AND COALESCE(resolved, 0) = 0`, note, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrAlertAlreadyResolved
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (?, ?)`,
		id, at.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) SaveContactCheck(c ContactCheck) error {
	if c.Sources == nil {
		c.Sources = []CheckSource{}
	}
	src, err := json.Marshal(c.Sources)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO watcher_contact_check (aid, checked_at, verdict, reason, sources_json)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(aid) DO UPDATE SET checked_at = excluded.checked_at, verdict = excluded.verdict,
		    reason = excluded.reason, sources_json = excluded.sources_json`,
		c.AID, c.CheckedAt, c.Verdict, c.Reason, string(src))
	return err
}

func (s *SQLiteStore) getContactCheck(aid string) (*ContactCheck, error) {
	rows, err := s.db.Query(`SELECT aid, checked_at, verdict, reason, sources_json FROM watcher_contact_check WHERE aid = ?`, aid)
	if err != nil {
		return nil, err
	}
	found, err := scanChecks(rows)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

func (s *SQLiteStore) listContactChecks() ([]ContactCheck, error) {
	rows, err := s.db.Query(`SELECT aid, checked_at, verdict, reason, sources_json FROM watcher_contact_check ORDER BY aid`)
	if err != nil {
		return nil, err
	}
	return scanChecks(rows)
}

func scanChecks(rows *sql.Rows) ([]ContactCheck, error) {
	defer rows.Close()
	var out []ContactCheck
	for rows.Next() {
		var c ContactCheck
		var src string
		if err := rows.Scan(&c.AID, &c.CheckedAt, &c.Verdict, &c.Reason, &src); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(src), &c.Sources); err != nil || c.Sources == nil {
			c.Sources = []CheckSource{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) IsOptedOut(aid string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM watcher_opt_out WHERE aid = ?`, aid).Scan(&n)
	return n > 0, err
}

func (s *SQLiteStore) SetOptOut(aid string, optedOut bool) error {
	if optedOut {
		_, err := s.db.Exec(`INSERT OR IGNORE INTO watcher_opt_out (aid) VALUES (?)`, aid)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM watcher_opt_out WHERE aid = ?`, aid)
	return err
}

func (s *SQLiteStore) GetConfig(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM watcher_config WHERE key = ?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return val, err
}

func (s *SQLiteStore) SetConfig(key, value string) error {
	_, err := s.db.Exec(`
		INSERT INTO watcher_config (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *SQLiteStore) PruneIntermediate(aid string, keepSeqs []int) error {
	if len(keepSeqs) == 0 {
		return nil
	}
	placeholders := strings.Repeat("?,", len(keepSeqs))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]interface{}, 0, len(keepSeqs)+1)
	args = append(args, aid)
	for _, seq := range keepSeqs {
		args = append(args, seq)
	}
	_, err := s.db.Exec(
		fmt.Sprintf(`DELETE FROM kel_first_seen WHERE aid = ? AND sequence_num NOT IN (%s)`, placeholders),
		args...,
	)
	return err
}

func (s *SQLiteStore) getSeenLog(aid string) ([][]byte, error) {
	var js string
	err := s.db.QueryRow(`SELECT messages_json FROM kel_seen_log WHERE aid = ?`, aid).Scan(&js)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var enc []string
	if err := json.Unmarshal([]byte(js), &enc); err != nil {
		return nil, fmt.Errorf("the kept log of %s does not read: %w", aid, err)
	}
	out := make([][]byte, 0, len(enc))
	for _, e := range enc {
		b, err := base64.StdEncoding.DecodeString(e)
		if err != nil {
			return nil, fmt.Errorf("the kept log of %s does not read: %w", aid, err)
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *SQLiteStore) saveSeenLog(aid string, messages [][]byte, seq int, at time.Time) error {
	enc := make([]string, 0, len(messages))
	for _, m := range messages {
		enc = append(enc, base64.StdEncoding.EncodeToString(m))
	}
	js, err := json.Marshal(enc)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO kel_seen_log (aid, messages_json, sequence_num, saved_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(aid) DO UPDATE SET messages_json = excluded.messages_json,
			sequence_num = excluded.sequence_num, saved_at = excluded.saved_at`,
		aid, string(js), seq, at.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) PruneStale(before time.Time) (int, error) {
	res, err := s.db.Exec(`
		DELETE FROM kel_first_seen
		WHERE aid IN (
			SELECT aid FROM kel_first_seen
			GROUP BY aid
			HAVING MAX(last_confirmed_at) < ?
		)`, before.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	// A kept log outlives nothing it was kept for.
	if _, err := s.db.Exec(`DELETE FROM kel_seen_log WHERE aid NOT IN (SELECT aid FROM kel_first_seen)`); err != nil {
		return int(n), err
	}
	return int(n), nil
}

func scanFirstSeen(row *sql.Row) (*FirstSeenRecord, error) {
	var rec FirstSeenRecord
	var firstSeen, lastConfirmed, sourceType string
	var proven int
	if err := row.Scan(&rec.AID, &rec.SequenceNum, &rec.KelDigest,
		&firstSeen, &lastConfirmed, &rec.SeenCount, &sourceType, &rec.SourceURL, &proven); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	rec.FirstSeenAt, _ = time.Parse(time.RFC3339, firstSeen)
	rec.LastConfirmedAt, _ = time.Parse(time.RFC3339, lastConfirmed)
	rec.SourceType = SourceType(sourceType)
	rec.Proven = proven != 0
	return &rec, nil
}

func scanFirstSeenRow(rows *sql.Rows) (*FirstSeenRecord, error) {
	var rec FirstSeenRecord
	var firstSeen, lastConfirmed, sourceType string
	var proven int
	if err := rows.Scan(&rec.AID, &rec.SequenceNum, &rec.KelDigest,
		&firstSeen, &lastConfirmed, &rec.SeenCount, &sourceType, &rec.SourceURL, &proven); err != nil {
		return nil, err
	}
	rec.FirstSeenAt, _ = time.Parse(time.RFC3339, firstSeen)
	rec.LastConfirmedAt, _ = time.Parse(time.RFC3339, lastConfirmed)
	rec.SourceType = SourceType(sourceType)
	rec.Proven = proven != 0
	return &rec, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
