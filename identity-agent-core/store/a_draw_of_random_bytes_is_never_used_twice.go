package store

// A key made from random bytes is made from bytes never drawn before
// (ADR-089 Amendment 1).
//
// Every draw of random bytes that a key is made from has its SHA-256 recorded
// in key_draws before anything is made from it. The table's primary key is the
// check: a second insert of the same digest fails, and that failure, and no
// other, is a repeat. A caller draws again or refuses (server/a_draw_is_never_used_twice.go).
//
// A digest recorded with no row that keeps its bytes (a write that failed after
// it, or a key used once and never kept) costs nothing: those bytes are only
// refused again.
//
// The rows that keep bytes, a contact's and an owner identity's, also hold them
// under a unique index, so the bytes of two rows can never be the same either,
// whatever the table of draws holds.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// DrawnSize is the length of every draw a key is made from.
const DrawnSize = 32

// ErrDrawRepeated is that these random bytes were drawn before on this device,
// or are already the bytes of another row.
var ErrDrawRepeated = errors.New("these random bytes were drawn before, so no key is made from them")

// ErrDrawNotRecorded is that a row was offered bytes whose draw was never
// recorded: the order the rule needs (record the draw, then make the key, then
// keep it) was not followed.
var ErrDrawNotRecorded = errors.New("the draw these bytes came from was not recorded first")

// ErrContactHasAKey is that a contact already has its own identifier with it.
// Its identifier and the key it is made from are written once.
var ErrContactHasAKey = errors.New("this contact already has its own identifier, which is never replaced")

// DrawDigest is what key_draws holds for a draw: its SHA-256.
func DrawDigest(drawn []byte) []byte {
	sum := sha256.Sum256(drawn)
	return sum[:]
}

// RecordDraw records the draw's digest under the purpose its key is made for.
// It returns ErrDrawRepeated when the same bytes were recorded before, and any
// other failure as itself: only a repeat is a repeat.
func (s *SQLiteStore) RecordDraw(purpose int, drawn []byte) error {
	if len(drawn) == 0 {
		return fmt.Errorf("an empty draw is not recorded")
	}
	_, err := s.db.Exec(`INSERT INTO key_draws (digest, purpose, drawn_at) VALUES (?, ?, ?)`,
		DrawDigest(drawn), purpose, time.Now().UTC().Format(time.RFC3339Nano))
	if isUniqueViolation(err) {
		return ErrDrawRepeated
	}
	if err != nil {
		return fmt.Errorf("could not record the draw: %w", err)
	}
	return nil
}

// DrawWasRecorded says whether the draw's digest is in key_draws.
func (s *SQLiteStore) DrawWasRecorded(drawn []byte) (bool, error) {
	return drawWasRecorded(s.db, drawn)
}

func drawWasRecorded(q interface {
	QueryRow(string, ...any) *sql.Row
}, drawn []byte) (bool, error) {
	var one int
	err := q.QueryRow(`SELECT 1 FROM key_draws WHERE digest = ?`, DrawDigest(drawn)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not read the table of draws: %w", err)
	}
	return true, nil
}

// isUniqueViolation is the driver's code for a primary key or unique index
// refusing a row (SQLITE_CONSTRAINT_PRIMARYKEY or SQLITE_CONSTRAINT_UNIQUE).
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var e *sqlite.Error
	if errors.As(err, &e) {
		switch e.Code() {
		case 1555, 2067: // SQLITE_CONSTRAINT_PRIMARYKEY, SQLITE_CONSTRAINT_UNIQUE
			return true
		}
		if e.Code()&0xff != 19 { // not SQLITE_CONSTRAINT at all
			return false
		}
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// GiveContactItsKey writes a contact with its own identifier and the 32 bytes
// its key is made from (scheme 1), in one transaction. The draw must have been
// recorded first. A contact that already has an identifier is left as it is
// and ErrContactHasAKey returned, so two adds of one contact cannot replace the
// identifier the other party already knows; the caller uses the row that is
// there.
func (s *SQLiteStore) GiveContactItsKey(c ContactRecord) error {
	if c.AID == "" || c.RelationshipAID == "" {
		return fmt.Errorf("a contact is given its key with both its identifier and our own with it")
	}
	if c.KeyScheme != 1 || len(c.KeyBytes) != DrawnSize {
		return fmt.Errorf("a contact's key is given as scheme 1 and %d bytes", DrawnSize)
	}
	jcardJSON := ""
	if c.JCard != nil {
		b, err := json.Marshal(c.JCard)
		if err != nil {
			return fmt.Errorf("failed to marshal jcard: %w", err)
		}
		jcardJSON = string(b)
	}
	if c.ContactSource == "" {
		c.ContactSource = "manual"
	}
	if c.ContactCategory == "" {
		c.ContactCategory = "general"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "contacts"); err != nil {
		return err
	}
	if ok, err := drawWasRecorded(tx, c.KeyBytes); err != nil {
		return err
	} else if !ok {
		return ErrDrawNotRecorded
	}
	var held string
	var heldBytes []byte
	switch err := tx.QueryRow(`SELECT relationship_aid, key_bytes FROM contacts WHERE aid = ?`, c.AID).
		Scan(&held, &heldBytes); {
	case err == nil:
		if held != "" || heldBytes != nil {
			return ErrContactHasAKey
		}
	case errors.Is(err, sql.ErrNoRows):
	default:
		return fmt.Errorf("could not read the contact: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = tx.Exec(`
		INSERT INTO contacts (aid, alias, public_key, oobi_url, verified, discovered_at, status, contact_source, contact_category, relationship_aid, relationship_index, relationship_seed_b64, is_witness, jcard_json, photo, updated_at, key_scheme, key_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?, ?, 1, ?)
		ON CONFLICT(aid) DO UPDATE SET
			alias            = excluded.alias,
			public_key       = excluded.public_key,
			oobi_url         = excluded.oobi_url,
			verified         = excluded.verified,
			status           = excluded.status,
			contact_source   = excluded.contact_source,
			contact_category = excluded.contact_category,
			relationship_aid = excluded.relationship_aid,
			relationship_index = 0,
			is_witness       = excluded.is_witness,
			jcard_json       = excluded.jcard_json,
			photo            = excluded.photo,
			updated_at       = excluded.updated_at,
			key_scheme       = 1,
			key_bytes        = excluded.key_bytes`,
		c.AID, c.Alias, c.PublicKey, c.OobiURL, c.Verified, c.DiscoveredAt, c.Status,
		c.ContactSource, c.ContactCategory, c.RelationshipAID, c.IsWitness, jcardJSON, c.Photo, now, c.KeyBytes)
	if isUniqueViolation(err) {
		return ErrDrawRepeated
	}
	if err != nil {
		return fmt.Errorf("could not keep the contact with its key: %w", err)
	}
	return tx.Commit()
}

// ForgetOwnerIdentityNeverHandedOut removes the record of an owner identity
// whose mint failed after it was kept (no witness held its founding), so
// nothing lists an identity that was never handed out. The digest of its draw
// stays, so its bytes are never drawn again (ADR-089 Amendment 1, decision 8).
// Its key log stays too: its founding was sent to a witness, and the key log
// table is written only by its own writers.
func (s *SQLiteStore) ForgetOwnerIdentityNeverHandedOut(aid string) error {
	_, err := s.db.Exec(`DELETE FROM machine_owner_identities WHERE aid = ?`, aid)
	return err
}

// RememberDrawnMachineOwnerIdentity keeps an owner identity made from 32 drawn
// bytes (scheme 1, purpose 8), whose draw was recorded first. An identifier
// already kept is left as it is when its bytes are the same, and refused when
// they are not: one identifier is one founding from one draw.
func (s *SQLiteStore) RememberDrawnMachineOwnerIdentity(aid string, ownerBytes []byte, kind string) error {
	if aid == "" || len(ownerBytes) != DrawnSize {
		return fmt.Errorf("an owner identity is kept with its identifier and the %d bytes its key is made from", DrawnSize)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "machine_owner_identities"); err != nil {
		return err
	}
	if ok, err := drawWasRecorded(tx, ownerBytes); err != nil {
		return err
	} else if !ok {
		return ErrDrawNotRecorded
	}
	held, found, err := machineOwnerIdentity(tx, aid)
	if err != nil {
		return err
	}
	if found {
		if held.KeyScheme == 1 && string(held.KeyBytes) == string(ownerBytes) {
			return tx.Commit()
		}
		return fmt.Errorf("%s is already kept with another key", aid)
	}
	_, err = tx.Exec(`INSERT INTO machine_owner_identities (aid, key_index, kind, key_scheme, key_bytes)
		VALUES (?, 0, ?, 1, ?)`, aid, kind, ownerBytes)
	if isUniqueViolation(err) {
		return ErrDrawRepeated
	}
	if err != nil {
		return fmt.Errorf("could not remember the machine owner identity: %w", err)
	}
	return tx.Commit()
}
