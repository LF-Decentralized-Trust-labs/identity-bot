package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/foundingproof"
	"identity-agent-core/sqlitedb"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store using SQLite (identity.db).
// It is the Identity Core domain — the most sensitive data store.
// No sandboxed app can access this database directly.
type SQLiteStore struct {
	db  *sql.DB
	dir string
	// ownRule is what an establishment event of the identity held must pass
	// to be saved (an_own_establishment_event_is_held_to_a_rule.go).
	ownRule OwnEstablishmentRule
	// written is called after each write to the database
	// (WhenSomethingIsWritten).
	written atomic.Pointer[func()]
	// forgetTheWrites ends the database telling this store of its writes.
	forgetTheWrites func()
	// changes tells whether anything was written (ChangeMark).
	changes *sqlitedb.Changes
	// stopKeepingSmall stops giving the database's free space back.
	stopKeepingSmall func()
}

// WhenSomethingIsWritten has fn called each time anything is written to this
// store, whichever part of the Identity Agent wrote it: a request, a message
// that came in, work in the background. fn is called from inside the write,
// so it must return at once and must not read or write the store.
//
// What depends on what the store holds, such as whether the copy on this
// device is behind (what_only_a_backup_brings_back.go), hears of every change
// this way, and no write has to remember to say so.
func (s *SQLiteStore) WhenSomethingIsWritten(fn func()) {
	s.written.Store(&fn)
}

func (s *SQLiteStore) somethingWasWritten() {
	if fn := s.written.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
}

// ChangeMark stands for what this store holds now, and costs much less than
// reading it. Take it BEFORE reading something dear: while a later ChangeMark is
// the same, nothing was written to the store since, and what was read still
// stands. See sqlitedb.Changes for what it doesn't show. An error means nothing
// is known: read again.
func (s *SQLiteStore) ChangeMark() (string, error) { return s.changes.Mark() }

// NewSQLiteStore opens (or creates) identity.db in the given data directory,
// applies schema migrations, and migrates any existing JSON FileStore data.
//
// A database a newer version of this software has changed is refused before
// anything is written, and so is one that does not say which version did.
func NewSQLiteStore(dir string) (*SQLiteStore, error) {
	if err := RefuseNewerData(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create store directory: %w", err)
	}

	dbPath := filepath.Join(dir, "identity.db")
	// Every setting on every connection the pool opens (sqlitedb).
	s := &SQLiteStore{dir: dir, changes: sqlitedb.ChangesOf(dbPath)}
	db, forget, err := sqlitedb.OpenAndTellOfEachWrite(dbPath, sqlitedb.Settings{ForeignKeys: true}, s.somethingWasWritten)
	if err != nil {
		return nil, fmt.Errorf("failed to open identity.db: %w", err)
	}
	s.db, s.forgetTheWrites = db, forget

	if err := ApplyIdentityMigrations(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to apply identity migrations: %w", err)
	}
	// Notifications and other rows are deleted from here, and every write
	// leaves its write-ahead log behind until a checkpoint.
	if _, err := sqlitedb.FreeInStepsWhenThereIsRoom(db, dbPath); err != nil {
		log.Printf("[store] identity.db does not yet free space in steps: %v", err)
	}
	s.stopKeepingSmall = sqlitedb.KeepSmall(db, "identity.db", sqlitedb.KeepSmallEvery)

	log.Printf("[store] Initialized SQLite identity store at: %s", dbPath)
	return s, nil
}

func (s *SQLiteStore) Close() error {
	if s.stopKeepingSmall != nil {
		s.stopKeepingSmall()
	}
	if s.changes != nil {
		_ = s.changes.Close() // it only ever read
	}
	s.written.Store(nil)
	if s.forgetTheWrites != nil {
		s.forgetTheWrites()
	}
	return s.db.Close()
}

// DB exposes the underlying SQLite handle for domain packages (e.g. watcher).
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

// ── Events / KEL ─────────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveEvent(record EventRecord) error {
	return s.saveEvent(s.db, record)
}

// ErrPlaceTaken is that a key log already has an event at the place a new one
// was to go.
var ErrPlaceTaken = errors.New("the key log already has an event at that place")

// ErrNoSuchContact is that the contact asked for, or the one an identifier of
// ours is for, is not held, or not any more.
var ErrNoSuchContact = errors.New("there is no such contact, or it was removed meanwhile")

// SaveContactEvent writes the event to disk before it returns: what the event
// anchors is handed out after, and an event lost with the power would have its
// place signed again.
func (s *SQLiteStore) SaveContactEvent(contactAID string, record EventRecord) error {
	return s.durablyLocking("kel", false, func(tx *sql.Tx) error {
		var ours, taken int
		if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM contacts WHERE aid = ? AND relationship_aid = ?),
			(SELECT COUNT(*) FROM kel WHERE aid = ? AND seq_num = ?)`,
			contactAID, record.AID, record.AID, record.SequenceNumber).Scan(&ours, &taken); err != nil {
			return err
		}
		if ours == 0 {
			return ErrNoSuchContact
		}
		if taken > 0 {
			return ErrPlaceTaken
		}
		return s.saveEvent(tx, record)
	})
}

// sqlExecer is what a write needs, so the same statement runs alone or inside a
// transaction with others it must land with.
type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

// insertEvent writes one event into the key log table. It is the one
// statement that does, and only saveEvent (which holds an event of the
// identity held to the rule a device of its kind sets) and takeLogFrom (which
// merges a backup's log whole) call it. A test fails the build if anything else
// writes that table.
func insertEvent(ex sqlExecer, record EventRecord) error {
	// The signature and the canonical bytes are written, and were not.
	//
	// Both columns existed and neither was in the statement, so a signature
	// handed to this store was accepted and silently dropped — which is why
	// every identity kept here had an unsigned inception, and why no
	// counterparty could ever verify one. A key history containing an unsigned
	// event is refused, so such an identity works alone and can convince nobody.
	//
	// Written by upsert rather than insert, because a signature necessarily
	// arrives AFTER the event it covers: there are no bytes to sign until the
	// event exists. A plain insert made attaching one impossible.
	_, err := ex.Exec(`
		INSERT INTO kel (aid, seq_num, event_type, event_json, public_key,
		                 next_key_digest, timestamp, cesr_signature, raw_bytes_b64, signatures)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(aid, seq_num) DO UPDATE SET
		    event_json     = excluded.event_json,
		    next_key_digest = excluded.next_key_digest,
		    timestamp      = excluded.timestamp,
		    -- The key an event names is guarded like the signature below it,
		    -- and for a sharper reason. A signature is checked against THIS
		    -- key, so a later write that carried none would blank it and leave
		    -- the event unverifiable — and the route that attaches a signature
		    -- refuses an event that names no key, so blanking it is enough to
		    -- make a founding permanently unsignable. One request could do it.
		    public_key     = CASE WHEN excluded.public_key != '' THEN excluded.public_key ELSE kel.public_key END,
		    -- An existing signature or set of bytes is never replaced by an
		    -- empty one. A later write that simply does not carry them must not
		    -- erase what an earlier one established.
		    cesr_signature = CASE WHEN excluded.cesr_signature != '' THEN excluded.cesr_signature ELSE kel.cesr_signature END,
		    raw_bytes_b64  = CASE WHEN excluded.raw_bytes_b64 != '' THEN excluded.raw_bytes_b64 ELSE kel.raw_bytes_b64 END,
		    signatures     = CASE WHEN excluded.signatures != '' THEN excluded.signatures ELSE kel.signatures END`,
		record.AID, record.SequenceNumber, record.EventType, record.EventJSON,
		record.PublicKey, record.NextKeyDigest, record.Timestamp,
		record.CesrSignature, record.RawBytesB64, signaturesColumn(record),
	)
	if err != nil {
		return fmt.Errorf("failed to save KEL event: %w", err)
	}
	return nil
}

// signaturesColumn is the signatures column's value: a JSON list, or empty
// when the record carries none of its own.
func signaturesColumn(record EventRecord) string {
	return SignatureListColumn(record.Signatures)
}

// SignatureListColumn is a list of signatures over an event as a column holds
// it: a JSON list, or empty for none. The one format every table keeping an
// event's signatures uses.
func SignatureListColumn(sigs []string) string {
	if len(sigs) == 0 {
		return ""
	}
	b, _ := json.Marshal(sigs)
	return string(b)
}

// ReadSignatureListColumn reads a column SignatureListColumn wrote.
func ReadSignatureListColumn(stored string) ([]string, error) {
	if stored == "" {
		return nil, nil
	}
	var sigs []string
	if err := json.Unmarshal([]byte(stored), &sigs); err != nil {
		return nil, err
	}
	return sigs, nil
}

func (s *SQLiteStore) SaveSupersedingEvent(record EventRecord) error {
	aid, fromSN := record.AID, record.SequenceNumber
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO kel_superseded (aid, seq_num, event_type, event_json, public_key, next_key_digest,
		                            timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade)
		SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		       timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		  FROM kel WHERE aid = ? AND seq_num >= ?`, aid, fromSN); err != nil {
		return fmt.Errorf("could not keep the superseded events: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM kel WHERE aid = ? AND seq_num >= ?`, aid, fromSN); err != nil {
		return fmt.Errorf("could not move the superseded events out of the log: %w", err)
	}
	if err := s.saveEvent(tx, record); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) SetAsideEventsFrom(aid string, fromSN int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO kel_superseded (aid, seq_num, event_type, event_json, public_key, next_key_digest,
		                            timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade)
		SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		       timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		  FROM kel WHERE aid = ? AND seq_num >= ?`, aid, fromSN); err != nil {
		return fmt.Errorf("could not keep the events set aside: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM kel WHERE aid = ? AND seq_num >= ?`, aid, fromSN); err != nil {
		return fmt.Errorf("could not move the events out of the log: %w", err)
	}
	return tx.Commit()
}

func (s *SQLiteStore) SupersededEvents(aid string) ([]EventRecord, error) {
	rows, err := s.db.Query(
		`SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		        timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		 FROM kel_superseded WHERE aid = ? ORDER BY rowid ASC`, aid)
	if err != nil {
		return nil, fmt.Errorf("failed to query superseded events: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

func (s *SQLiteStore) GetEvents(aid string) ([]EventRecord, error) {
	rows, err := s.db.Query(
		`SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		        timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		 FROM kel WHERE aid = ? ORDER BY seq_num ASC`, aid)
	if err != nil {
		return nil, fmt.Errorf("failed to query KEL: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

// scanEvents reads kel rows selected with the columns GetEvents names.
func scanEvents(rows *sql.Rows) ([]EventRecord, error) {
	var events []EventRecord
	for rows.Next() {
		var e EventRecord
		var sigs string
		if err := rows.Scan(&e.AID, &e.SequenceNumber, &e.EventType, &e.EventJSON,
			&e.PublicKey, &e.NextKeyDigest, &e.Timestamp,
			&e.CesrSignature, &e.RawBytesB64, &sigs, &e.UnsignedAtUpgrade); err != nil {
			return nil, fmt.Errorf("failed to scan KEL row: %w", err)
		}
		var err error
		if e.Signatures, err = ReadSignatureListColumn(sigs); err != nil {
			return nil, fmt.Errorf("the signatures stored with event %d of %s are unreadable: %w",
				e.SequenceNumber, e.AID, err)
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the key log broke off: %w", err)
	}
	if events == nil {
		events = []EventRecord{}
	}
	return events, nil
}

// AIDsOfEvent narrows by substring in SQL and confirms by reading each
// candidate's d field, so an identifier that merely appears inside another
// event (as a prior digest, say) is not taken for that event's own.
func (s *SQLiteStore) AIDsOfEvent(said string) ([]string, error) {
	if said == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT aid, event_json FROM kel WHERE instr(event_json, ?) > 0`, said)
	if err != nil {
		return nil, fmt.Errorf("failed to query KEL: %w", err)
	}
	defer rows.Close()
	var aids []string
	for rows.Next() {
		var aid, eventJSON string
		if err := rows.Scan(&aid, &eventJSON); err != nil {
			return nil, fmt.Errorf("failed to scan KEL row: %w", err)
		}
		if eventSAIDIs(eventJSON, said) && !slices.Contains(aids, aid) {
			aids = append(aids, aid)
		}
	}
	return aids, rows.Err()
}

// ── Identity ──────────────────────────────────────────────────────────────────

func (s *SQLiteStore) GetIdentity() (*IdentityState, error) {
	var state IdentityState
	err := s.db.QueryRow(
		`SELECT aid, public_key, next_key_digest, created, event_count,
		        derivation_index, key_generation, handed_over, founding_salt, no_longer_listed, rotated_elsewhere
		   FROM identity ORDER BY rowid LIMIT 1`,
	).Scan(&state.AID, &state.PublicKey, &state.NextKeyDigest, &state.Created, &state.EventCount,
		&state.DerivationIndex, &state.KeyGeneration, &state.HandedOver, &state.FoundingSalt, &state.NoLongerListed,
		&state.RotatedElsewhere)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return &state, nil
}

// SaveIdentity updates the identity record that is there. It never creates
// one, and it refuses a change of identifier: a first record is written only
// by RecordFirstIdentity, behind the proof that this device's root seed makes
// the identity's key.
func (s *SQLiteStore) SaveIdentity(state IdentityState) error {
	return updateIdentity(s.db, state)
}

// RecordFirstIdentity writes the first identity record
// (the_first_identity_record_needs_proof.go).
func (s *SQLiteStore) RecordFirstIdentity(state IdentityState, proof foundingproof.Proof) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "identity"); err != nil {
		return err
	}
	if err := recordFirstIdentity(tx, state, proof); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveRestoredIdentity saves an identity's whole key log and its first record
// in one transaction, so a restore that fails partway leaves nothing behind it.
func (s *SQLiteStore) SaveRestoredIdentity(events []EventRecord, state IdentityState, proof foundingproof.Proof) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "identity"); err != nil {
		return err
	}
	for _, ev := range events {
		if err := s.saveEvent(tx, ev); err != nil {
			return err
		}
	}
	if err := recordFirstIdentity(tx, state, proof); err != nil {
		return err
	}
	return tx.Commit()
}

// saltOrNull stores an identity with no founding salt as NULL, so "none" is
// one value and never an empty blob.
func saltOrNull(salt []byte) any {
	if len(salt) == 0 {
		return nil
	}
	return salt
}

// ── Contacts ─────────────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveContact(contact ContactRecord) error {
	return saveContact(s.db, contact)
}

func saveContact(in sqlExecer, contact ContactRecord) error {
	jcardJSON := ""
	if contact.JCard != nil {
		b, err := json.Marshal(contact.JCard)
		if err != nil {
			return fmt.Errorf("failed to marshal jcard: %w", err)
		}
		jcardJSON = string(b)
	}
	if contact.ContactSource == "" {
		contact.ContactSource = "manual"
	}
	if contact.ContactCategory == "" {
		// migrate legacy or default
		contact.ContactCategory = "general"
	}
	// relationship_aid may be empty; caller (or add-contact path) populates with a per-contact standalone P-AID
	// Security: never persist raw private seeds in the main store column (use secureenclave storage keyed by AID).
	if contact.RelationshipSeedB64 != "" {
		contact.RelationshipSeedB64 = ""
	}

	// SaveContact never allocates an index and never gives a contact its key.
	// A contact's own identifier and the key it is made from are written once,
	// by GiveContactItsKey, so a save made from a record read before that (or
	// from one built afresh) cannot take them away or replace them: each of
	// relationship_aid, relationship_index, key_scheme and key_bytes is kept
	// where the row already has one.
	// A record read back and saved again carries the bytes the row already
	// holds, and is saved with them left as they are; bytes the row does not
	// hold are refused.
	if len(contact.KeyBytes) > 0 {
		var held []byte
		if err := in.QueryRow(`SELECT key_bytes FROM contacts WHERE aid = ?`, contact.AID).Scan(&held); err != nil ||
			!bytes.Equal(held, contact.KeyBytes) {
			return fmt.Errorf("a contact's key is given by GiveContactItsKey, never by SaveContact")
		}
	}
	// Nor is an identifier of ours the row does not hold: one written here
	// would have no bytes to make its key from (ADR-089 Amendment 1).
	if contact.RelationshipAID != "" {
		var held string
		if err := in.QueryRow(`SELECT relationship_aid FROM contacts WHERE aid = ?`, contact.AID).Scan(&held); err != nil ||
			held != contact.RelationshipAID {
			return fmt.Errorf("a contact's own identifier is given by GiveContactItsKey, never by SaveContact")
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := in.Exec(`
		INSERT INTO contacts (aid, alias, public_key, oobi_url, verified, discovered_at, status, contact_source, contact_category, relationship_aid, relationship_index, relationship_seed_b64, is_witness, jcard_json, photo, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(aid) DO UPDATE SET
			alias               = excluded.alias,
			public_key          = excluded.public_key,
			oobi_url            = excluded.oobi_url,
			verified            = excluded.verified,
			status              = excluded.status,
			contact_source      = excluded.contact_source,
			contact_category    = excluded.contact_category,
			relationship_aid    = CASE WHEN contacts.relationship_aid <> '' THEN contacts.relationship_aid ELSE excluded.relationship_aid END,
			relationship_index  = CASE WHEN contacts.relationship_aid <> '' OR contacts.key_bytes IS NOT NULL THEN contacts.relationship_index ELSE excluded.relationship_index END,
			relationship_seed_b64 = excluded.relationship_seed_b64,
			is_witness          = excluded.is_witness,
			jcard_json          = excluded.jcard_json,
			photo               = excluded.photo,
			updated_at          = excluded.updated_at`,
		contact.AID, contact.Alias, contact.PublicKey, contact.OobiURL,
		contact.Verified, contact.DiscoveredAt, contact.Status,
		contact.ContactSource, contact.ContactCategory, contact.RelationshipAID, contact.RelationshipIndex, contact.RelationshipSeedB64, contact.IsWitness,
		jcardJSON, contact.Photo, now,
	)
	if err != nil {
		return fmt.Errorf("failed to save contact: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetContacts() ([]ContactRecord, error) {
	rows, err := s.db.Query(
		`SELECT aid, alias, public_key, oobi_url, verified, discovered_at, status, contact_source, contact_category, relationship_aid, relationship_index, relationship_seed_b64, is_witness, jcard_json, photo, key_scheme, key_bytes
		 FROM contacts ORDER BY alias ASC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query contacts: %w", err)
	}
	defer rows.Close()
	return scanContacts(rows)
}

func (s *SQLiteStore) GetContact(aid string) (*ContactRecord, error) {
	return getContact(s.db, aid)
}

func getContact(in sqlExecer, aid string) (*ContactRecord, error) {
	rows, err := in.Query(
		`SELECT aid, alias, public_key, oobi_url, verified, discovered_at, status, contact_source, contact_category, relationship_aid, relationship_index, relationship_seed_b64, is_witness, jcard_json, photo, key_scheme, key_bytes
		 FROM contacts WHERE aid = ?`, aid)
	if err != nil {
		return nil, fmt.Errorf("failed to query contact: %w", err)
	}
	defer rows.Close()

	contacts, err := scanContacts(rows)
	if err != nil {
		return nil, err
	}
	if len(contacts) == 0 {
		return nil, nil
	}
	return &contacts[0], nil
}

func (s *SQLiteStore) DeleteContact(aid string) error {
	_, err := s.db.Exec(`DELETE FROM contacts WHERE aid = ?`, aid)
	if err != nil {
		return fmt.Errorf("failed to delete contact: %w", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteContactAndOurLog(aid, ours string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to delete contact: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM kel WHERE aid = ?
		AND EXISTS (SELECT 1 FROM contacts WHERE aid = ? AND relationship_aid = ?)`, ours, aid, ours); err != nil {
		return fmt.Errorf("failed to delete our key log with the contact: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM contacts WHERE aid = ?`, aid); err != nil {
		return fmt.Errorf("failed to delete contact: %w", err)
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetContactsByStatus(status string) ([]ContactRecord, error) {
	rows, err := s.db.Query(
		`SELECT aid, alias, public_key, oobi_url, verified, discovered_at, status, contact_source, contact_category, relationship_aid, relationship_index, relationship_seed_b64, is_witness, jcard_json, photo, key_scheme, key_bytes
		 FROM contacts WHERE status = ? ORDER BY alias ASC`, status)
	if err != nil {
		return nil, fmt.Errorf("failed to query contacts by status: %w", err)
	}
	defer rows.Close()
	return scanContacts(rows)
}

func scanContacts(rows *sql.Rows) ([]ContactRecord, error) {
	var contacts []ContactRecord
	for rows.Next() {
		var c ContactRecord
		var jcardJSON string
		if err := rows.Scan(&c.AID, &c.Alias, &c.PublicKey, &c.OobiURL,
			&c.Verified, &c.DiscoveredAt, &c.Status, &c.ContactSource, &c.ContactCategory, &c.RelationshipAID, &c.RelationshipIndex, &c.RelationshipSeedB64, &c.IsWitness,
			&jcardJSON, &c.Photo, &c.KeyScheme, &c.KeyBytes); err != nil {
			return nil, fmt.Errorf("failed to scan contact: %w", err)
		}
		if jcardJSON != "" {
			var jcard JCard
			if err := json.Unmarshal([]byte(jcardJSON), &jcard); err == nil {
				c.JCard = &jcard
			}
		}
		contacts = append(contacts, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the contacts broke off: %w", err)
	}
	if contacts == nil {
		contacts = []ContactRecord{}
	}
	return contacts, nil
}

// ── Tasks ─────────────────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveTask(task TaskRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if task.CreatedAt == "" {
		task.CreatedAt = now
	}
	task.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO tasks (id, type, status, contact_aid, progress, detail, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status      = excluded.status,
			contact_aid = excluded.contact_aid,
			progress    = excluded.progress,
			detail      = excluded.detail,
			updated_at  = excluded.updated_at`,
		task.ID, task.Type, task.Status, task.ContactAID,
		task.Progress, task.Detail, task.CreatedAt, task.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to save task: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetTasks() ([]TaskRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, type, status, contact_aid, progress, detail, created_at, updated_at
		 FROM tasks ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query tasks: %w", err)
	}
	defer rows.Close()
	return s.scanTasks(rows)
}

func (s *SQLiteStore) GetTask(id string) (*TaskRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, type, status, contact_aid, progress, detail, created_at, updated_at
		 FROM tasks WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("failed to query task: %w", err)
	}
	defer rows.Close()
	tasks, err := s.scanTasks(rows)
	if err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return nil, nil
	}
	return &tasks[0], nil
}

func (s *SQLiteStore) DeleteTask(id string) error {
	_, err := s.db.Exec(`DELETE FROM tasks WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete task: %w", err)
	}
	return nil
}

func (s *SQLiteStore) scanTasks(rows *sql.Rows) ([]TaskRecord, error) {
	var tasks []TaskRecord
	for rows.Next() {
		var t TaskRecord
		if err := rows.Scan(&t.ID, &t.Type, &t.Status, &t.ContactAID,
			&t.Progress, &t.Detail, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan task: %w", err)
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the tasks broke off: %w", err)
	}
	if tasks == nil {
		tasks = []TaskRecord{}
	}
	return tasks, nil
}

// ── Share Actions ─────────────────────────────────────────────────────────────

func (s *SQLiteStore) GetShareActions() ([]ShareAction, error) {
	rows, err := s.db.Query(
		`SELECT id, action_key, name, subtitle, icon, is_enabled, sort_order, updated_at
		 FROM share_actions ORDER BY sort_order ASC, name ASC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query share_actions: %w", err)
	}
	defer rows.Close()
	return s.scanShareActions(rows)
}

func (s *SQLiteStore) GetShareAction(id string) (*ShareAction, error) {
	rows, err := s.db.Query(
		`SELECT id, action_key, name, subtitle, icon, is_enabled, sort_order, updated_at
		 FROM share_actions WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("failed to query share_action: %w", err)
	}
	defer rows.Close()
	actions, err := s.scanShareActions(rows)
	if err != nil {
		return nil, err
	}
	if len(actions) == 0 {
		return nil, nil
	}
	return &actions[0], nil
}

func (s *SQLiteStore) UpsertShareAction(action ShareAction) error {
	if action.UpdatedAt == "" {
		action.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	isEnabled := 0
	if action.IsEnabled {
		isEnabled = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO share_actions (id, action_key, name, subtitle, icon, is_enabled, sort_order, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			action_key = excluded.action_key,
			name       = excluded.name,
			subtitle   = excluded.subtitle,
			icon       = excluded.icon,
			is_enabled = excluded.is_enabled,
			sort_order = excluded.sort_order,
			updated_at = excluded.updated_at`,
		action.ID, action.ActionKey, action.Name, action.Subtitle,
		action.Icon, isEnabled, action.SortOrder, action.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to upsert share_action: %w", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteShareAction(id string) error {
	_, err := s.db.Exec(`DELETE FROM share_actions WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete share_action: %w", err)
	}
	return nil
}

func (s *SQLiteStore) scanShareActions(rows *sql.Rows) ([]ShareAction, error) {
	var actions []ShareAction
	for rows.Next() {
		var a ShareAction
		var isEnabled int
		if err := rows.Scan(&a.ID, &a.ActionKey, &a.Name, &a.Subtitle,
			&a.Icon, &isEnabled, &a.SortOrder, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan share_action: %w", err)
		}
		a.IsEnabled = isEnabled == 1
		actions = append(actions, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the share actions broke off: %w", err)
	}
	if actions == nil {
		actions = []ShareAction{}
	}
	return actions, nil
}

// ── Settings ─────────────────────────────────────────────────────────────────

func (s *SQLiteStore) GetSettings() (*SettingsData, error) {
	var settings SettingsData
	err := s.db.QueryRow(
		`SELECT tunnel_provider, ngrok_auth_token, cloudflare_tunnel_token, tunnel_extension,
		        ingress_mode, relay_operator, public_relay_operator, public_relay_name, reachability_notice
		 FROM settings LIMIT 1`,
	).Scan(&settings.TunnelProvider, &settings.NgrokAuthToken,
		&settings.CloudflareTunnelToken, &settings.RetiredTunnelName,
		&settings.IngressMode, &settings.RelayOperator, &settings.PublicRelayOperator, &settings.PublicRelayName,
		&settings.ReachabilityNotice)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get settings: %w", err)
	}
	return &settings, nil
}

// SaveSettings persists the single settings row. The table holds at most one row
// (GetSettings reads LIMIT 1); we replace it in a transaction rather than relying
// on an upsert. The previous `ON CONFLICT(rowid)` target is not a valid conflict
// target on this PK-less table, so writes silently never persisted — which is why
// tunnel provider/token settings were lost on restart.
func (s *SQLiteStore) SaveSettings(settings SettingsData) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin settings tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM settings`); err != nil {
		return fmt.Errorf("failed to clear settings: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO settings (tunnel_provider, ngrok_auth_token, cloudflare_tunnel_token, tunnel_extension,
		                       ingress_mode, relay_operator, public_relay_operator, public_relay_name, reachability_notice)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		settings.TunnelProvider, settings.NgrokAuthToken,
		settings.CloudflareTunnelToken, settings.RetiredTunnelName,
		settings.IngressMode, settings.RelayOperator, settings.PublicRelayOperator, settings.PublicRelayName,
		settings.ReachabilityNotice,
	); err != nil {
		return fmt.Errorf("failed to save settings: %w", err)
	}
	return tx.Commit()
}

// ── Pending Requests ──────────────────────────────────────────────────────────

func (s *SQLiteStore) SavePendingRequest(req PendingRequest) error {
	jcardJSON := ""
	if req.JCard != nil {
		b, err := json.Marshal(req.JCard)
		if err != nil {
			return fmt.Errorf("failed to marshal jcard: %w", err)
		}
		jcardJSON = string(b)
	}

	_, err := s.db.Exec(`
		INSERT INTO pending_requests (aid, alias, public_key, oobi_url, received_at, expires_at, error_reason, jcard_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(aid) DO UPDATE SET
			alias = excluded.alias,
			public_key = excluded.public_key,
			oobi_url = excluded.oobi_url,
			received_at = excluded.received_at,
			expires_at = excluded.expires_at,
			error_reason = excluded.error_reason,
			jcard_json = excluded.jcard_json`,
		req.AID, req.Alias, req.PublicKey, req.OobiURL,
		req.ReceivedAt, req.ExpiresAt, req.ErrorReason, jcardJSON,
	)
	if err != nil {
		return fmt.Errorf("failed to save pending request: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetPendingRequests() ([]PendingRequest, error) {
	now := time.Now().UTC().Format(time.RFC3339)

	// Auto-delete expired requests
	if _, err := s.db.Exec(`DELETE FROM pending_requests WHERE expires_at != '' AND expires_at < ?`, now); err != nil {
		log.Printf("[store] Warning: failed to prune expired pending requests: %v", err)
	}

	rows, err := s.db.Query(
		`SELECT aid, alias, public_key, oobi_url, received_at, expires_at, error_reason, jcard_json
		 FROM pending_requests ORDER BY received_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query pending requests: %w", err)
	}
	defer rows.Close()

	var requests []PendingRequest
	for rows.Next() {
		var r PendingRequest
		var jcardJSON string
		if err := rows.Scan(&r.AID, &r.Alias, &r.PublicKey, &r.OobiURL,
			&r.ReceivedAt, &r.ExpiresAt, &r.ErrorReason, &jcardJSON); err != nil {
			return nil, fmt.Errorf("failed to scan pending request: %w", err)
		}
		if jcardJSON != "" {
			var jcard JCard
			if err := json.Unmarshal([]byte(jcardJSON), &jcard); err == nil {
				r.JCard = &jcard
			}
		}
		requests = append(requests, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the pending requests broke off: %w", err)
	}
	if requests == nil {
		requests = []PendingRequest{}
	}
	return requests, nil
}

func (s *SQLiteStore) DeletePendingRequest(aid string) error {
	_, err := s.db.Exec(`DELETE FROM pending_requests WHERE aid = ?`, aid)
	if err != nil {
		return fmt.Errorf("failed to delete pending request: %w", err)
	}
	return nil
}

// ── Profile ───────────────────────────────────────────────────────────────────

func (s *SQLiteStore) GetProfile() (*ProfileData, error) {
	var profile ProfileData
	err := s.db.QueryRow(
		`SELECT full_name, family_name, given_name, org, title, email, tel, note, photo, uid,
		        entity_type, org_name, org_type, jurisdiction
		 FROM profile LIMIT 1`,
	).Scan(&profile.FullName, &profile.FamilyName, &profile.GivenName, &profile.Org,
		&profile.Title, &profile.Email, &profile.Tel, &profile.Note, &profile.Photo, &profile.UID,
		&profile.EntityType, &profile.OrgName, &profile.OrgType, &profile.Jurisdiction)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get profile: %w", err)
	}
	return &profile, nil
}

func (s *SQLiteStore) SaveProfile(profile ProfileData) error {
	// Single-row table with no PK: replace the row in a transaction. The previous
	// `ON CONFLICT(rowid) DO UPDATE` never fired (a bare INSERT allocates a fresh
	// rowid, so there is nothing to conflict with) — every save appended a new
	// row while GetProfile kept reading the oldest one, so updates (and the
	// organization fields, which the INSERT also omitted) silently vanished.
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin profile tx: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM profile`); err != nil {
		return fmt.Errorf("failed to clear profile: %w", err)
	}
	if _, err := tx.Exec(`
		INSERT INTO profile (full_name, family_name, given_name, org, title, email, tel, note, photo, uid,
		                     entity_type, org_name, org_type, jurisdiction)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		profile.FullName, profile.FamilyName, profile.GivenName, profile.Org,
		profile.Title, profile.Email, profile.Tel, profile.Note, profile.Photo, profile.UID,
		profile.EntityType, profile.OrgName, profile.OrgType, profile.Jurisdiction,
	); err != nil {
		return fmt.Errorf("failed to save profile: %w", err)
	}
	return tx.Commit()
}

// ── Presentations ─────────────────────────────────────────────────────────────

func (s *SQLiteStore) SavePresentation(record PresentationRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO presentations (said, credential_said, holder_aid, issuer_aid, presentation_json_b64, cesr_signature, created_at, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(said) DO UPDATE SET
			cesr_signature = excluded.cesr_signature,
			status         = excluded.status`,
		record.SAID, record.CredentialSAID, record.HolderAID, record.IssuerAID,
		record.PresentationJsonB64, record.CesrSignature, record.CreatedAt, record.Status,
	)
	if err != nil {
		return fmt.Errorf("failed to save presentation: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetPresentation(said string) (*PresentationRecord, error) {
	var r PresentationRecord
	err := s.db.QueryRow(
		`SELECT said, credential_said, holder_aid, issuer_aid, presentation_json_b64, cesr_signature, created_at, status
		 FROM presentations WHERE said = ?`, said,
	).Scan(&r.SAID, &r.CredentialSAID, &r.HolderAID, &r.IssuerAID,
		&r.PresentationJsonB64, &r.CesrSignature, &r.CreatedAt, &r.Status)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get presentation: %w", err)
	}
	return &r, nil
}

func (s *SQLiteStore) GetPresentations() ([]PresentationRecord, error) {
	rows, err := s.db.Query(
		`SELECT said, credential_said, holder_aid, issuer_aid, presentation_json_b64, cesr_signature, created_at, status
		 FROM presentations ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query presentations: %w", err)
	}
	defer rows.Close()

	var pres []PresentationRecord
	for rows.Next() {
		var r PresentationRecord
		if err := rows.Scan(&r.SAID, &r.CredentialSAID, &r.HolderAID, &r.IssuerAID,
			&r.PresentationJsonB64, &r.CesrSignature, &r.CreatedAt, &r.Status); err != nil {
			return nil, fmt.Errorf("failed to scan presentation: %w", err)
		}
		pres = append(pres, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the presentations broke off: %w", err)
	}
	if pres == nil {
		pres = []PresentationRecord{}
	}
	return pres, nil
}

// ── Credentials ───────────────────────────────────────────────────────────────

const credentialCols = `said, issuer_aid, holder_aid, schema_said, acdc_json, ixn_said, cesr_signature, issued_at, status, format, credential_type, issuer_name, issuer_logo_url, expiry_date, raw_json, registry_said, iss_said`

func scanCredentialRow(row interface{ Scan(dest ...any) error }) (CredentialRecord, error) {
	var r CredentialRecord
	err := row.Scan(
		&r.SAID, &r.IssuerAID, &r.HolderAID, &r.SchemaSAID,
		&r.AcdcJson, &r.IxnSAID, &r.CesrSignature, &r.IssuedAt, &r.Status,
		&r.Format, &r.CredentialType, &r.IssuerName, &r.IssuerLogoURL, &r.ExpiryDate, &r.RawJson,
		&r.RegistrySAID, &r.IssSAID,
	)
	return r, err
}

func (s *SQLiteStore) GetCredential(said string) (*CredentialRecord, error) {
	r, err := scanCredentialRow(s.db.QueryRow(
		`SELECT `+credentialCols+` FROM credentials WHERE said = ?`, said,
	))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get credential: %w", err)
	}
	return &r, nil
}

func (s *SQLiteStore) GetCredentials() ([]CredentialRecord, error) {
	return s.GetCredentialsFiltered("", "")
}

// SaveRegistry persists a credential registry (TEL) record. The published
// inception bytes, once kept, are never overwritten with nothing.
func (s *SQLiteStore) SaveRegistry(r CredentialRegistry) error {
	return saveRegistry(s.db, r)
}

func saveRegistry(ex sqlExecer, r CredentialRegistry) error {
	_, err := ex.Exec(`
		INSERT INTO credential_registries (registry_said, issuer_aid, vcp_json, vcp_raw_b64, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(registry_said) DO UPDATE SET
			vcp_json    = excluded.vcp_json,
			vcp_raw_b64 = CASE WHEN excluded.vcp_raw_b64 = '' THEN credential_registries.vcp_raw_b64 ELSE excluded.vcp_raw_b64 END`,
		r.RegistrySAID, r.IssuerAID, r.VcpJson, r.VcpRawB64, r.CreatedAt)
	if err != nil {
		return fmt.Errorf("failed to save registry: %w", err)
	}
	return nil
}

const registryCols = `registry_said, issuer_aid, vcp_json, vcp_raw_b64, created_at`

func (s *SQLiteStore) getRegistryWhere(where string, arg string) (*CredentialRegistry, error) {
	var r CredentialRegistry
	err := s.db.QueryRow(`SELECT `+registryCols+` FROM credential_registries WHERE `+where+` LIMIT 1`, arg).
		Scan(&r.RegistrySAID, &r.IssuerAID, &r.VcpJson, &r.VcpRawB64, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get registry: %w", err)
	}
	return &r, nil
}

func (s *SQLiteStore) ForgetRegistryInception(registrySAID string) error {
	_, err := s.db.Exec(`UPDATE credential_registries SET vcp_raw_b64 = '' WHERE registry_said = ?`, registrySAID)
	return err
}

// GetRegistryByIssuer returns the registry an issuer issues into, or nil. An
// issuer whose first registry predates kept inceptions has a newer one beside
// it, and the newer one, whose inception can be proved, is the one returned.
func (s *SQLiteStore) GetRegistryByIssuer(issuerAID string) (*CredentialRegistry, error) {
	return s.getRegistryWhere("issuer_aid = ? ORDER BY (vcp_raw_b64 != '') DESC, created_at DESC", issuerAID)
}

// GetRegistry returns a registry by its identifier, or nil.
func (s *SQLiteStore) GetRegistry(registrySAID string) (*CredentialRegistry, error) {
	return s.getRegistryWhere("registry_said = ?", registrySAID)
}

// AppendCredentialTELEvent keeps one event of a credential's transaction log.
// The same event appended again is kept once. A different event at a place
// already taken is refused: a credential's log does not fork, and quietly
// keeping either copy would make the other unprovable.
func (s *SQLiteStore) AppendCredentialTELEvent(ev CredentialTELEvent) error {
	return s.KeepCredentialEvent(ev, nil)
}

// KeepCredentialEvent keeps a credential's transaction-log event and, when
// given, the key-log event that anchors it, in one transaction: both are kept
// or neither is. An anchor kept without its event would prove a revocation
// nobody can be shown; an event kept without its anchor proves nothing.
func (s *SQLiteStore) KeepCredentialEvent(ev CredentialTELEvent, anchor *EventRecord) error {
	if ev.RegistrySAID == "" || ev.AcdcSAID == "" || ev.SAID == "" || ev.RawB64 == "" {
		return fmt.Errorf("a transaction-log event needs its registry, credential, digest and bytes")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to keep the credential's log event: %w", err)
	}
	defer tx.Rollback()
	if err := appendCredentialTELEvent(tx, ev); err != nil {
		return err
	}
	if anchor != nil {
		if err := s.saveEvent(tx, *anchor); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to keep the credential's log event: %w", err)
	}
	return nil
}

// appendCredentialTELEvent claims the event's place in the log and then reads
// back who holds it, inside the caller's transaction, so two writers cannot
// both find the place empty.
func appendCredentialTELEvent(ex sqlExecer, ev CredentialTELEvent) error {
	if _, err := ex.Exec(`
		INSERT INTO credential_tel_events (registry_said, acdc_said, seq, said, kind, raw_b64, recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(registry_said, acdc_said, seq) DO NOTHING`,
		ev.RegistrySAID, ev.AcdcSAID, ev.Seq, ev.SAID, ev.Kind, ev.RawB64, ev.RecordedAt); err != nil {
		return fmt.Errorf("failed to keep the credential's log event: %w", err)
	}
	var said string
	if err := ex.QueryRow(`SELECT said FROM credential_tel_events WHERE registry_said = ? AND acdc_said = ? AND seq = ?`,
		ev.RegistrySAID, ev.AcdcSAID, ev.Seq).Scan(&said); err != nil {
		return fmt.Errorf("failed to read the credential's log: %w", err)
	}
	if said != ev.SAID {
		return fmt.Errorf("credential %s already has event %s at %d in its log, not %s",
			ev.AcdcSAID, said, ev.Seq, ev.SAID)
	}
	return nil
}

// KeepRegistry keeps a registry and the key-log event that anchors its
// inception in one transaction, for the same reason as KeepCredentialEvent.
func (s *SQLiteStore) KeepRegistry(r CredentialRegistry, anchor *EventRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to save registry: %w", err)
	}
	defer tx.Rollback()
	if err := saveRegistry(tx, r); err != nil {
		return err
	}
	if anchor != nil {
		if err := s.saveEvent(tx, *anchor); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to save registry: %w", err)
	}
	return nil
}

// KeepEvents keeps several events in one transaction: a delegation's approval
// and the inception it approves are either both kept or neither is.
func (s *SQLiteStore) KeepEvents(events ...EventRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to keep events: %w", err)
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "kel"); err != nil {
		return fmt.Errorf("failed to keep events: %w", err)
	}
	for _, ev := range events {
		if err := s.saveEvent(tx, ev); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// KeepRecordAnchor keeps an anchoring interaction and what it anchors in one
// transaction.
func (s *SQLiteStore) KeepRecordAnchor(ev EventRecord, a RecordAnchor) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to keep the anchor: %w", err)
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "kel"); err != nil {
		return fmt.Errorf("failed to keep the anchor: %w", err)
	}
	if err := s.saveEvent(tx, ev); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO record_anchors (seq, said, statement, digest, created_at) VALUES (?, ?, ?, ?, ?)`,
		a.Seq, a.SAID, a.Statement, a.Digest, a.CreatedAt); err != nil {
		return fmt.Errorf("failed to keep the anchor: %w", err)
	}
	return tx.Commit()
}

// GetLatestRecordAnchor returns the newest anchoring, or nil.
func (s *SQLiteStore) GetLatestRecordAnchor() (*RecordAnchor, error) {
	var a RecordAnchor
	err := s.db.QueryRow(`SELECT seq, said, statement, digest, created_at FROM record_anchors ORDER BY seq DESC LIMIT 1`).
		Scan(&a.Seq, &a.SAID, &a.Statement, &a.Digest, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read the record's newest anchor: %w", err)
	}
	return &a, nil
}

// KeepCredentialRequest keeps the request a credential was issued on. A
// request already used for another credential is refused.
func (s *SQLiteStore) KeepCredentialRequest(credentialSAID, requestDigest, body string) error {
	if _, err := s.db.Exec(`INSERT INTO credential_requests (credential_said, request_digest, body) VALUES (?, ?, ?)`,
		credentialSAID, requestDigest, body); err != nil {
		return fmt.Errorf("the request could not be kept, or already authorised another credential: %w", err)
	}
	return nil
}

// CredentialRequestUsed reports whether a request already authorised a
// credential.
func (s *SQLiteStore) CredentialRequestUsed(requestDigest string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM credential_requests WHERE request_digest = ?`, requestDigest).Scan(&n)
	return n > 0, err
}

// GetCredentialRequestBody returns the body of the request a credential was
// issued on.
func (s *SQLiteStore) GetCredentialRequestBody(credentialSAID string) (string, bool, error) {
	var body string
	err := s.db.QueryRow(`SELECT body FROM credential_requests WHERE credential_said = ?`, credentialSAID).Scan(&body)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return body, err == nil, err
}

// GetRecordAnchors returns every anchoring of the record, oldest first.
func (s *SQLiteStore) GetRecordAnchors() ([]RecordAnchor, error) {
	rows, err := s.db.Query(`SELECT seq, said, statement, digest, created_at FROM record_anchors ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("failed to read the record's anchors: %w", err)
	}
	defer rows.Close()
	var out []RecordAnchor
	for rows.Next() {
		var a RecordAnchor
		if err := rows.Scan(&a.Seq, &a.SAID, &a.Statement, &a.Digest, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetCredentialTEL returns a credential's transaction log in order. An empty
// result means nothing was kept, which is not the same as "never revoked".
func (s *SQLiteStore) GetCredentialTEL(registrySAID, acdcSAID string) ([]CredentialTELEvent, error) {
	rows, err := s.db.Query(`
		SELECT registry_said, acdc_said, seq, said, kind, raw_b64, recorded_at
		FROM credential_tel_events WHERE registry_said = ? AND acdc_said = ? ORDER BY seq`,
		registrySAID, acdcSAID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the credential's log: %w", err)
	}
	defer rows.Close()
	var out []CredentialTELEvent
	for rows.Next() {
		var ev CredentialTELEvent
		if err := rows.Scan(&ev.RegistrySAID, &ev.AcdcSAID, &ev.Seq, &ev.SAID, &ev.Kind, &ev.RawB64, &ev.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetCredentialsFiltered(role, status string) ([]CredentialRecord, error) {
	identity, _ := s.GetIdentity()
	myAID := ""
	if identity != nil {
		myAID = identity.AID
	}

	query := `SELECT ` + credentialCols + ` FROM credentials WHERE 1=1`
	args := []any{}

	if role == "holder" && myAID != "" {
		query += ` AND holder_aid = ?`
		args = append(args, myAID)
	} else if role == "issuer" && myAID != "" {
		query += ` AND issuer_aid = ?`
		args = append(args, myAID)
	}

	if status == "expired" {
		query += ` AND expiry_date != '' AND expiry_date < datetime('now')`
	} else if status == "valid" {
		query += ` AND (expiry_date = '' OR expiry_date >= datetime('now'))`
	}

	if status != "expired" {
		// default excludes fully expired unless explicitly asked
	}

	query += ` ORDER BY issued_at DESC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query credentials: %w", err)
	}
	defer rows.Close()

	var creds []CredentialRecord
	for rows.Next() {
		r, err := scanCredentialRow(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan credential: %w", err)
		}
		creds = append(creds, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the credentials broke off: %w", err)
	}
	if creds == nil {
		creds = []CredentialRecord{}
	}
	return creds, nil
}

func (s *SQLiteStore) SaveCredentialSchema(record CredentialSchemaRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO credential_schemas (said, schema_json, fetched_at)
		VALUES (?, ?, ?)
		ON CONFLICT(said) DO UPDATE SET
			schema_json = excluded.schema_json,
			fetched_at  = excluded.fetched_at`,
		record.SAID, record.SchemaJson, record.FetchedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to save credential schema: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetCredentialSchemas() ([]CredentialSchemaRecord, error) {
	rows, err := s.db.Query(`SELECT said, schema_json, fetched_at FROM credential_schemas ORDER BY fetched_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query credential schemas: %w", err)
	}
	defer rows.Close()

	var schemas []CredentialSchemaRecord
	for rows.Next() {
		var r CredentialSchemaRecord
		if err := rows.Scan(&r.SAID, &r.SchemaJson, &r.FetchedAt); err != nil {
			return nil, fmt.Errorf("failed to scan credential schema: %w", err)
		}
		schemas = append(schemas, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the credential schemas broke off: %w", err)
	}
	if schemas == nil {
		schemas = []CredentialSchemaRecord{}
	}
	return schemas, nil
}

func (s *SQLiteStore) GetCredentialSchema(said string) (*CredentialSchemaRecord, error) {
	var r CredentialSchemaRecord
	err := s.db.QueryRow(
		`SELECT said, schema_json, fetched_at FROM credential_schemas WHERE said = ?`, said,
	).Scan(&r.SAID, &r.SchemaJson, &r.FetchedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get credential schema: %w", err)
	}
	return &r, nil
}

// ── Contact KELs ──────────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveContactKEL(record ContactKELRecord) error {
	record.sealFromVerifiedBytes()
	if err := record.settleCurrentKey(); err != nil {
		return err
	}
	kelJSON, err := json.Marshal(record.KEL)
	if err != nil {
		return fmt.Errorf("failed to marshal contact KEL: %w", err)
	}
	errorsJSON, err := json.Marshal(record.ValidationErrors)
	if err != nil {
		return fmt.Errorf("failed to marshal validation errors: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to save contact KEL: %w", err)
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "contact_kels"); err != nil {
		return fmt.Errorf("failed to save contact KEL: %w", err)
	}
	var heldJSON string
	var held ContactKELRecord
	switch qerr := tx.QueryRow(`SELECT kel_json, kel_verified FROM contact_kels WHERE aid = ?`,
		record.AID).Scan(&heldJSON, &held.KelVerified); {
	case qerr == nil:
		if err := json.Unmarshal([]byte(heldJSON), &held.KEL); err != nil && held.KelVerified {
			return fmt.Errorf("the verified log held for %s cannot be read, so it cannot be replaced: %w", record.AID, err)
		}
		held.AID = record.AID
		held.sealFromVerifiedBytes()
		if err := refuseAnEarlierLog(&held, record); err != nil {
			return err
		}
	case qerr != sql.ErrNoRows:
		return fmt.Errorf("failed to save contact KEL: %w", qerr)
	}

	if err := writeContactKEL(tx, record, string(kelJSON), string(errorsJSON)); err != nil {
		return fmt.Errorf("failed to save contact KEL: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to save contact KEL: %w", err)
	}
	return nil
}

// writeContactKEL is the one statement that stores a contact log, used by
// SaveContactKEL and by a restore, so the two cannot store it differently.
func writeContactKEL(tx *sql.Tx, record ContactKELRecord, kelJSON, errorsJSON string) error {
	_, err := tx.Exec(`
		INSERT INTO contact_kels (aid, kel_json, kel_verified, current_public_key, events_validated, validation_errors, validated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(aid) DO UPDATE SET
			kel_json           = excluded.kel_json,
			kel_verified       = excluded.kel_verified,
			current_public_key = excluded.current_public_key,
			events_validated   = excluded.events_validated,
			validation_errors  = excluded.validation_errors,
			validated_at       = excluded.validated_at`,
		record.AID, kelJSON, record.KelVerified,
		record.CurrentPublicKey, record.EventsValidated,
		errorsJSON, record.ValidatedAt,
	)
	return err
}

func (s *SQLiteStore) GetContactKEL(aid string) (*ContactKELRecord, error) {
	var r ContactKELRecord
	var kelJSON, errorsJSON string
	err := s.db.QueryRow(
		`SELECT aid, kel_json, kel_verified, current_public_key, events_validated, validation_errors, validated_at
		 FROM contact_kels WHERE aid = ?`, aid,
	).Scan(&r.AID, &kelJSON, &r.KelVerified, &r.CurrentPublicKey, &r.EventsValidated, &errorsJSON, &r.ValidatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get contact KEL: %w", err)
	}
	if err := json.Unmarshal([]byte(kelJSON), &r.KEL); err != nil {
		return nil, fmt.Errorf("failed to parse contact KEL JSON: %w", err)
	}
	if errorsJSON != "" && errorsJSON != "null" {
		if err := json.Unmarshal([]byte(errorsJSON), &r.ValidationErrors); err != nil {
			return nil, fmt.Errorf("failed to parse validation errors JSON: %w", err)
		}
	}
	r.sealFromVerifiedBytes()
	return &r, nil
}

// ── Endpoint ──────────────────────────────────────────────────────────────────

// GetEndpoint returns the last persisted public OOBI endpoint URL and its source.
// Returns empty strings if no endpoint has been saved yet.
func (s *SQLiteStore) GetEndpoint() (url, source string, err error) {
	e := s.db.QueryRow(`SELECT url, source FROM endpoint LIMIT 1`)
	err = e.Scan(&url, &source)
	if err == sql.ErrNoRows {
		return "", "", nil
	}
	return url, source, err
}

// SaveEndpoint persists the current public OOBI endpoint URL.
func (s *SQLiteStore) SaveEndpoint(url, source string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`
		INSERT INTO endpoint (url, source, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(rowid) DO UPDATE SET
			url        = excluded.url,
			source     = excluded.source,
			updated_at = excluded.updated_at`,
		url, source, now,
	)
	return err
}

// ── Witness Receipts (KERL Phase 7) ───────────────────────────────────────────

// SaveWitnessReceipt keeps a receipt that verifies, replacing whatever was held
// for that event and witness. See a_receipt_is_kept_only_if_it_verifies.go.
func (s *SQLiteStore) SaveWitnessReceipt(record WitnessReceiptRecord) error {
	if err := checkReceiptToSave(record); err != nil {
		return err
	}
	if record.ReceivedAt == "" {
		record.ReceivedAt = time.Now().UTC().Format(time.RFC3339)
	}
	_, err := s.db.Exec(`
		INSERT INTO witness_receipts (event_said, witness_aid, cesr_signature, received_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(event_said, witness_aid) DO UPDATE SET
			cesr_signature = excluded.cesr_signature,
			received_at    = excluded.received_at`,
		record.EventSAID, record.WitnessAID, record.CesrSignature, record.ReceivedAt,
	)
	return err
}

func (s *SQLiteStore) GetWitnessReceipts(eventSAID string) ([]WitnessReceiptRecord, error) {
	rows, err := s.db.Query(
		`SELECT event_said, witness_aid, cesr_signature, received_at
		 FROM witness_receipts WHERE event_said = ? ORDER BY id ASC`, eventSAID)
	if err != nil {
		return nil, fmt.Errorf("failed to query witness receipts: %w", err)
	}
	defer rows.Close()

	var receipts []WitnessReceiptRecord
	for rows.Next() {
		var r WitnessReceiptRecord
		if err := rows.Scan(&r.EventSAID, &r.WitnessAID, &r.CesrSignature, &r.ReceivedAt); err != nil {
			return nil, err
		}
		receipts = append(receipts, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return verifiedReceipts(receipts), nil
}

// ── Guardianship ────────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveGuardianship(record GuardianshipRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if record.CreatedAt == "" {
		record.CreatedAt = now
	}
	record.UpdatedAt = now

	emancipationJSON := "{}"
	if record.EmancipationTrigger != nil {
		b, err := json.Marshal(record.EmancipationTrigger)
		if err != nil {
			return fmt.Errorf("failed to marshal emancipation trigger: %w", err)
		}
		emancipationJSON = string(b)
	}

	participantsJSON := "[]"
	if record.MultisigParticipants != nil {
		b, err := json.Marshal(record.MultisigParticipants)
		if err != nil {
			return fmt.Errorf("failed to marshal multisig participants: %w", err)
		}
		participantsJSON = string(b)
	}

	metadataJSON := "{}"
	if record.Metadata != nil {
		b, err := json.Marshal(record.Metadata)
		if err != nil {
			return fmt.Errorf("failed to marshal metadata: %w", err)
		}
		metadataJSON = string(b)
	}

	_, err := s.db.Exec(`
		INSERT INTO guardianships (id, type, dependent_aid, dependent_name,
			status, hosting_type, hosting_url, created_at, updated_at, emancipation_json, multisig_participants_json,
			multisig_threshold, metadata_json, credential_said)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			type                 = excluded.type,
			dependent_aid        = excluded.dependent_aid,
			dependent_name       = excluded.dependent_name,
			status               = excluded.status,
			hosting_type         = excluded.hosting_type,
			hosting_url          = excluded.hosting_url,
			updated_at           = excluded.updated_at,
			emancipation_json    = excluded.emancipation_json,
			multisig_participants_json = excluded.multisig_participants_json,
			multisig_threshold   = excluded.multisig_threshold,
			metadata_json        = excluded.metadata_json,
			credential_said      = excluded.credential_said`,
		record.ID, record.Type, record.DependentAID,
		record.DependentName, record.Status,
		record.HostingType, record.HostingURL, record.CreatedAt, record.UpdatedAt,
		emancipationJSON, participantsJSON, record.MultisigThreshold, metadataJSON, record.CredentialSAID,
	)
	if err != nil {
		return fmt.Errorf("failed to save guardianship: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetGuardianships() ([]GuardianshipRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, type, dependent_aid, dependent_name,
			status, hosting_type, hosting_url, created_at, updated_at, emancipation_json,
			multisig_participants_json, multisig_threshold, metadata_json, COALESCE(credential_said,'')
		 FROM guardianships ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query guardianships: %w", err)
	}
	defer rows.Close()
	return s.scanGuardianships(rows)
}

func (s *SQLiteStore) GetGuardianship(id string) (*GuardianshipRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, type, dependent_aid, dependent_name,
			status, hosting_type, hosting_url, created_at, updated_at, emancipation_json,
			multisig_participants_json, multisig_threshold, metadata_json, COALESCE(credential_said,'')
		 FROM guardianships WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("failed to query guardianship: %w", err)
	}
	defer rows.Close()

	records, err := s.scanGuardianships(rows)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}
	return &records[0], nil
}

func (s *SQLiteStore) GetGuardianshipByDependentAID(dependentAID string) (*GuardianshipRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, type, dependent_aid, dependent_name,
			status, hosting_type, hosting_url, created_at, updated_at, emancipation_json,
			multisig_participants_json, multisig_threshold, metadata_json, COALESCE(credential_said,'')
		 FROM guardianships WHERE dependent_aid = ? AND status = 'active' LIMIT 1`, dependentAID)
	if err != nil {
		return nil, fmt.Errorf("failed to query guardianship by dependent: %w", err)
	}
	defer rows.Close()
	records, err := s.scanGuardianships(rows)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}
	return &records[0], nil
}

func (s *SQLiteStore) DeleteGuardianship(id string) error {
	_, err := s.db.Exec(`DELETE FROM guardianships WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete guardianship: %w", err)
	}
	return nil
}

func (s *SQLiteStore) scanGuardianships(rows *sql.Rows) ([]GuardianshipRecord, error) {
	var records []GuardianshipRecord
	for rows.Next() {
		var r GuardianshipRecord
		var emancipationJSON, participantsJSON, metadataJSON string
		if err := rows.Scan(&r.ID, &r.Type, &r.DependentAID,
			&r.DependentName, &r.Status, &r.HostingType,
			&r.HostingURL, &r.CreatedAt, &r.UpdatedAt, &emancipationJSON,
			&participantsJSON, &r.MultisigThreshold, &metadataJSON, &r.CredentialSAID); err != nil {
			return nil, fmt.Errorf("failed to scan guardianship: %w", err)
		}
		if emancipationJSON != "" && emancipationJSON != "{}" {
			var trigger EmancipationTrigger
			if err := json.Unmarshal([]byte(emancipationJSON), &trigger); err == nil {
				r.EmancipationTrigger = &trigger
			}
		}
		if participantsJSON != "" && participantsJSON != "[]" {
			_ = json.Unmarshal([]byte(participantsJSON), &r.MultisigParticipants)
		}
		if r.MultisigParticipants == nil {
			r.MultisigParticipants = []MultisigParticipant{}
		}
		if metadataJSON != "" && metadataJSON != "{}" {
			_ = json.Unmarshal([]byte(metadataJSON), &r.Metadata)
		}
		if r.Metadata == nil {
			r.Metadata = map[string]string{}
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the guardianships broke off: %w", err)
	}
	if records == nil {
		records = []GuardianshipRecord{}
	}
	return records, nil
}

// ── Service Providers ────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveServiceProvider(record ServiceProviderRecord) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if record.CreatedAt == "" {
		record.CreatedAt = now
	}
	record.UpdatedAt = now

	capabilitiesJSON := "[]"
	if record.Capabilities != nil {
		b, _ := json.Marshal(record.Capabilities)
		capabilitiesJSON = string(b)
	}

	configJSON := "{}"
	if record.Configuration != nil {
		b, _ := json.Marshal(record.Configuration)
		configJSON = string(b)
	}

	isDefault := 0
	if record.IsDefault {
		isDefault = 1
	}

	_, err := s.db.Exec(`
		INSERT INTO service_providers (id, provider_name, provider_aid, category, display_name, endpoint_url,
			status, health, health_checked_at, company_hq, server_region, identity_level, grape_score,
			capabilities_json, terms_url, terms_accepted_at, terms_version, connected_at,
			configuration_json, is_default, source, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			provider_name     = excluded.provider_name,
			provider_aid      = excluded.provider_aid,
			category          = excluded.category,
			display_name      = excluded.display_name,
			endpoint_url      = excluded.endpoint_url,
			status            = excluded.status,
			health            = excluded.health,
			health_checked_at = excluded.health_checked_at,
			company_hq        = excluded.company_hq,
			server_region     = excluded.server_region,
			identity_level    = excluded.identity_level,
			grape_score       = excluded.grape_score,
			capabilities_json = excluded.capabilities_json,
			terms_url         = excluded.terms_url,
			terms_accepted_at = excluded.terms_accepted_at,
			terms_version     = excluded.terms_version,
			connected_at      = excluded.connected_at,
			configuration_json= excluded.configuration_json,
			is_default        = excluded.is_default,
			source            = excluded.source,
			updated_at        = excluded.updated_at`,
		record.ID, record.ProviderName, record.ProviderAID, record.Category,
		record.DisplayName, record.EndpointURL, record.Status, record.Health,
		record.HealthCheckedAt, record.CompanyHQ, record.ServerRegion,
		record.IdentityLevel, record.GrapeScore, capabilitiesJSON, record.TermsURL,
		record.TermsAcceptedAt, record.TermsVersion, record.ConnectedAt,
		configJSON, isDefault, record.Source, record.CreatedAt, record.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to save service provider: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetServiceProviders() ([]ServiceProviderRecord, error) {
	rows, err := s.db.Query(`SELECT id, provider_name, provider_aid, category, display_name, endpoint_url,
		status, health, health_checked_at, company_hq, server_region, identity_level, grape_score,
		capabilities_json, terms_url, terms_accepted_at, terms_version, connected_at,
		configuration_json, is_default, source, created_at, updated_at
		FROM service_providers ORDER BY category ASC, display_name ASC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query service providers: %w", err)
	}
	defer rows.Close()
	return s.scanServiceProviders(rows)
}

func (s *SQLiteStore) GetServiceProvider(id string) (*ServiceProviderRecord, error) {
	rows, err := s.db.Query(`SELECT id, provider_name, provider_aid, category, display_name, endpoint_url,
		status, health, health_checked_at, company_hq, server_region, identity_level, grape_score,
		capabilities_json, terms_url, terms_accepted_at, terms_version, connected_at,
		configuration_json, is_default, source, created_at, updated_at
		FROM service_providers WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("failed to query service provider: %w", err)
	}
	defer rows.Close()
	records, err := s.scanServiceProviders(rows)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}
	return &records[0], nil
}

func (s *SQLiteStore) GetServiceProvidersByCategory(category string) ([]ServiceProviderRecord, error) {
	rows, err := s.db.Query(`SELECT id, provider_name, provider_aid, category, display_name, endpoint_url,
		status, health, health_checked_at, company_hq, server_region, identity_level, grape_score,
		capabilities_json, terms_url, terms_accepted_at, terms_version, connected_at,
		configuration_json, is_default, source, created_at, updated_at
		FROM service_providers WHERE category = ? ORDER BY display_name ASC`, category)
	if err != nil {
		return nil, fmt.Errorf("failed to query service providers by category: %w", err)
	}
	defer rows.Close()
	return s.scanServiceProviders(rows)
}

func (s *SQLiteStore) GetServiceProvidersByStatus(status string) ([]ServiceProviderRecord, error) {
	rows, err := s.db.Query(`SELECT id, provider_name, provider_aid, category, display_name, endpoint_url,
		status, health, health_checked_at, company_hq, server_region, identity_level, grape_score,
		capabilities_json, terms_url, terms_accepted_at, terms_version, connected_at,
		configuration_json, is_default, source, created_at, updated_at
		FROM service_providers WHERE status = ? ORDER BY category ASC, display_name ASC`, status)
	if err != nil {
		return nil, fmt.Errorf("failed to query service providers by status: %w", err)
	}
	defer rows.Close()
	return s.scanServiceProviders(rows)
}

func (s *SQLiteStore) DeleteServiceProvider(id string) error {
	_, err := s.db.Exec(`DELETE FROM service_providers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete service provider: %w", err)
	}
	return nil
}

func (s *SQLiteStore) scanServiceProviders(rows *sql.Rows) ([]ServiceProviderRecord, error) {
	var records []ServiceProviderRecord
	for rows.Next() {
		var r ServiceProviderRecord
		var capabilitiesJSON, configJSON string
		var isDefault int
		if err := rows.Scan(&r.ID, &r.ProviderName, &r.ProviderAID, &r.Category,
			&r.DisplayName, &r.EndpointURL, &r.Status, &r.Health, &r.HealthCheckedAt,
			&r.CompanyHQ, &r.ServerRegion, &r.IdentityLevel, &r.GrapeScore,
			&capabilitiesJSON, &r.TermsURL, &r.TermsAcceptedAt, &r.TermsVersion,
			&r.ConnectedAt, &configJSON, &isDefault, &r.Source,
			&r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan service provider: %w", err)
		}
		r.IsDefault = isDefault == 1
		if capabilitiesJSON != "" && capabilitiesJSON != "[]" {
			_ = json.Unmarshal([]byte(capabilitiesJSON), &r.Capabilities)
		}
		if r.Capabilities == nil {
			r.Capabilities = []string{}
		}
		if configJSON != "" && configJSON != "{}" {
			_ = json.Unmarshal([]byte(configJSON), &r.Configuration)
		}
		if r.Configuration == nil {
			r.Configuration = map[string]string{}
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the service providers broke off: %w", err)
	}
	if records == nil {
		records = []ServiceProviderRecord{}
	}
	return records, nil
}

// RelationshipIndexesAllocated is how many indexes each pool has ever handed
// out: the count of pairwise keys ever derived in it. A pool with a counter
// and no range of its own (PoolBase) is counted as used.
func (s *SQLiteStore) RelationshipIndexesAllocated() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT namespace, next_index FROM relationship_counters`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var pool string
		var next int
		if err := rows.Scan(&pool, &next); err != nil {
			return nil, err
		}
		base, err := PoolBase(pool)
		if err != nil {
			out[pool] = 1
			continue
		}
		out[pool] = next - base
	}
	return out, rows.Err()
}

// AllocateNextRelationshipIndex atomically allocates and returns the next
// never-reused index for the namespace from the persisted high-water mark
// counter table. Separate namespaces ("contacts", "login") ensure independent
// sequences.
//
// It reads the counter and then writes it, so it takes the write lock first
// (takeTheWriteLock), through the counter table itself: another allocation
// or any other write committed between the read and the write would
// otherwise have this one refused at once, and the mint that asked for the
// index fail.
func (s *SQLiteStore) AllocateNextRelationshipIndex(namespace string) (int, error) {
	// A pool of the earlier tree is refused whether or not it has a counter:
	// a caller that still asks for one fails at once rather than making a key
	// there (ADR-089 Amendment 1).
	if err := allocatable(namespace); err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()
	if err := takeTheWriteLock(tx, "relationship_counters"); err != nil {
		return 0, err
	}

	var nextIdx int
	err = tx.QueryRow(`SELECT next_index FROM relationship_counters WHERE namespace = ?`, namespace).Scan(&nextIdx)
	if err == sql.ErrNoRows {
		// Each pool starts in its own range, and that is not tidiness.
		//
		// Every pairwise key is derived from ONE root seed and an index, so two
		// pools that both start at 1 hand out the SAME KEY for unrelated
		// relationships — and two parties holding keys derived from one secret
		// can discover they are the same person, which is the correlation a
		// pairwise identifier exists to prevent.
		//
		// Observed, not theorised: adding the machines pool without a base
		// immediately minted an identifier identical to an existing one.
		nextIdx, err = PoolBase(namespace)
		if err != nil {
			return 0, err
		}
		_, err = tx.Exec(`INSERT INTO relationship_counters (namespace, next_index) VALUES (?, ?)`, namespace, nextIdx+1)
		if err != nil {
			return 0, err
		}
		if err = tx.Commit(); err != nil {
			return 0, err
		}
		committed = true
		return nextIdx, nil
	} else if err != nil {
		return 0, err
	}

	if err := withinItsRange(namespace, nextIdx); err != nil {
		return 0, err
	}
	// allocate current, bump
	_, err = tx.Exec(`UPDATE relationship_counters SET next_index = next_index + 1 WHERE namespace = ?`, namespace)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	committed = true
	return nextIdx, nil
}

// ── Reset ─────────────────────────────────────────────────────────────────────

func (s *SQLiteStore) ResetAll() error {
	tables := []string{"kel", "identity", "contacts", "pending_requests", "profile", "settings", "endpoint", "contact_kels", "credential_schemas", "presentations", "witness_receipts", "tasks", "guardianships", "service_providers"}
	if err := removeEveryCredential(s.db); err != nil {
		return err
	}
	for _, t := range tables {
		if err := notTheCredentialsTable(t); err != nil {
			return err
		}
		if _, err := s.db.Exec(`DELETE FROM ` + t); err != nil {
			return fmt.Errorf("failed to clear table %s: %w", t, err)
		}
	}
	log.Printf("[store] Reset all identity domain data")
	return nil
}

// ── Endpoint records ─────────────────────────────────────────────────────────

// SaveEndpointRecord stores a controller's signed statement of where it is.
//
// Keyed by SAID, so a witness that receives the same record twice holds it
// once. Superseding happens by publishing a NEW record rather than mutating
// this one — the earlier statement stays until something more recent says
// otherwise, which is what lets a counterparty tell "moved" from "never said".
func (s *SQLiteStore) SaveEndpointRecord(record EndpointRecord) error {
	raw, err := json.Marshal(record.Record)
	if err != nil {
		return fmt.Errorf("failed to marshal endpoint record: %w", err)
	}
	if record.ReceivedAt == "" {
		record.ReceivedAt = time.Now().UTC().Format(time.RFC3339)
	}
	_, err = s.db.Exec(`
INSERT INTO endpoint_records
    (said, cid, eid, role, scheme, url, route, record_json, signature, stamp, received_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(said) DO NOTHING`,
		record.SAID, record.CID, record.EID, record.Role, record.Scheme,
		record.URL, record.Route, string(raw), record.Signature,
		record.Stamp, record.ReceivedAt)
	if err != nil {
		return fmt.Errorf("failed to save endpoint record: %w", err)
	}
	return nil
}

// ReplaceEndpointRecord holds record as the only one of its controller and
// route, removing the others in the same transaction.
func (s *SQLiteStore) ReplaceEndpointRecord(record EndpointRecord) error {
	raw, err := json.Marshal(record.Record)
	if err != nil {
		return fmt.Errorf("failed to marshal endpoint record: %w", err)
	}
	if record.ReceivedAt == "" {
		record.ReceivedAt = time.Now().UTC().Format(time.RFC3339)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to replace endpoint record: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM endpoint_records WHERE cid = ? AND route = ?`, record.CID, record.Route); err != nil {
		return fmt.Errorf("failed to replace endpoint record: %w", err)
	}
	if _, err := tx.Exec(`
INSERT INTO endpoint_records
    (said, cid, eid, role, scheme, url, route, record_json, signature, stamp, received_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(said) DO UPDATE SET cid = excluded.cid, route = excluded.route, url = excluded.url,
    record_json = excluded.record_json, signature = excluded.signature, stamp = excluded.stamp,
    received_at = excluded.received_at`,
		record.SAID, record.CID, record.EID, record.Role, record.Scheme,
		record.URL, record.Route, string(raw), record.Signature,
		record.Stamp, record.ReceivedAt); err != nil {
		return fmt.Errorf("failed to replace endpoint record: %w", err)
	}
	return tx.Commit()
}

// GetEndpointRecords returns every endpoint statement held for a controller,
// most recent first — the answer to "where is this identity now" for somebody
// whose stored address has stopped working.
func (s *SQLiteStore) GetEndpointRecords(cid string) ([]EndpointRecord, error) {
	rows, err := s.db.Query(`
SELECT said, cid, eid, role, scheme, url, route, record_json, signature, stamp, received_at
FROM endpoint_records WHERE cid = ?
ORDER BY received_at DESC`, cid)
	if err != nil {
		return nil, fmt.Errorf("failed to query endpoint records: %w", err)
	}
	defer rows.Close()

	var out []EndpointRecord
	for rows.Next() {
		var r EndpointRecord
		var raw string
		if err := rows.Scan(&r.SAID, &r.CID, &r.EID, &r.Role, &r.Scheme,
			&r.URL, &r.Route, &raw, &r.Signature, &r.Stamp, &r.ReceivedAt); err != nil {
			return nil, fmt.Errorf("failed to scan endpoint record: %w", err)
		}
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &r.Record); err != nil {
				// One malformed row should not hide the others: a counterparty
				// needs any usable answer, not a perfect set.
				log.Printf("[store] endpoint record %s has unreadable body: %v", r.SAID, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ── Signing requests ─────────────────────────────────────────────────────────

// SaveSigningRequest stores or updates a request for the controller device.
//
// Upsert rather than insert-only: the same record moves through pending, then
// signed or refused, and keeping one row is what lets "you were asked and said
// no" be told apart from "you were never asked".
func (s *SQLiteStore) SaveSigningRequest(req SigningRequest) error {
	if req.CreatedAt == "" {
		req.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if req.Presentation == "" {
		req.Presentation = "notify"
	}
	_, err := s.db.Exec(`
INSERT INTO signing_requests
    (id, aid, kind, summary, detail, payload_b64, presentation,
     status, signature, created_at, resolved_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    -- Only the outcome is updatable. What is being signed, what the person was
    -- shown, and when it lapses are all fixed at creation: a later save that
    -- could move any of them would let the thing signed differ from the thing
    -- agreed to, or a deadline be quietly extended.
    status      = excluded.status,
    signature   = excluded.signature,
    resolved_at = excluded.resolved_at`,
		req.ID, req.AID, req.Kind, req.Summary, req.Detail, req.PayloadB64,
		req.Presentation, req.Status, req.Signature, req.CreatedAt, req.ResolvedAt, req.ExpiresAt)
	if err != nil {
		return fmt.Errorf("failed to save signing request: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetSigningRequest(id string) (*SigningRequest, error) {
	row := s.db.QueryRow(`
SELECT id, aid, kind, summary, detail, payload_b64, presentation,
       status, signature, created_at, resolved_at, expires_at
FROM signing_requests WHERE id = ?`, id)

	var r SigningRequest
	err := row.Scan(&r.ID, &r.AID, &r.Kind, &r.Summary, &r.Detail, &r.PayloadB64,
		&r.Presentation, &r.Status, &r.Signature, &r.CreatedAt, &r.ResolvedAt, &r.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read signing request: %w", err)
	}
	return &r, nil
}

// GetPendingSigningRequests returns what is still waiting, oldest first — the
// order somebody would want to work through them.
func (s *SQLiteStore) GetPendingSigningRequests() ([]SigningRequest, error) {
	rows, err := s.db.Query(`
SELECT id, aid, kind, summary, detail, payload_b64, presentation,
       status, signature, created_at, resolved_at, expires_at
FROM signing_requests WHERE status = 'pending' ORDER BY created_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("failed to query signing requests: %w", err)
	}
	defer rows.Close()

	var out []SigningRequest
	for rows.Next() {
		var r SigningRequest
		if err := rows.Scan(&r.ID, &r.AID, &r.Kind, &r.Summary, &r.Detail, &r.PayloadB64,
			&r.Presentation, &r.Status, &r.Signature, &r.CreatedAt, &r.ResolvedAt, &r.ExpiresAt); err != nil {
			return nil, fmt.Errorf("failed to scan signing request: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// poolBases is where each pairwise pool's indices start, read only through
// PoolBase. A test walks it to check that no two pools share a range.
var poolBases = map[string]int{
	"contacts":                 1,
	"login":                    1000001,
	"machines":                 2000001,
	"delegated-identity":       3000001,
	"invocation-log":           4000001,
	"messaging-keys":           5000001,
	"witnessing":               6000001,
	"post-quantum-prerotation": 7000001,
	"relay-enrollment":         8000001,
	"relay-public-enrollment":  9000001,
	// The identity that anchors the record, delegated from this one.
	"record": 10000001,
}

// PoolBase is where a pairwise pool's indices start.
//
// One definition, because a second would drift and the failure is silent: a
// pool allocated from one base and read from another finds nothing, and reports
// an identity as belonging to somebody else rather than as missing.
//
// A pool with no range is REFUSED rather than started at 1. Starting at 1 is
// the bug — it shares a range with contacts, so two pools derive the same key
// for unrelated relationships. Observed rather than theorised: adding the
// machines pool without a base immediately minted an identifier identical to
// one already in use. A new pool is a deliberate decision about a range, and it
// is made here.
func PoolBase(namespace string) (int, error) {
	if base, ok := poolBases[namespace]; ok {
		return base, nil
	}
	return 0, fmt.Errorf("pairwise pool %q has no range of its own — give it one in "+
		"poolBases, because a pool without one shares keys with another", namespace)
}

// earlierPools are the pools of the earlier tree that nothing allocates from
// any more (ADR-089 Amendment 1): a contact, an owner identity, a relay
// enrolment, the witnessing key and the log signer are made by the key
// derivation contract, from random bytes or from the words, and a sign-in and
// the messaging keys were moved before. Nothing made from one of them is read,
// since state from before is not supported, except a sign-in made before
// sign-ins moved, which keeps its index and is read as it was; PoolBase still
// knows their ranges. AllocateNextRelationshipIndex never hands out an index
// in them again.
var earlierPools = map[string]bool{
	"contacts": true, "login": true, "machines": true, "invocation-log": true,
	"messaging-keys": true, "witnessing": true, "relay-enrollment": true,
	"relay-public-enrollment": true,
}

// onePlacePools are the pools that hold one key at one fixed place, their
// base, found again by deriving the key there rather than by a counter. The
// record identity is one: an Identity Agent has one, and it is recognised in
// the identity's key log by the key at that place after its record is lost.
// Nothing allocates from such a pool, since the first index allocated would
// be that place and derive the same key a second time; its key is reached
// only through ThePlaceOf.
//
// The post-quantum pool is one too: its base is the fixed branch an
// identity's own post-quantum next keys are made at (ownkeys.PostQuantumBranch),
// and the branch after it holds the messaging keys, so an index handed out
// from it would derive a key already in use.
var onePlacePools = map[string]bool{
	"record":                   true,
	"post-quantum-prerotation": true,
}

// ThePlaceOf is the one place in a pool that holds one key (onePlacePools).
// A pool that allocates is refused, so a caller cannot take a fixed place in
// a range a counter hands out.
func ThePlaceOf(namespace string) (int, error) {
	if !onePlacePools[namespace] {
		return 0, fmt.Errorf("pairwise pool %q allocates its indexes; it has no one place", namespace)
	}
	return PoolBase(namespace)
}

// allocatable refuses a pool of the earlier tree, a pool that holds one key
// at a fixed place, and a pool with no range.
func allocatable(namespace string) error {
	if earlierPools[namespace] {
		return fmt.Errorf("%w: %q", ErrPoolOfTheEarlierTree, namespace)
	}
	if onePlacePools[namespace] {
		return fmt.Errorf("%w: %q", ErrOnePlacePool, namespace)
	}
	_, err := PoolBase(namespace)
	return err
}

// theEndOf is the first index past a pool's range: the base of the pool
// above it, or, for the highest pool, its base plus the width every other
// pool has.
func theEndOf(namespace string) (int, error) {
	base, err := PoolBase(namespace)
	if err != nil {
		return 0, err
	}
	end := 0
	for _, other := range poolBases {
		if other > base && (end == 0 || other < end) {
			end = other
		}
	}
	if end == 0 {
		end = base + poolWidth
	}
	return end, nil
}

// poolWidth is how many indexes a pool has, the distance between two bases
// next to each other in poolBases.
const poolWidth = 1000000

// withinItsRange refuses an index a pool would hand out past its range, where
// it would be the first index of the pool above it and derive that pool's key.
func withinItsRange(namespace string, idx int) error {
	end, err := theEndOf(namespace)
	if err != nil {
		return err
	}
	if idx >= end {
		return fmt.Errorf("%w: %q has handed out every index below %d", ErrPoolIsFull, namespace, end)
	}
	return nil
}

// ErrPoolIsFull is that a pool has handed out every index in its range. It
// hands out no more, rather than one in the range of the pool above it.
var ErrPoolIsFull = errors.New("this pool has handed out every index in its range")

// ErrOnePlacePool is that a pool holding one key at a fixed place was asked
// for an index: any index it handed out would derive a key already in use.
var ErrOnePlacePool = errors.New("this pool holds one key at a fixed place and hands out no index")

// ErrPoolOfTheEarlierTree is that a pool of the earlier tree was asked for an
// index. Nothing new is made there.
var ErrPoolOfTheEarlierTree = errors.New("nothing new is made on the earlier tree's pools")

func (s *SQLiteStore) SavePendingIssuance(signingRequestID, body string) error {
	_, err := s.db.Exec(`INSERT INTO pending_issuances (signing_request_id, body, created_at) VALUES (?, ?, ?)
		ON CONFLICT(signing_request_id) DO UPDATE SET body = excluded.body`,
		signingRequestID, body, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) KeepSignedForAnother(ixnSAID, parts string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO signed_for_others (ixn_said, parts, created_at) VALUES (?, ?, ?)`,
		ixnSAID, parts, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) SignedForAnother(ixnSAID string) (string, bool, error) {
	var parts string
	err := s.db.QueryRow(`SELECT parts FROM signed_for_others WHERE ixn_said = ?`, ixnSAID).Scan(&parts)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return parts, err == nil, err
}

func (s *SQLiteStore) GetPendingIssuance(signingRequestID string) (string, bool, error) {
	var body string
	err := s.db.QueryRow(`SELECT body FROM pending_issuances WHERE signing_request_id = ?`, signingRequestID).Scan(&body)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return body, err == nil, err
}

func (s *SQLiteStore) DeletePendingIssuance(signingRequestID string) error {
	_, err := s.db.Exec(`DELETE FROM pending_issuances WHERE signing_request_id = ?`, signingRequestID)
	return err
}

func (s *SQLiteStore) ListPendingIssuances() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT signing_request_id, body FROM pending_issuances`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		out[id] = body
	}
	return out, rows.Err()
}

func (s *SQLiteStore) EnqueueTELPush(p TELPush) error {
	if p.IssuerAID == "" || p.SAID == "" || p.RawB64 == "" {
		return fmt.Errorf("a registry event to send needs its issuer, digest and bytes")
	}
	if p.CreatedAt == "" {
		p.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`INSERT INTO tel_push_outbox (issuer_aid, said, kind, raw_b64, created_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(issuer_aid, said) DO NOTHING`,
		p.IssuerAID, p.SAID, p.Kind, p.RawB64, p.CreatedAt)
	return err
}

func (s *SQLiteStore) PendingTELPushes(limit int) ([]TELPush, error) {
	return s.fairTELPushes(limit, "")
}

func (s *SQLiteStore) DueTELPushes(limit int, now string) ([]TELPush, error) {
	return s.fairTELPushes(limit, now)
}

// fairTELPushes numbers each issuer's waiting events from 1 in the order they
// were made and takes them by that number, then by age: the first of every
// issuer, then the second of every issuer, and so on, up to limit. With only
// the oldest by id, one issuer with limit events waiting would hold every other
// issuer's out of the pass.
func (s *SQLiteStore) fairTELPushes(limit int, now string) ([]TELPush, error) {
	rows, err := s.db.Query(`SELECT issuer_aid, said, kind, raw_b64, created_at, attempts, last_error, next_attempt_at
		FROM (SELECT o.id, o.issuer_aid, o.said, o.kind, o.raw_b64, o.created_at, o.attempts, o.last_error,
		             COALESCE(r.next_attempt_at, '') AS next_attempt_at,
		             ROW_NUMBER() OVER (PARTITION BY o.issuer_aid ORDER BY o.id) AS place
		      FROM tel_push_outbox o
		      LEFT JOIN tel_push_retry r ON r.issuer_aid = o.issuer_aid AND r.said = o.said
		      WHERE ? = '' OR COALESCE(r.next_attempt_at, '') <= ?)
		ORDER BY place, id LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TELPush
	for rows.Next() {
		var p TELPush
		if err := rows.Scan(&p.IssuerAID, &p.SAID, &p.Kind, &p.RawB64, &p.CreatedAt, &p.Attempts, &p.LastError, &p.NextAttemptAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) WaitingRevocations(cutoff string) ([]TELPush, error) {
	rows, err := s.db.Query(`SELECT o.issuer_aid, o.said, o.kind, o.raw_b64, o.created_at, o.attempts, o.last_error,
		       COALESCE(r.next_attempt_at, '')
		FROM tel_push_outbox o
		LEFT JOIN tel_push_retry r ON r.issuer_aid = o.issuer_aid AND r.said = o.said
		WHERE o.kind = 'rev' AND o.created_at < ? ORDER BY o.id`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TELPush
	for rows.Next() {
		var p TELPush
		if err := rows.Scan(&p.IssuerAID, &p.SAID, &p.Kind, &p.RawB64, &p.CreatedAt, &p.Attempts, &p.LastError, &p.NextAttemptAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) FinishTELPushes(issuerAID string, saids []string) error {
	for _, said := range saids {
		if _, err := s.db.Exec(`DELETE FROM tel_push_outbox WHERE issuer_aid = ? AND said = ?`, issuerAID, said); err != nil {
			return err
		}
		if _, err := s.db.Exec(`DELETE FROM tel_push_retry WHERE issuer_aid = ? AND said = ?`, issuerAID, said); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) FailedTELPush(issuerAID string, saids []string, reason, next string) error {
	for _, said := range saids {
		if _, err := s.db.Exec(`UPDATE tel_push_outbox SET attempts = attempts + 1, last_error = ?
			WHERE issuer_aid = ? AND said = ?`, reason, issuerAID, said); err != nil {
			return err
		}
		if _, err := s.db.Exec(`INSERT INTO tel_push_retry (issuer_aid, said, next_attempt_at) VALUES (?, ?, ?)
			ON CONFLICT(issuer_aid, said) DO UPDATE SET next_attempt_at = excluded.next_attempt_at`, issuerAID, said, next); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) ListRegistries() ([]CredentialRegistry, error) {
	rows, err := s.db.Query(`SELECT ` + registryCols + ` FROM credential_registries ORDER BY created_at, registry_said`)
	if err != nil {
		return nil, fmt.Errorf("failed to list registries: %w", err)
	}
	defer rows.Close()
	var out []CredentialRegistry
	for rows.Next() {
		var r CredentialRegistry
		if err := rows.Scan(&r.RegistrySAID, &r.IssuerAID, &r.VcpJson, &r.VcpRawB64, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetRegistryTEL(registrySAID string) ([]CredentialTELEvent, error) {
	rows, err := s.db.Query(`
		SELECT registry_said, acdc_said, seq, said, kind, raw_b64, recorded_at
		FROM credential_tel_events WHERE registry_said = ? ORDER BY rowid`, registrySAID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the registry's log: %w", err)
	}
	defer rows.Close()
	var out []CredentialTELEvent
	for rows.Next() {
		var ev CredentialTELEvent
		if err := rows.Scan(&ev.RegistrySAID, &ev.AcdcSAID, &ev.Seq, &ev.SAID, &ev.Kind, &ev.RawB64, &ev.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) TELBackfillDone() (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM tel_backfill`).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLiteStore) MarkTELBackfillDone() error {
	_, err := s.db.Exec(`INSERT INTO tel_backfill (id, done_at) VALUES (1, ?) ON CONFLICT(id) DO NOTHING`,
		time.Now().UTC().Format(time.RFC3339Nano))
	return err
}
