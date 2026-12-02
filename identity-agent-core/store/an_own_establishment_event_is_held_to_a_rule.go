package store

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"
)

// An establishment event of the identity this store holds is saved only if
// it passes the rule its device set.
//
// The identity's first record is written behind proof that the device's root
// seed makes its key (the_first_identity_record_needs_proof.go). That says
// nothing of the events added afterwards, and events reach this store by many
// routes: an event the front end signed and committed, a rotation the core
// built by name, a recovery's rotation, an event stored as given, a log
// adopted from the witnesses, a restore onto a device that already holds the
// identity. A check on one of those routes is a check the others go round.
//
// So the check is made here, where every one of them ends: saveEvent is the
// only way an event of the identity held enters the key log table. The rule
// itself is the device's, because only the device knows its kind and holds
// its seed. A person's device sets a rule that the seed makes the event's
// keys and the key it commits to, and a machine with owners sets none, since
// its keys are rotated to its owners' (server.New sets it). A store nobody
// set a rule on holds events to none: it is a store on its own, in a test or
// a tool, and not a device.

// OwnEstablishmentRule judges an establishment event about to be added to the
// key log of own, the identity this store holds. raw is the event's bytes,
// and establishmentsHeld how many establishment events of that identity the
// log holds without it. An error refuses the event, and nothing is saved.
type OwnEstablishmentRule func(own IdentityState, raw []byte, establishmentsHeld int) error

// HoldOwnEstablishmentEventsTo sets the rule. Set once, when the device that
// owns this store is made, before anything is saved.
func (s *SQLiteStore) HoldOwnEstablishmentEventsTo(rule OwnEstablishmentRule) { s.ownRule = rule }

// ErrOwnEventUnreadable refuses an establishment event of the identity held
// that carries nothing to judge it by.
var ErrOwnEventUnreadable = errors.New("an event of the identity held here cannot be read, so it is not added to its key log")

// saveEvent is how every event is saved: an establishment event of the
// identity held passes the rule first, and anything else is saved as given.
func (s *SQLiteStore) saveEvent(ex sqlExecer, record EventRecord) error {
	if err := s.holdAnOwnEstablishmentToTheRule(ex, record); err != nil {
		return err
	}
	return insertEvent(ex, record)
}

func (s *SQLiteStore) holdAnOwnEstablishmentToTheRule(ex sqlExecer, record EventRecord) error {
	if s.ownRule == nil {
		return nil
	}
	var own IdentityState
	err := ex.QueryRow(`SELECT aid, public_key, next_key_digest, derivation_index, key_generation, handed_over, founding_salt
		FROM identity ORDER BY rowid LIMIT 1`).Scan(&own.AID, &own.PublicKey, &own.NextKeyDigest,
		&own.DerivationIndex, &own.KeyGeneration, &own.HandedOver, &own.FoundingSalt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // no identity is held yet: its first record is written behind its own proof
	}
	if err != nil {
		return fmt.Errorf("the identity held could not be read, so the event was not added: %w", err)
	}
	if own.AID == "" || own.AID != record.AID {
		return nil
	}
	raw, establishes, err := whatAnEventIs(record)
	if err != nil {
		return err
	}
	if !establishes {
		return nil
	}
	// The same event again, as when a signature is added to one held.
	var heldRaw, heldJSON string
	err = ex.QueryRow(`SELECT raw_bytes_b64, event_json FROM kel WHERE aid = ? AND seq_num = ?`,
		record.AID, record.SequenceNumber).Scan(&heldRaw, &heldJSON)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("the key log could not be read, so the event was not added: %w", err)
	}
	if err == nil {
		if held, _, herr := whatAnEventIs(EventRecord{RawBytesB64: heldRaw, EventJSON: heldJSON}); herr == nil && string(held) == string(raw) {
			return nil
		}
	}
	var held int
	if err := ex.QueryRow(`SELECT COUNT(*) FROM kel WHERE aid = ? AND event_type IN ('icp','rot','dip','drt')`,
		record.AID).Scan(&held); err != nil {
		return fmt.Errorf("the key log could not be read, so the event was not added: %w", err)
	}
	return s.ownRule(own, raw, held)
}

// EstablishesKeys reports whether record is an establishment event, read as
// the store reads it: from the bytes that were signed, or its JSON, and never
// only from the type the record says it is. An event that says it is one and
// carries nothing to read is an error.
func EstablishesKeys(record EventRecord) (bool, error) {
	_, establishes, err := whatAnEventIs(record)
	return establishes, err
}

// whatAnEventIs is an event's bytes and whether it is an establishment event,
// read from the bytes that were signed, or from its JSON where a record
// carries no bytes. What a record says its type is counts only towards
// holding it to the rule, never away from it: a rotation filed as something
// else is still a rotation.
func whatAnEventIs(record EventRecord) (raw []byte, establishes bool, err error) {
	if record.RawBytesB64 != "" {
		if raw, err = base64.StdEncoding.DecodeString(record.RawBytesB64); err != nil {
			return nil, false, fmt.Errorf("%w: its bytes are not base64", ErrOwnEventUnreadable)
		}
	} else {
		raw = []byte(record.EventJSON)
	}
	said := isAnEstablishmentType(record.EventType)
	var t struct {
		T string `json:"t"`
	}
	for _, body := range [][]byte{raw, []byte(record.EventJSON)} {
		if len(body) == 0 {
			continue
		}
		if ev, perr := keri.ParseEvent(body); perr == nil {
			said = said || ev.Establishment()
			continue
		}
		if json.Unmarshal(body, &t) == nil && t.T != "" {
			said = said || isAnEstablishmentType(t.T)
		}
	}
	if said && len(raw) == 0 {
		return nil, false, ErrOwnEventUnreadable
	}
	return raw, said, nil
}

func isAnEstablishmentType(t string) bool {
	switch t {
	case "icp", "rot", "dip", "drt":
		return true
	}
	return false
}
