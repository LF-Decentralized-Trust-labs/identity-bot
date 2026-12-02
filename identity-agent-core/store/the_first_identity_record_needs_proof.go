package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/sqlitedb"
)

// The identity record has one way in, and it needs proof (ADR-029 Amendment
// 10).
//
// The record says which identity this Identity Agent is. It used to be
// written by whichever route had an identity to hand: a founding, a restore,
// a log installed from the witnesses, a route that took the record as its
// request body, and the database merge of a restore, which copied the row
// before anything had been checked. None asked whether the root seed stored
// on the device derived the key the identity named, so a device could come to
// hold an identity whose key its seed did not make, and then derive and back
// up under a seed that belonged to nothing.
//
// Now there are two functions, and no other code writes the identity table
// (a test fails the build if any does):
//
//   - RecordFirstIdentity creates the record. It takes a foundingproof.Proof,
//     which only foundingproof.Check makes: that the stored seed derives the
//     key the identity's own key log names. What the record says of the key,
//     and of where it is derived, is taken from the proof and not from the
//     caller.
//   - SaveIdentity updates the record that is there, and refuses a change of
//     identifier.

// ErrNoIdentityToUpdate is SaveIdentity asked to save where no identity
// record exists. A first record is written by RecordFirstIdentity.
var ErrNoIdentityToUpdate = errors.New("there is no identity record to update; a first one is recorded " +
	"only with proof that this device's root seed makes its key")

// ErrIdentifierMayNotChange is a save, or a first record, of an identity
// other than the one this Identity Agent already holds.
var ErrIdentifierMayNotChange = errors.New("this Identity Agent already holds an identity, and its " +
	"identifier does not change")

// ErrFirstIdentityNotProved is a first identity record offered with no proof,
// or with the proof of another identity.
var ErrFirstIdentityNotProved = fmt.Errorf("%w: no proof was given for this identity", foundingproof.ErrSeedDoesNotMakeThisKey)

// SeedAndKind is what a restore's database merge needs to prove the identity
// row it is about to copy: the root seed stored on this device now, and the
// declared kind of device.
type SeedAndKind struct {
	Seed []byte
	Kind devicekind.Kind
}

// heldIdentifier is the identifier of the identity recorded, or empty.
func heldIdentifier(q sqlExecer) (string, error) {
	var held string
	err := q.QueryRow(`SELECT aid FROM identity ORDER BY rowid LIMIT 1`).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to read the identity record: %w", err)
	}
	return held, nil
}

// updateIdentity is SaveIdentity: it updates the one record, which must be
// there and be state's own identity.
func updateIdentity(ex sqlExecer, state IdentityState) error {
	held, err := heldIdentifier(ex)
	if err != nil {
		return err
	}
	switch {
	case held == "":
		// Said as the founding's refusal where one is under way, as it was
		// before a save could no longer create a record.
		if err := noIdentityWhileBeingFounded(ex, state.AID); err != nil {
			return err
		}
		return ErrNoIdentityToUpdate
	case held != state.AID:
		return fmt.Errorf("%w: it holds %s, not %s", ErrIdentifierMayNotChange, held, state.AID)
	}
	if _, err := ex.Exec(`
		UPDATE identity SET
			public_key = ?, next_key_digest = ?, created = ?, event_count = ?,
			derivation_index = ?, key_generation = ?, handed_over = ?, founding_salt = ?
		WHERE rowid = (SELECT MIN(rowid) FROM identity) AND aid = ?`,
		state.PublicKey, state.NextKeyDigest, state.Created, state.EventCount,
		state.DerivationIndex, state.KeyGeneration, state.HandedOver, saltOrNull(state.FoundingSalt),
		state.AID,
	); err != nil {
		return fmt.Errorf("failed to save identity: %w", err)
	}
	return nil
}

// recordFirstIdentity is RecordFirstIdentity. The record is pinned to one
// row: an Identity Agent has exactly one identity, and GetIdentity reads the
// first.
func recordFirstIdentity(ex sqlExecer, state IdentityState, proof foundingproof.Proof) error {
	if !proof.Holds() || proof.AID() != state.AID || (proof.AID() == "" && !proof.OfAFixtureIdentity()) {
		return ErrFirstIdentityNotProved
	}
	if err := noIdentityWhileBeingFounded(ex, state.AID); err != nil {
		return err
	}
	held, err := heldIdentifier(ex)
	if err != nil {
		return err
	}
	if held != "" && proof.OfAFixtureIdentity() {
		// In a test binary only: a test that made an identity up makes up
		// another in its place, as its fixtures do when they found one.
		state = asProved(state, proof)
		if _, err := ex.Exec(`
			UPDATE identity SET aid = ?, public_key = ?, next_key_digest = ?, created = ?, event_count = ?,
				derivation_index = ?, key_generation = ?, handed_over = ?, founding_salt = ?
			WHERE rowid = (SELECT MIN(rowid) FROM identity)`,
			state.AID, state.PublicKey, state.NextKeyDigest, state.Created, state.EventCount,
			state.DerivationIndex, state.KeyGeneration, state.HandedOver, saltOrNull(state.FoundingSalt),
		); err != nil {
			return fmt.Errorf("failed to record the identity: %w", err)
		}
		return nil
	}
	if held != "" {
		if held != state.AID {
			return fmt.Errorf("%w: it holds %s, not %s", ErrIdentifierMayNotChange, held, state.AID)
		}
		return fmt.Errorf("the identity %s is already recorded here; a record that is there is updated, not recorded again", held)
	}
	state = asProved(state, proof)
	if _, err := ex.Exec(`
		INSERT INTO identity (rowid, aid, public_key, next_key_digest, created, event_count,
		                      derivation_index, key_generation, handed_over, founding_salt)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		state.AID, state.PublicKey, state.NextKeyDigest, state.Created, state.EventCount,
		state.DerivationIndex, state.KeyGeneration, state.HandedOver, saltOrNull(state.FoundingSalt),
	); err != nil {
		return fmt.Errorf("failed to record the identity: %w", err)
	}
	return nil
}

// asProved is state with what the proof established in place of what the
// caller said: the key in force and its commitment, where the identity's keys
// are derived, how far along, and whether they were handed to its owners.
func asProved(state IdentityState, proof foundingproof.Proof) IdentityState {
	state.PublicKey = proof.PublicKey()
	state.NextKeyDigest = proof.NextKeyDigest()
	state.DerivationIndex = proof.Index()
	state.KeyGeneration = proof.Generation()
	state.FoundingSalt = proof.Salt()
	state.HandedOver = proof.HandedOver()
	if n := proof.Events(); n > 0 && state.EventCount < n {
		state.EventCount = n
	}
	return state
}

// RecordAFixtureIdentity records state as the identity a test's Identity
// Agent holds, without a key log or a seed that makes its key: the identity a
// test made up. Where that identity is already recorded it is updated, and
// where the test made up another before, this one takes its place. It is for
// tests: the proof it records with (foundingproof.OfAFixture) panics outside
// a test binary, so no program can use this to record an identity.
func RecordAFixtureIdentity(st Store, state IdentityState) error {
	if held, err := st.GetIdentity(); err != nil {
		return err
	} else if held != nil && held.AID == state.AID {
		return st.SaveIdentity(state)
	}
	return st.RecordFirstIdentity(state, foundingproof.OfAFixture(state.AID, state.PublicKey, state.NextKeyDigest,
		state.DerivationIndex, state.KeyGeneration, bytes.Clone(state.FoundingSalt), state.HandedOver))
}

// IdentifierInDatabaseFile is the identifier of the identity record the
// identity database file at path holds, or empty where it holds none. It is
// how a restore learns, before it writes anything, whether an archive's
// database carries an identity the rest of the archive does not name.
func IdentifierInDatabaseFile(path string) (string, error) {
	db, err := sqlitedb.Open(path, sqlitedb.Settings{})
	if err != nil {
		return "", fmt.Errorf("open the backed-up database: %w", err)
	}
	defer db.Close()
	var present int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='identity'`).Scan(&present); err != nil {
		return "", fmt.Errorf("read the backed-up database: %w", err)
	}
	if present == 0 {
		return "", nil
	}
	var aid string
	err = db.QueryRow(`SELECT aid FROM identity ORDER BY rowid LIMIT 1`).Scan(&aid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read the backed-up database: %w", err)
	}
	return aid, nil
}
