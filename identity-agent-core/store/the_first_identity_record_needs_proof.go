package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ownkeys"
	"identity-agent-core/sqlitedb"
)

// The identity record has one way in, and it needs proof (ADR-029 Amendment
// 10).
//
// The record says which identity this Identity Agent is, and whoever it names
// as the key in force is who the Identity Agent takes for its owner. An
// identity reaches a device by many routes (a founding, a restore, a log
// installed from the witnesses, the database merge of a restore), and each
// writes the record the same way, behind proof that the root seed stored on
// the device derives the key the identity names.
//
// There are two functions, and no other code writes the identity table (a
// test fails the build if any does):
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
	// HandOver is the evidence of a restore an owner approved, which an
	// identity whose keys were handed to its owners is recorded with
	// (foundingproof.HandOver). Nil for every other restore.
	HandOver *foundingproof.HandOver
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
	if err := theRecordFollowsItsKeyLog(ex, state); err != nil {
		return err
	}
	// The mark SetNoLongerListed keeps is left as it is, except on a record
	// handed over, which carries none.
	if _, err := ex.Exec(`
		UPDATE identity SET
			public_key = ?, next_key_digest = ?, created = ?, event_count = ?,
			derivation_index = ?, key_generation = ?, handed_over = ?, founding_salt = ?,
			no_longer_listed = CASE WHEN ? THEN '' ELSE no_longer_listed END
		WHERE rowid = (SELECT MIN(rowid) FROM identity) AND aid = ?`,
		state.PublicKey, state.NextKeyDigest, state.Created, state.EventCount,
		state.DerivationIndex, state.KeyGeneration, state.HandedOver, saltOrNull(state.FoundingSalt),
		state.HandedOver, state.AID,
	); err != nil {
		return fmt.Errorf("failed to save identity: %w", err)
	}
	return nil
}

// ErrRecordDoesNotFollowItsKeyLog refuses a save that would move the identity
// record to a key, or a key commitment, its own stored key log does not name,
// or would move where its keys are derived.
var ErrRecordDoesNotFollowItsKeyLog = errors.New("the identity record is moved only to the key its own key log puts in force")

// theRecordFollowsItsKeyLog holds an update of the identity record to the
// key log this store holds for it, with no exception. The record's first
// writing is behind proof, and its key log is the proved log, added to only
// under the device's rule (an_own_establishment_event_is_held_to_a_rule.go).
// A save could still write any key into the record, and whoever the record
// names as the key in force is who the Identity Agent takes for its owner.
// So:
//
//   - Where the identity's keys are derived (the index and the founding
//     salt) never changes: it was established by the proof. The one
//     exception is the salt of a machine restored by its owners' approval,
//     which changes in the save that moves the key on by exactly one
//     generation, to the key its recovery rotation names. That key comes
//     through a salt the restored machine made itself, so that the machine
//     it replaces, which holds the same root seed, cannot make it (ADR-087
//     Amendment 6, rule 10). The new salt is a whole salt, never none. This
//     store holds no seed and does not know a restore is under way, so it
//     checks only the shape of that save; that the new key comes from the
//     new salt is the caller's to prove (moveToTheRestoredSalt derives the
//     key before it saves). A save that moves the salt in any other shape
//     is refused.
//   - Where no establishment event of the identity's is stored, nothing that
//     says where its key is moves: not the key, its commitment, or its
//     generation. There is no log to move them to.
//   - Where the save changes the key, the new one is the key that signs for
//     the identity by the newest establishment event's keys and threshold, or
//     none where no one key does (after a hand-over). Where it changes the commitment, that
//     event commits to the new one, and the commitment is empty only where
//     the event commits to nothing.
//   - The generation, which says which of the seed's keys is the one in
//     force, never goes back and is never past the establishment events the
//     log holds: each moves it on by one at most. Which seed key it is cannot
//     be checked here, since the store holds no seed; a wrong one names no key
//     the log does not already hold, and only stops this device signing.
//   - A record whose keys were handed to its owners is not taken back. Marking
//     them handed over is allowed whatever the log says: it stops this device
//     deriving the key in force, and gives it nothing.
func theRecordFollowsItsKeyLog(ex sqlExecer, state IdentityState) error {
	var was IdentityState
	if err := ex.QueryRow(`SELECT public_key, next_key_digest, derivation_index, key_generation, handed_over, founding_salt
		FROM identity WHERE aid = ? ORDER BY rowid LIMIT 1`, state.AID).Scan(
		&was.PublicKey, &was.NextKeyDigest, &was.DerivationIndex, &was.KeyGeneration, &was.HandedOver,
		&was.FoundingSalt); err != nil {
		return fmt.Errorf("failed to read the identity record: %w", err)
	}
	saltMoves := !bytes.Equal(state.FoundingSalt, was.FoundingSalt)
	if state.DerivationIndex != was.DerivationIndex || saltMoves && (len(state.FoundingSalt) != ownkeys.FoundingSaltSize ||
		state.PublicKey == was.PublicKey || state.KeyGeneration != was.KeyGeneration+1) {
		return fmt.Errorf("%w: where the keys of %s are derived does not change", ErrRecordDoesNotFollowItsKeyLog, state.AID)
	}
	if was.HandedOver && !state.HandedOver {
		return fmt.Errorf("%w: the keys of %s were handed to its owners, and that is not taken back",
			ErrRecordDoesNotFollowItsKeyLog, state.AID)
	}
	keyMoves := state.PublicKey != was.PublicKey || state.NextKeyDigest != was.NextKeyDigest
	generationMoves := state.KeyGeneration != was.KeyGeneration
	if !keyMoves && !generationMoves {
		return nil
	}
	newest, established, err := theNewestEstablishmentOf(ex, state.AID)
	if err != nil {
		return err
	}
	if newest == nil {
		if foundingproof.IsAMadeUpIdentity(state.AID) {
			// In a test binary only: an identity a test made up has no log.
			return nil
		}
		return fmt.Errorf("%w: no key log of %s is stored to move its key or its generation to",
			ErrRecordDoesNotFollowItsKeyLog, state.AID)
	}
	if state.PublicKey != was.PublicKey && !signsFor(newest, state.PublicKey) {
		return fmt.Errorf("%w: the newest establishment event of %s does not name the key given as the one that signs for it",
			ErrRecordDoesNotFollowItsKeyLog, state.AID)
	}
	if state.NextKeyDigest != was.NextKeyDigest {
		if state.NextKeyDigest == "" && len(newest.NextDigest) > 0 ||
			state.NextKeyDigest != "" && !slices.Contains(newest.NextDigest, state.NextKeyDigest) {
			return fmt.Errorf("%w: the newest establishment event of %s does not commit to the key given",
				ErrRecordDoesNotFollowItsKeyLog, state.AID)
		}
	}
	if generationMoves && (state.KeyGeneration < was.KeyGeneration || state.KeyGeneration > established) {
		return fmt.Errorf("%w: the generation of %s goes from %d to %d, and its log holds %d establishment events",
			ErrRecordDoesNotFollowItsKeyLog, state.AID, was.KeyGeneration, state.KeyGeneration, established)
	}
	return nil
}

// theNewestEstablishmentOf is the newest establishment event of aid's stored
// key log, read from its signed bytes, or nil where the log holds none that
// can be read, and how many establishment events the log holds.
func theNewestEstablishmentOf(ex sqlExecer, aid string) (*establishmentEvent, int, error) {
	rows, err := ex.Query(`SELECT raw_bytes_b64, event_json FROM kel WHERE aid = ? ORDER BY seq_num DESC`, aid)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read the key log of %s: %w", aid, err)
	}
	defer rows.Close()
	var newest *establishmentEvent
	count := 0
	for rows.Next() {
		var rawB64, eventJSON string
		if err := rows.Scan(&rawB64, &eventJSON); err != nil {
			return nil, 0, fmt.Errorf("failed to read the key log of %s: %w", aid, err)
		}
		raw, _, err := whatAnEventIs(EventRecord{RawBytesB64: rawB64, EventJSON: eventJSON})
		if err != nil {
			continue
		}
		if ev, err := keri.ParseEvent(raw); err == nil && ev.Establishment() {
			if newest == nil {
				newest = &establishmentEvent{Event: ev, raw: raw}
			}
			count++
		}
	}
	return newest, count, rows.Err()
}

// establishmentEvent is an establishment event as parsed and as signed.
type establishmentEvent struct {
	*keri.Event
	raw []byte
}

// signsFor reports whether key is the key the identity's record names by ev's
// bytes (drivers.SigningKeyOfRaw), in whichever spelling either
// uses, or is empty where it names none.
func signsFor(ev *establishmentEvent, key string) bool {
	signer := drivers.SigningKeyOfRaw(ev.raw)
	if signer == "" {
		return key == ""
	}
	return key != "" && names([]string{signer}, key)
}

// names reports whether keys holds key, in whichever spelling either uses.
func names(keys []string, key string) bool {
	canonical := func(k string) string {
		if c, err := iacrypto.CanonicalVerkeyQB64(k); err == nil {
			return c
		}
		return k
	}
	for _, k := range keys {
		if k == key || canonical(k) == canonical(key) {
			return true
		}
	}
	return false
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
	if err := theStoredLogIsTheProvedLog(ex, state.AID, proof); err != nil {
		return err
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

// ErrStoredLogIsNotTheProvedLog refuses a first identity record where the
// key log stored for the identity lacks an event the proof checked.
var ErrStoredLogIsNotTheProvedLog = errors.New("the key log stored for this identity is not the log its proof checked")

// theStoredLogIsTheProvedLog makes the key log stored for aid the log proof
// checked, in the same write as the first record.
//
// Rows of an identity can be in the key log before the identity is recorded:
// a restore copies its archive's rows first, a restore saves the archive's
// events first, and a store this build did not write may hold rows of any
// kind. None of them was held to the device's rule, which applies once an
// identity is held. So when the identity is recorded:
//
//   - a row the proof did not check (another event at a place the proof
//     covers, or a place it does not) is removed. Nothing on the device
//     depended on it, since the identity was not held, and refusing instead
//     would let whoever stored it first stop the person's restore on this
//     device for good;
//   - a row holding a checked event keeps it with the signatures the proof
//     checked, and no others;
//   - an event the proof checked that is not stored refuses the record: the
//     caller stores the log first, in the same transaction.
//
// After this the stored log is the proved log, and every event added to it
// later passes the device's rule (an_own_establishment_event_is_held_to_a_rule.go).
// A proof of a made-up identity checked no log, and its rows are left.
func theStoredLogIsTheProvedLog(ex sqlExecer, aid string, proof foundingproof.Proof) error {
	if proof.OfAFixtureIdentity() {
		return nil
	}
	proved := map[int]foundingproof.Checked{}
	for _, e := range proof.Log() {
		proved[e.SN] = e
	}
	type fix struct {
		id   int64
		sigs []string
	}
	var remove []int64
	var resign []fix
	found := map[int]bool{}
	rows, err := ex.Query(`SELECT id, seq_num, raw_bytes_b64, event_json, signatures, cesr_signature
		FROM kel WHERE aid = ? ORDER BY id`, aid)
	if err != nil {
		return fmt.Errorf("failed to read the key log of %s: %w", aid, err)
	}
	for rows.Next() {
		var (
			id                                  int64
			sn                                  int
			rawB64, eventJSON, sigsJSON, single string
		)
		if err := rows.Scan(&id, &sn, &rawB64, &eventJSON, &sigsJSON, &single); err != nil {
			rows.Close()
			return fmt.Errorf("failed to read the key log of %s: %w", aid, err)
		}
		raw, _, rerr := whatAnEventIs(EventRecord{RawBytesB64: rawB64, EventJSON: eventJSON})
		want, ok := proved[sn]
		if rerr != nil || !ok || found[sn] || !bytes.Equal(raw, want.Raw) {
			remove = append(remove, id)
			continue
		}
		found[sn] = true
		var list []string
		if sigsJSON != "" {
			_ = json.Unmarshal([]byte(sigsJSON), &list)
		}
		if !slices.Equal(ControllerSignaturesOf(list, single), want.Sigs) {
			resign = append(resign, fix{id: id, sigs: want.Sigs})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to read the key log of %s: %w", aid, err)
	}
	rows.Close()
	for sn := range proved {
		if !found[sn] {
			return fmt.Errorf("%w: the event at %d of %s is not stored", ErrStoredLogIsNotTheProvedLog, sn, aid)
		}
	}
	for _, id := range remove {
		if _, err := ex.Exec(`DELETE FROM kel WHERE id = ?`, id); err != nil {
			return fmt.Errorf("failed to remove an event the proof of %s did not check: %w", aid, err)
		}
	}
	for _, f := range resign {
		first := ""
		if len(f.sigs) > 0 {
			first = f.sigs[0]
		}
		if _, err := ex.Exec(`UPDATE kel SET signatures = ?, cesr_signature = ? WHERE id = ?`,
			SignatureListColumn(f.sigs), first, f.id); err != nil {
			return fmt.Errorf("failed to keep the checked signatures of %s: %w", aid, err)
		}
	}
	if len(remove) > 0 {
		log.Printf("[store] %d event(s) of %s that its proof did not check were not kept in its key log", len(remove), aid)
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
		// A made-up identity's record is whatever the test says it is, also
		// where a save would be held to the identity's key log.
		if sq, ok := st.(*SQLiteStore); ok {
			return sq.saveAFixtureIdentity(state)
		}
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

// saveAFixtureIdentity updates the record of the identity held without
// holding it to its key log, for a test that makes up what the record says (a
// key held on another device, say). It works only in a test binary.
func (s *SQLiteStore) saveAFixtureIdentity(state IdentityState) error {
	if !testing.Testing() {
		panic("store.RecordAFixtureIdentity is for tests")
	}
	_, err := s.db.Exec(`
		UPDATE identity SET
			public_key = ?, next_key_digest = ?, created = ?, event_count = ?,
			derivation_index = ?, key_generation = ?, handed_over = ?, founding_salt = ?
		WHERE rowid = (SELECT MIN(rowid) FROM identity) AND aid = ?`,
		state.PublicKey, state.NextKeyDigest, state.Created, state.EventCount,
		state.DerivationIndex, state.KeyGeneration, state.HandedOver, saltOrNull(state.FoundingSalt), state.AID)
	return err
}

// SetNoLongerListed records said on the identity aid, or clears it where said
// is empty (ADR-087 Amendment 6, rule 10). It writes that one column and
// nothing that says where the identity's key is: the mark only stops this
// machine signing, or lets it sign again with the key the record already
// names, so it needs none of the proof a move of the record needs.
//
// A record handed over is not marked (ErrHandedOverIsNotMarked), in the same
// statement that writes the mark, so a check that read the record before
// the hand-over cannot mark it after.
func (s *SQLiteStore) SetNoLongerListed(aid, said string) error {
	res, err := s.db.Exec(`UPDATE identity SET no_longer_listed = ?
		WHERE rowid = (SELECT MIN(rowid) FROM identity) AND aid = ? AND (? = '' OR handed_over = 0)`, said, aid, said)
	if err != nil {
		return fmt.Errorf("failed to mark whether the witnessed log lists this machine: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	if held, err := s.GetIdentity(); err == nil && held != nil && held.AID == aid && held.HandedOver {
		return ErrHandedOverIsNotMarked
	}
	return ErrNoIdentityToUpdate
}

// SetRotatedElsewhere records said on the identity aid: the digest of the
// newest establishment event taken up from the identity's witnesses after
// somebody else rotated its key log (ADR-016). Like SetNoLongerListed it
// writes that one column and nothing that says where the identity's key is:
// the mark only stops this device signing.
func (s *SQLiteStore) SetRotatedElsewhere(aid, said string) error {
	res, err := s.db.Exec(`UPDATE identity SET rotated_elsewhere = ?
		WHERE rowid = (SELECT MIN(rowid) FROM identity) AND aid = ?`, said, aid)
	if err != nil {
		return fmt.Errorf("failed to mark that the identity was rotated elsewhere: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoIdentityToUpdate
	}
	return nil
}
