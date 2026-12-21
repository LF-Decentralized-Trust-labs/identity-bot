package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A machine is admitted only on the key log the identity's witnesses hold.
//
// Removing a machine withdraws its Controller Grant: a revocation in the
// identity's registry, anchored by an interaction in its key log, which its
// witnesses receipt (ADR-044). That anchored revocation is what says the
// machine may no longer act. The row in the file of machines, and this
// Identity Agent's own record of the credential, are copies of that answer
// kept on this disk, and a disk can hold an earlier state than the key log has
// reached: a snapshot put back, or a volume started again as it once was. The
// witnesses hold the log as far as it has gone, whatever this disk holds.
//
// So a machine's request is admitted only once the key log kept here holds
// everything the identity's witnesses hold of it. Once after it starts, this
// Identity Agent reads what they hold beyond its own log, as a restore reads
// it (readTheWitnessedLog). Interactions beyond are verified after the log
// kept here and taken up the way an interaction signed on another device is
// (adoptBare): appended by the engine at the next place, as published and
// signed. Taking one up records every credential on record it anchors the
// revocation of as revoked here, and removes a machine whose grant that was
// (recordWhatTheSealsRevoke).
//
// No machine is admitted, and the machine asking is told why, where:
//
//   - the witnesses cannot be read, or too few answer;
//   - what they hold conflicts with the log kept here;
//   - they hold an establishment event the log kept here does not. A log that
//     is behind a rotation is put right by a restore, which takes the witnessed
//     log and makes its own rotation. A machine its owners have replaced stays
//     here for good.
//
// What an admitted machine's request may authorise is a second check, already
// made of every request (thisMachinesGrantStands): its grant must be in force
// in the registry kept here, which the step above has brought up to date.
//
// An identity that names no witnesses has no record of its key log outside
// this machine, so there is nothing to compare with.
//
// The check is made once per start because a disk only goes back while this
// Identity Agent is not running on it. It is asked for by a request a machine
// has already proved it signed, never by a request nobody has proved. Every
// machine's request waits while the witnesses are read.

// levelRetryEvery is how long a failed read of the witnessed log stands before
// the witnesses are asked again.
const levelRetryEvery = 30 * time.Second

// levelWithWitnesses is whether the key log kept here has been brought level
// with what its witnesses hold since this Identity Agent started.
type levelWithWitnesses struct {
	sync.Mutex
	done  bool
	tried time.Time
	err   error
}

// errBehindAnEstablishmentEvent is a key log kept here that ends before an
// establishment event its witnesses hold.
var errBehindAnEstablishmentEvent = fmt.Errorf("this identity's witnesses hold a change of its keys that the key log " +
	"kept here does not, so no machine is admitted here until this Identity Agent holds it. " +
	"If this machine still runs the identity, restore it from a backup")

// theLogKeptHereIsLevel brings the key log kept here level with what its
// witnesses hold, once since this Identity Agent started, and answers why it
// is not level where it is not. A failure is tried again after levelRetryEvery.
func (s *CoreServer) theLogKeptHereIsLevel() error {
	s.level.Lock()
	defer s.level.Unlock()
	if s.level.done {
		return nil
	}
	now := witnessNow()
	if !s.level.tried.IsZero() && now.Sub(s.level.tried) < levelRetryEvery {
		return s.level.err
	}
	err := s.takeInWhatTheWitnessesHoldBeyond()
	if err != nil {
		log.Printf("[witness] the key log kept here is not known to hold what its witnesses hold, so no machine is admitted: %v", err)
	}
	s.level.tried, s.level.err, s.level.done = now, err, err == nil
	return err
}

// takeInWhatTheWitnessesHoldBeyond reads what the identity's witnesses hold
// beyond the key log kept here and takes the interactions up, each verified
// after the log kept here.
func (s *CoreServer) takeInWhatTheWitnessesHoldBeyond() error {
	if s.DataStore == nil {
		return nil
	}
	// Where the identity's key is on another device, what that device signed
	// is taken up first the way it always is, so a request that waited here
	// for one of those events is settled by it.
	if _, err := s.adoptWhatTheDeviceSigned(nil); err != nil {
		return err
	}
	adoptMu.Lock()
	defer adoptMu.Unlock()
	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		return fmt.Errorf("this identity's record could not be read: %w", err)
	}
	if identity == nil {
		return nil
	}
	held, err := s.DataStore.GetEvents(identity.AID)
	if err != nil {
		return fmt.Errorf("the key log kept here could not be read: %w", err)
	}
	if len(held) == 0 {
		return nil
	}
	read := s.witnessedBeyondFor
	if read == nil {
		read = s.witnessedBeyond
	}
	beyond, err := read(identity.AID, held)
	if err != nil {
		return fmt.Errorf("what this identity's witnesses hold of its key log could not be read, or does not "+
			"agree with the key log kept here, so no machine is admitted until it does: %w", err)
	}
	if len(beyond) == 0 {
		return nil
	}
	raws, err := verifiedAfter(identity.AID, held, beyond)
	if err != nil {
		return err
	}
	for _, rec := range beyond {
		if eventOf(rec).establishment() {
			return errBehindAnEstablishmentEvent
		}
	}
	for i, rec := range beyond {
		sigs := drivers.RecordSignatures(rec)
		if len(sigs) == 0 {
			return fmt.Errorf("the witnessed event %d carries no signature", eventOf(rec).sn())
		}
		if err := s.adoptBare(identity.AID, raws[len(held)+i], sigs[0]); err != nil {
			return fmt.Errorf("take up the witnessed event %d: %w", eventOf(rec).sn(), err)
		}
	}
	log.Printf("[witness] %s's witnesses held %d interaction(s) beyond the key log kept here; they were taken up, "+
		"and what they revoke is revoked here", identity.AID, len(beyond))
	return nil
}

// recordWhatTheSealsRevoke records as revoked every credential on record
// that one of anchors, the seals of an interaction signed by the identity's
// key, anchors a later event of than its issuance. A credential's transaction
// log holds its issuance at 0 and nothing after it but its revocation, so a
// seal naming the credential at any later place anchors that it was revoked,
// whether or not the revocation itself is kept here. A machine whose grant
// the credential is, is removed from the file of machines, and so is the
// machine the credential names where its row still waits for a grant: its
// grant is revoked, whether because the machine was removed or because it
// was granted again since, and it acts again only once the owner grants it.
//
// It is called only for an event the identity's keys are known to have signed:
// by adoptBare's keep, which the engine calls once it has verified the
// signature, and by recordWhatAWitnessedEventRevokes, whose callers have
// verified the witnessed log.
func (s *CoreServer) recordWhatTheSealsRevoke(anchors []json.RawMessage) error {
	for _, a := range anchors {
		var seal struct {
			I string `json:"i"`
			S string `json:"s"`
			D string `json:"d"`
		}
		if json.Unmarshal(a, &seal) != nil || seal.I == "" || seal.D == "" || seal.S == "" || seal.S == "0" {
			continue
		}
		cred, err := s.DataStore.GetCredential(seal.I)
		if err != nil {
			return fmt.Errorf("the record of %s, which the key log anchors a later event of, could not be read: %w", seal.I, err)
		}
		if cred == nil {
			continue
		}
		if cred.Status != "revoked" {
			if err := s.DataStore.UpdateCredentialStatus(seal.I, "revoked"); err != nil {
				return fmt.Errorf("%s, which the key log anchors the revocation of, could not be recorded as revoked: %w", seal.I, err)
			}
			log.Printf("[grants] credential %s is revoked in the key log, and is now recorded as revoked here", seal.I)
		}
		// A machine still waiting for a grant is removed with it only where
		// the credential is a machine's grant and names that machine.
		waiting := ""
		if schemas.IsControllerGrantSchema(cred.SchemaSAID) {
			waiting = cred.HolderAID
		}
		if err := s.controllers().RevokeGrantedBy(seal.I, waiting); err != nil {
			return err
		}
	}
	return nil
}

// recordWhatAWitnessedEventRevokes is recordWhatTheSealsRevoke for one event of
// the witnessed log, raw as published, that is about to be added to the log
// kept here without what it anchors. Every way a witnessed event is added runs
// it first, because once the event is kept the log is level and nothing reads
// its seals again: a restore (adoptTheWitnessedLog), a log somebody else
// rotated (takeUpTheRecoveredLog), and a machine its owners list again
// (signAgainAt). Before the event is kept, so that stopping between the two
// leaves it still to add, and this is done again. It is not for an event the
// log already holds: what that one revoked was recorded when it was kept, and
// a machine it names may wait for a new grant since.
func (s *CoreServer) recordWhatAWitnessedEventRevokes(raw []byte) error {
	var ev struct {
		A []json.RawMessage `json:"a"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("the seals of a witnessed event could not be read: %w", err)
	}
	return s.recordWhatTheSealsRevoke(ev.A)
}

// verifiedAfter verifies beyond as the continuation of held, one key log of
// aid, and returns every event's published bytes in order.
func verifiedAfter(aid string, held []store.EventRecord, beyond []map[string]interface{}) ([][]byte, error) {
	in := drivers.ValidateKELInput{AID: aid}
	for _, ev := range held {
		raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		if err != nil {
			return nil, fmt.Errorf("the key log kept here holds an unreadable event at %d", ev.SequenceNumber)
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, ev.ControllerSignatures())
	}
	for _, rec := range beyond {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(rec["raw_bytes_b64"]))
		if err != nil {
			return nil, fmt.Errorf("the witnessed log holds an unreadable event")
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, drivers.RecordSignatures(rec))
	}
	res, err := drivers.ValidateKELFromBytes(in)
	if err != nil {
		return nil, err
	}
	if !res.KelVerified {
		return nil, fmt.Errorf("the witnessed log beyond the one kept here does not verify: %v", res.ValidationErrors)
	}
	return in.RawEvents, nil
}
