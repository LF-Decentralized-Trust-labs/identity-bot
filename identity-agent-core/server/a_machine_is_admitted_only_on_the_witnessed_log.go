package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/backoff"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
	"identity-agent-core/witness"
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
// everything the identity's witnesses hold of it. This Identity Agent reads
// what they hold beyond its own log, as a restore reads it, except that a
// witness holding nothing never counts (readTheWitnessedLogForAdmission): each
// one counted confirms what it states with a tip it signs over a nonce made for
// the question. Interactions beyond are
// verified after the log kept here and taken up the way an interaction signed
// on another device is (adoptBare): appended by the engine at the next place,
// as published and signed. Taking one up records every credential on record it anchors the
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
// The check is made on the first tick after a start where a machine is listed,
// or sooner for a machine that sends a request or an add-on that asks
// (addon.Host.KeyLogIsLevel), and again on
// every tick once the last check is levelRecheckAfter old: a disk only goes
// back while this Identity Agent is not running on it, but a second copy of
// it, started before a removal and left running, never starts again, and
// neither does a machine put back with its memory. A check that fails stops
// admission until one succeeds, unless too few witnesses answered it and those
// that did showed nothing beyond the log kept here or against it: that says
// nothing new, so the last good check goes on standing, and no longer than it
// would have (errTooFewWitnessesAnswered). A check older than levelStandsFor is made
// again before a machine is admitted, so a removal the witnesses hold reaches
// a copy left running within that time, however its ticks are held up. A
// request makes the check only once a machine has proved it signed it, never
// one nobody has proved. Every machine's request waits while the witnesses are
// read.

// levelRetryEvery is how long a failed read of the witnessed log stands before
// the witnesses are asked again. Where too few of them answer time after time,
// it doubles each time up to levelRetryAtMost, so that witnesses that are
// struggling are not asked more often than usual.
const (
	levelRetryEvery  = 30 * time.Second
	levelRetryAtMost = 5 * time.Minute
)

// levelStandsFor is how long a check that found the log kept here level stands
// before a machine is admitted only once it has been made again, and
// levelRecheckAfter how old it is when a tick makes it again.
var (
	levelStandsFor    = settingOf(10 * time.Minute)
	levelRecheckAfter = settingOf(5 * time.Minute)
)

// levelWithWitnesses is whether the key log kept here has been brought level
// with what its witnesses hold, and when it last was.
type levelWithWitnesses struct {
	// Mutex guards the fields below, and is never held while the witnesses
	// are read, so a machine is admitted on a check that stands while
	// another is made.
	sync.Mutex
	// checking is held while a check is made, so that one is made at a time.
	checking sync.Mutex
	// at is when the key log kept here was last found level, by the running
	// clock and the wall clock both (stands); zero where none has been made since
	// this Identity Agent started, or one has failed since that ended it. A
	// check that fails never moves it on.
	at    time.Time
	tried time.Time
	err   error
	// unanswered is how many checks in a row, up to the last, too few
	// witnesses answered.
	unanswered int
	// found is whether it has been found level since this Identity Agent
	// started, for a reader that does not hold the lock.
	found atomic.Bool
}

// pause is how long the last check, where it failed, stands before the
// witnesses are asked again. The caller holds the lock.
func (l *levelWithWitnesses) pause() time.Duration {
	return backoff.Wait(levelRetryEvery, levelRetryAtMost, max(l.unanswered-1, 0))
}

// aTickWaits is whether the last check failed too short a time ago for a tick
// to ask the witnesses again. A tick comes a little early or late, so it is let
// ask a tenth of the pause sooner: at the longest pause, every tick asks.
func (l *levelWithWitnesses) aTickWaits() bool {
	l.Lock()
	defer l.Unlock()
	return l.err != nil && stands(l.tried, witnessNow(), l.pause()*9/10)
}

// stands reports whether a check made at was made within d of now, by the
// running clock and by the wall clock both: the running clock may stop while
// the machine sleeps, and the time it slept counts. A clock that reads earlier
// than the check is not believed. A wall clock that is set, forward or back,
// so causes at most one more read, which is timed by the clock as it then is.
func stands(at, now time.Time, d time.Duration) bool {
	if at.IsZero() {
		return false
	}
	// Without its reading of the running clock, a time is compared by the wall clock.
	age, wall := now.Sub(at), now.Round(0).Sub(at.Round(0))
	return age >= 0 && age < d && wall >= 0 && wall < d
}

// errBehindAnEstablishmentEvent is a key log kept here that ends before an
// establishment event its witnesses hold.
var errBehindAnEstablishmentEvent = fmt.Errorf("this identity's witnesses hold a change of its keys that the key log " +
	"kept here does not, so no machine is admitted here until this Identity Agent holds it. " +
	"If this machine still runs the identity, restore it from a backup")

// theLogKeptHereIsLevel answers why the key log kept here is not known to be
// level with what its witnesses hold, or nil where a check within
// levelStandsFor found it level. Where none did, it brings it level now. A
// failure is tried again after a pause (levelRetryEvery).
func (s *CoreServer) theLogKeptHereIsLevel() error {
	if ok, err := s.aCheckStands(); ok {
		return err
	}
	s.level.checking.Lock()
	defer s.level.checking.Unlock()
	// A check made while this waited answers for it.
	if ok, err := s.aCheckStands(); ok {
		return err
	}
	return s.checkTheLogIsLevel()
}

// aCheckStands is whether a check already answers a machine's request now:
// one that found the log level within levelStandsFor (nil), or one that failed
// so short a time ago that the witnesses are not asked again yet (its error).
func (s *CoreServer) aCheckStands() (bool, error) {
	s.level.Lock()
	defer s.level.Unlock()
	now := witnessNow()
	if stands(s.level.at, now, levelStandsFor.get()) {
		return true, nil
	}
	if s.level.err != nil && stands(s.level.tried, now, s.level.pause()) {
		return true, s.level.err
	}
	return false, nil
}

// keepTheLogLevel is the tick's check: where the key log kept here was found
// level, it is checked again once that is levelRecheckAfter old, so that what
// the witnesses hold beyond it is taken up while machines go on being admitted
// on the check that still stands.
// Where it has not been found level, or the last check failed, it is checked if
// a machine is listed, so that a removal the witnesses hold is learned though
// no machine asks. With none listed there is none to remove, and the witnesses
// are not asked.
func (s *CoreServer) keepTheLogLevel() {
	s.level.checking.Lock()
	defer s.level.checking.Unlock()
	if s.level.aTickWaits() {
		return
	}
	s.level.Lock()
	now := witnessNow()
	level := !s.level.at.IsZero()
	due := !stands(s.level.at, now, levelRecheckAfter.get()) &&
		(level || !stands(s.level.tried, now, levelRetryEvery))
	s.level.Unlock()
	if due && (level || s.aMachineIsListed()) {
		_ = s.checkTheLogIsLevel()
	}
}

// aMachineIsListed is whether the file of machines lists any, or cannot be read.
func (s *CoreServer) aMachineIsListed() bool {
	all, err := s.controllers().All()
	return err != nil || len(all) > 0
}

// checkTheLogIsLevel brings the key log kept here level with what its
// witnesses hold and records the answer. The caller holds s.level.checking,
// and not s.level, which is taken only to record the answer.
func (s *CoreServer) checkTheLogIsLevel() error {
	now := witnessNow()
	err := s.takeInWhatTheWitnessesHoldBeyond()
	s.level.Lock()
	defer s.level.Unlock()
	var tooFew *errTooFewWitnessesAnswered
	if errors.As(err, &tooFew) {
		s.level.unanswered++
	} else {
		s.level.unanswered = 0
	}
	switch {
	case err == nil:
		s.level.at = now
		s.level.found.Store(true)
	case tooFew != nil && stands(s.level.at, witnessNow(), levelStandsFor.get()):
		log.Printf("[witness] what the witnesses hold could not be read now; machines are admitted on the last check until it is %s old: %v",
			levelStandsFor.get(), err)
	default:
		log.Printf("[witness] the key log kept here is not known to hold what its witnesses hold, so no machine is admitted: %v", err)
		s.level.at = time.Time{}
	}
	s.level.tried, s.level.err = now, err
	return err
}

// errTooFewWitnessesAnswered is a read of the witnessed log that too few
// witnesses answered, where none that did showed anything beyond the log kept
// here or against it (showsMoreOrOther). It says nothing that was not known
// before, so it is the one failure that does not end a check that still stands.
type errTooFewWitnessesAnswered struct{ why error }

func (e *errTooFewWitnessesAnswered) Error() string { return e.why.Error() }
func (e *errTooFewWitnessesAnswered) Unwrap() error { return e.why }

// showsMoreOrOther is whether a witness's answer shows an event of aid's key log
// that kept, the log kept here, does not hold at its place: in the notice the
// witness signed, though it did not confirm it now, or in the copy it served,
// where that verifies.
func showsMoreOrOther(aid string, kept []map[string]interface{}, c witness.WitnessCopy) bool {
	if !witness.ServesWhatItStates(c.State, kept) {
		return true
	}
	copied, _ := verifiedCopy(aid, c.Log)
	return len(copied) > len(kept) || firstDifference(kept, copied) >= 0
}

// takeInWhatTheWitnessesHoldBeyond reads what the identity's witnesses hold
// beyond the key log kept here and takes the interactions up, each verified
// after the log kept here.
func (s *CoreServer) takeInWhatTheWitnessesHoldBeyond() error {
	if s.DataStore == nil {
		return nil
	}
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
		read = s.witnessedBeyondForAdmission
	}
	beyond, err := read(identity.AID, held)
	if err != nil {
		return fmt.Errorf("what this identity's witnesses hold of its key log could not be read, or does not "+
			"agree with the key log kept here, so no machine is admitted until it does: %w", tooFewWitnessesToTakeUpFrom(err))
	}
	if len(beyond) == 0 {
		return s.recordWhatTheKeptLogRevokes(identity.AID)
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
	// Where the identity's key is on another device, what that device signed
	// is taken up first the way it always is, so a request that waited here
	// for one of those events is settled by it. Only now, and not where the
	// witnesses hold nothing more: a pass may be taking up what the device
	// signed already, and a machine must not wait for it without need.
	if _, err := s.adoptWhatTheDeviceSigned(nil); err != nil {
		return err
	}
	if err := s.takeUpTheInteractions(identity.AID, beyond, raws[len(held):]); err != nil {
		return err
	}
	log.Printf("[witness] %s's witnesses held %d interaction(s) beyond the key log kept here; they were taken up, "+
		"and what they revoke is revoked here", identity.AID, len(beyond))
	return s.recordWhatTheKeptLogRevokes(identity.AID)
}

// takeUpTheInteractions takes up beyond, verified interactions whose published
// bytes are raws, passing over any the log kept here holds by now.
func (s *CoreServer) takeUpTheInteractions(aid string, beyond []map[string]interface{}, raws [][]byte) error {
	// Held only now, so that nothing waits for it while the witnesses are read.
	// What was added to the log here meanwhile is passed over below.
	adoptMu.Lock()
	defer adoptMu.Unlock()
	for i, rec := range beyond {
		ev := eventOf(rec)
		if s.alreadyKept(store.EventRecord{AID: aid, SequenceNumber: ev.sn(), EventJSON: ev.raw}) {
			continue
		}
		sigs := drivers.RecordSignatures(rec)
		if len(sigs) == 0 {
			return fmt.Errorf("the witnessed event %d carries no signature", ev.sn())
		}
		if err := s.adoptBare(aid, raws[i], sigs[0]); err != nil {
			return fmt.Errorf("take up the witnessed event %d: %w", ev.sn(), err)
		}
	}
	return nil
}

// recordWhatTheKeptLogRevokes goes over the log kept here once it is level,
// and records as revoked every credential aid issued that it anchors a later
// event of: an event may have been kept without that being recorded, by a
// version that did not record it. A machine whose row names a credential so
// recorded is refused from then on, and told that it was withdrawn
// (theGrantDoesNotStand), so its row is left as it is. Where it anchors a later
// event of a credential there is no record of, every machine paired before
// machines were given grants is removed (removePairedBeforeGrantsWhereNotKnown),
// since that credential may be the grant of any of them, given and taken away
// by a copy of this data running elsewhere or before this version. A machine
// whose grant waits for the device that holds the key is not.
func (s *CoreServer) recordWhatTheKeptLogRevokes(aid string) error {
	// Whatever it removes, its streams end with it.
	defer s.EventHub.AskAgain()
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return fmt.Errorf("the key log kept here could not be read: %w", err)
	}
	for _, ev := range events {
		for _, seal := range store.LaterEventsAnchored(eventOf(map[string]interface{}{"raw_bytes_b64": ev.RawBytesB64}).A) {
			cred, err := s.recordRevoked(aid, seal)
			if err != nil {
				return err
			}
			if cred == nil {
				if err := s.removePairedBeforeGrantsWhereNotKnown(seal); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// recordRevoked records the credential said as revoked and returns it, or nil
// where it is not one aid issued that is on record: a seal in aid's log that
// names somebody else's says nothing about it.
func (s *CoreServer) recordRevoked(aid, said string) (*store.CredentialRecord, error) {
	cred, err := s.DataStore.GetCredential(said)
	if err != nil {
		return nil, fmt.Errorf("the record of %s, which the key log anchors a later event of, could not be read: %w", said, err)
	}
	if cred == nil || cred.IssuerAID != aid {
		return nil, nil
	}
	if cred.Status != "revoked" {
		err := s.DataStore.UpdateCredentialStatus(said, "revoked")
		if errors.Is(err, store.ErrCredentialNotIssuedHere) {
			return nil, nil // a record that came in from outside, not of what aid issued
		}
		if err != nil {
			return nil, fmt.Errorf("%s, which the key log anchors the revocation of, could not be recorded as revoked: %w", said, err)
		}
		log.Printf("[grants] credential %s is revoked in the key log, and is now recorded as revoked here", said)
	}
	return cred, nil
}

// recordWhatTheSealsRevoke records as revoked every credential on record
// aid issued that one of anchors, the seals of an event of aid's key log,
// anchors a later event of than its issuance. A credential's transaction
// log holds its issuance at 0 and nothing after it but its revocation, so a
// seal naming the credential at any later place anchors that it was revoked,
// whether or not the revocation itself is kept here. A machine whose grant
// the credential is, is removed from the file of machines, and so is the
// machine the credential names where its row still waits for a grant: its
// grant is revoked, whether because the machine was removed or because it
// was granted again since, and it acts again only once the owner grants it.
//
// It is called only for an event aid's keys are known to have signed: by
// adoptBare's keep, which the engine calls once it has verified the signature,
// and through recordWhatAnEventRevokes, which says who verified it.
func (s *CoreServer) recordWhatTheSealsRevoke(aid string, anchors []json.RawMessage) error {
	for _, said := range store.LaterEventsAnchored(anchors) {
		// Whatever it removes, its streams end with it.
		defer s.EventHub.AskAgain()
		cred, err := s.recordRevoked(aid, said)
		if err != nil {
			return err
		}
		if cred == nil {
			if err := s.removeWhereTheRevokedGrantIsNotKnown(said); err != nil {
				return err
			}
			continue
		}
		// A machine still waiting for a grant is removed with it only where
		// the credential is a machine's grant and names that machine.
		waiting := ""
		if schemas.IsControllerGrantSchema(cred.SchemaSAID) {
			waiting = cred.HolderAID
		}
		if err := s.controllers().RevokeGrantedBy(said, waiting); err != nil {
			return err
		}
	}
	return nil
}

// removeWhereTheRevokedGrantIsNotKnown removes every machine whose row names
// no grant, where the log being added revokes said and there is no record of
// it. said may be the grant of any of them, given and taken away since the
// data here was kept, and nothing here says which. Their owner grants the
// others again. A machine listed since the start is not spared: only the clock
// would tell it from an earlier copy's, and whoever holds the disk may hold
// the clock.
//
// Once the log kept here has been found level since this Identity Agent
// started, a machine whose grant waits for the device that holds the key is
// spared: the owner's device revokes credentials of its own, which have no
// record here, and a machine waiting for its grant must not be removed by
// each of them. A machine paired before machines were given grants is not
// spared then either: a copy of this data running elsewhere may have granted
// it and removed it, and it is removed once and granted again by its owner.
func (s *CoreServer) removeWhereTheRevokedGrantIsNotKnown(said string) error {
	if s.level.found.Load() {
		return s.removePairedBeforeGrantsWhereNotKnown(said)
	}
	unknown, err := s.noRecordOf(said)
	if err != nil || !unknown {
		return err
	}
	return s.controllers().RevokeUngranted()
}

// removePairedBeforeGrantsWhereNotKnown removes every machine paired before
// machines were given grants, where aid's log revokes said and there is no
// record of it (removeWhereTheRevokedGrantIsNotKnown).
func (s *CoreServer) removePairedBeforeGrantsWhereNotKnown(said string) error {
	unknown, err := s.noRecordOf(said)
	if err != nil || !unknown {
		return err
	}
	return s.controllers().RevokePairedBeforeGrants()
}

// noRecordOf is whether said, which aid's log anchors a later event of, is
// neither a credential on record here nor a verified contact: a verified
// contact it names is a delegate, not a credential.
func (s *CoreServer) noRecordOf(said string) (bool, error) {
	if cred, err := s.DataStore.GetCredential(said); err != nil || (cred != nil && store.CredentialIsKnown(*cred)) {
		return false, err
	}
	if contact, err := s.DataStore.GetContact(said); err != nil || (contact != nil && contact.Verified) {
		return false, err
	}
	return true, nil
}

// recordWhatAnEventRevokes is recordWhatTheSealsRevoke for one event of aid's
// log, raw as published, signed outside this core and about to be added to the
// log kept here without what it anchors. It runs before the event is kept: what
// goes over the log afterwards (recordWhatTheKeptLogRevokes) removes no machine
// and passes over a credential it has no record of. Stopping between the two
// leaves the event still to add, and this is done again. It is not for an event
// the log already holds: what that one revoked was recorded when it was kept,
// and a machine it names may wait for a new grant since.
//
// Who calls it, and what verified the event first:
//
//   - keepCommittedEvent, for every event committed (the commit route, an
//     owners' rotation, a log somebody else rotated): the engine;
//   - a restore (adoptTheWitnessedLog) and a machine its owners list again
//     (signAgainAt): the reading of the witnessed log, for all the events
//     before the first is kept;
//   - handleStoreEvent, which keeps what the owner hands it as it is: nothing
//     but that the owner asks.
func (s *CoreServer) recordWhatAnEventRevokes(aid string, raw []byte) error {
	var ev struct {
		A []json.RawMessage `json:"a"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("the seals of an event of %s could not be read: %w", aid, err)
	}
	return s.recordWhatTheSealsRevoke(aid, ev.A)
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
	// key log not taken in: this agent's own log, as its witnesses hold it further on.
	res, err := drivers.ValidateKELFromBytes(in)
	if err != nil {
		return nil, err
	}
	if !res.KelVerified {
		return nil, fmt.Errorf("the witnessed log beyond the one kept here does not verify: %v", res.ValidationErrors)
	}
	return in.RawEvents, nil
}
