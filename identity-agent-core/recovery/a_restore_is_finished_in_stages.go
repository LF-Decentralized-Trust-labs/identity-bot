package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// The stages an activation passes, written to the session as each is reached so
// that an activation stopped part way resumes from where it was and never
// imports the archive again over an identity already restored.
const (
	// StageWritten: the archive is restored.
	StageWritten = "written"
	// StageRotated: the recovery rotation is made, or, where the app that
	// signs for the identity holds its key, not made here.
	StageRotated = "rotated"
)

// ErrKeyHeldElsewhere is what a RotateRestored answers where the restored
// identity's signing key is not held by this Identity Agent but by the app or
// device that signs for it.
var ErrKeyHeldElsewhere = errors.New("this identity's signing key is held by the app that signs for it, not here")

// ErrActivationInProgress refuses a second activation of a session while one
// runs.
var ErrActivationInProgress = errors.New("this recovery is being activated now; ask again when that finishes")

// Duplicity is two different validly signed events of the identity at one
// place, or an establishment event whose keys the restored seed does not
// derive: somebody other than this identity's holder holds, or held, its keys.
type Duplicity struct {
	// At is the place, and Held and Rival the two events there, as their
	// published bytes (Held is empty where the second kind is meant).
	At    int    `json:"at"`
	Held  string `json:"held_event,omitempty"`
	Rival string `json:"rival_event"`
	Why   string `json:"why"`
}

// ErrDuplicitousHistory refuses a restore on duplicity in the identity's log.
type ErrDuplicitousHistory struct{ Duplicity }

func (e *ErrDuplicitousHistory) Error() string {
	return fmt.Sprintf("this identity's key log is duplicitous at %d, so it is not restored: %s", e.At, e.Why)
}

// ErrOwnershipChangedSinceBackup refuses a restore whose witnessed history,
// after the backup, holds an establishment event naming owners: ownership
// changed after the backup was made, and the restored machine would obey the
// owner the backup names. A newer backup is what restores it.
type ErrOwnershipChangedSinceBackup struct {
	At     int    `json:"at"`
	Digest string `json:"digest"`
}

func (e *ErrOwnershipChangedSinceBackup) Error() string {
	return fmt.Sprintf("this identity's ownership changed after this backup was made: its key log names "+
		"owners again at %d (%s). Restored, this machine would obey the owner the backup names. "+
		"Restore a backup made after that event", e.At, e.Digest)
}

// ErrKeysMovedSinceBackup refuses a restore whose identity's witnessed log,
// after the backup was made, moves the identity's keys from the ones the
// backup's seed makes to other keys: a rotation, signed by the seed's next
// key, that names keys the seed does not make beside the seed's, followed by
// an establishment event that names none of the seed's. This machine cannot
// hold those keys. Who holds them is not checked.
type ErrKeysMovedSinceBackup struct {
	At int `json:"at"`
}

func (e *ErrKeysMovedSinceBackup) Error() string {
	return fmt.Sprintf("the witnessed log moves this identity's keys from the ones this backup's seed makes "+
		"to other keys at event %d, after this backup was made; this machine cannot hold them, and does not "+
		"check who does", e.At)
}

// ErrRestoreCannotFinish refuses for good a restore whose identity's
// witnesses cannot be found in enough number ever to answer. It is final, not
// a wait: the person abandons the restore (Service.Abandon).
type ErrRestoreCannotFinish struct{ WaitingForWitnesses }

func (e *ErrRestoreCannotFinish) Error() string {
	return "this recovery cannot finish on this Identity Agent: " + e.Reason
}

// WaitingForWitnesses is what an activation waits on, with what a screen
// needs to say it.
type WaitingForWitnesses struct {
	// For is "history" before anything is written (enough witnesses must
	// answer to show the identity's current history) or "receipts" after the
	// rotation (its witnesses must hold it with receipts).
	For    string `json:"for"`
	Reason string `json:"reason"`
	// Named is how many witnesses the log names, Answered how many answered
	// holding the identity's log, and Needed how many must.
	Named    int `json:"named"`
	Answered int `json:"answered"`
	Needed   int `json:"needed"`
	// Unlocated are the witnesses no address is known for, and Unreached
	// those found and not reached.
	Unlocated []string `json:"unlocated,omitempty"`
	Unreached []string `json:"unreached,omitempty"`
	// AnotherHistory is that a witness shows, validly signed, another history
	// of the identity than the one held here: no receipts come while it does.
	AnotherHistory bool `json:"another_history,omitempty"`
}

// ErrAnotherHistoryIsHeld is what RotationReceipted answers where a witness
// shows another history of the identity than the one held here.
type ErrAnotherHistoryIsHeld struct{ Why string }

func (e *ErrAnotherHistoryIsHeld) Error() string {
	return "a witness holds another history than the restored one: " + e.Why
}

// ErrWaitingForWitnesses is an activation that cannot go on until the
// identity's witnesses answer, or hold its rotation with receipts. Nothing is
// lost by it: activating again goes on from where this one stopped.
type ErrWaitingForWitnesses struct{ WaitingForWitnesses }

func (e *ErrWaitingForWitnesses) Error() string {
	return "this recovery is waiting for the identity's witnesses: " + e.Reason
}

// BeyondBackup is what the identity's witnessed log held beyond the backup's,
// installed as its key history: the data is from the backup's date, the key
// history is current.
type BeyondBackup struct {
	Events        int `json:"events"`
	Establishment int `json:"establishment"`
	Interactions  int `json:"interactions"`
	// WitnessedTip is the place of the witnessed log's newest event.
	WitnessedTip int `json:"witnessed_tip"`
	// Last is the digest of that event, by which a restore tells it from one
	// written on this device at the same place. It is answered to nobody.
	Last string `json:"-"`
	// NotOnThisDevice are the anchors of those events that no restored record
	// matches: things made after the backup that are not on this device, such
	// as a credential issued since, which this machine cannot revoke.
	NotOnThisDevice []AdoptedAnchor `json:"not_on_this_device,omitempty"`
}

// AdoptedAnchor is one anchor of an event installed from the witnesses.
type AdoptedAnchor struct {
	// SN and Event are the place and digest of the event that carries it.
	SN    int    `json:"sn"`
	Event string `json:"event"`
	// Kind is "event seal" (a seal naming another event, such as a
	// credential's), "messaging keys", or "data".
	Kind string `json:"kind"`
	// Names is what an event seal names: its identifier and digest.
	Names string `json:"names,omitempty"`
}

// WitnessCheck is what a restore gives CheckWitnessedLog before anything is
// written.
type WitnessCheck struct {
	AID      string
	Archived []store.EventRecord
	Identity *store.IdentityState
	// Seeds are the archive's root seed and the words' seed: those an
	// identity's own keys may derive from.
	Seeds [][]byte
}

// RotateWith is what a recovery rotation is made with beyond the identity:
// the session it finishes, whose owner's approval names the owner's part
// where the identity's owners name its keys.
type RotateWith struct {
	SessionID string
	// Held is what an earlier pass of this restore held for the owners, so
	// a pass after it names the same ceremony rather than a second one.
	Held *AwaitingOwners
}

// AwaitingOwners is a recovery rotation this machine made and signed, held
// until the owners the identity names sign it: its bytes and digest. Where
// the owners must act together, it is instead the owners' ceremony the
// rotation is made by: the ceremony the approving owner opens, the
// establishment event it follows and the machine's new key it names, before
// any rotation is made. Public values only.
type AwaitingOwners struct {
	EventB64   string `json:"event_b64,omitempty"`
	SAID       string `json:"d,omitempty"`
	Ceremony   string `json:"ceremony,omitempty"`
	From       string `json:"from,omitempty"`
	MachineKey string `json:"machine_key,omitempty"`
}

// ErrTheOwnersMustSign refuses a restore whose recovery rotation the owners
// the identity names cannot sign as approved: an approval that names no key
// the approving owner committed to ("owner_key_not_committed"), or an
// approver who is not an owner the identity names ("other_owners_must_sign").
// Refused before anything is written.
type ErrTheOwnersMustSign struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

func (e *ErrTheOwnersMustSign) Error() string {
	return "the owners this identity names must sign its recovery rotation: " + e.Reason
}

// ErrAwaitingOwners is a recovery rotation held for the owners' signatures.
// The restore waits; it carries on once they have signed (Resume).
type ErrAwaitingOwners struct{ AwaitingOwners }

func (e *ErrAwaitingOwners) Error() string {
	return "the recovery rotation is made and signed by this machine, and waits for the identity's owners to sign it"
}

// recordWaiting writes why an activation waits or was refused on the session,
// so a client reading the session is told.
func (s *Service) recordWaiting(rec *sessionRecord, err error) {
	var waiting *ErrWaitingForWitnesses
	var dup *ErrDuplicitousHistory
	var owners *ErrAwaitingOwners
	switch {
	case errors.As(err, &owners):
		s.mu.Lock()
		held := owners.AwaitingOwners
		rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = err.Error(), nil, nil
		rec.Session.AwaitingOwners = &held
		s.mu.Unlock()
	case errors.As(err, &waiting):
		s.mu.Lock()
		rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = err.Error(), &waiting.WaitingForWitnesses, nil
		s.mu.Unlock()
	case errors.As(err, &dup):
		s.mu.Lock()
		rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = err.Error(), nil, &dup.Duplicity
		s.mu.Unlock()
	case isARefusal(err):
		s.mu.Lock()
		rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = err.Error(), nil, nil
		s.mu.Unlock()
	default:
		return
	}
	_ = s.writeSession(rec)
}

// finishActivation carries an activation on from the stage its session has
// reached: the recovery rotation after the import, then the witnesses'
// receipts of it. Each stage is written down before the next begins.
func (s *Service) finishActivation(sessionID string, rec *sessionRecord) (*Session, error) {
	s.mu.Lock()
	sess := rec.Session
	s.mu.Unlock()
	aid := sess.IdentityAID

	// A restore by approval past its import is carried on only while this
	// machine still holds what it imported: one whose put-back began, by
	// hand or by a stop part-way through, is not finished from what is left.
	// Nor is one by the words whose identity another recovery's put-back took.
	if s.Store != nil {
		held, err := s.Store.GetIdentity()
		switch gone := err != nil || held == nil || held.AID != aid; {
		case gone && sess.ApprovedTip != "":
			return nil, ErrIdentityNotHeld
		case err != nil:
			return nil, &ErrRestoreCanBeRetried{Err: err}
		case gone:
			return nil, fmt.Errorf("%w: cancel this recovery, and start it again from the backup", ErrIdentityNotHeld)
		}
	}
	if err := s.recordWhatAnEarlierVersionLeft(rec); err != nil {
		return nil, &ErrRestoreCanBeRetried{Err: err}
	}

	if sess.Stage == StageWritten {
		if s.AdoptWitnessedLog != nil {
			// What it takes from the witnesses is this restore's own only
			// where the log ended as this restore left it. That it is taken is
			// written down first, and the tip at once: after a stop nobody can
			// tell whose the events beyond it are (whatTheRestoreWrote.Taking).
			before, err := s.tipOf(aid)
			if err != nil {
				return nil, &ErrRestoreCanBeRetried{Err: err}
			}
			s.mu.Lock()
			asItLeftIt := rec.Wrote != nil && rec.Wrote.Tip == before
			if asItLeftIt {
				rec.Wrote = &whatTheRestoreWrote{Seed: rec.Wrote.Seed, Tip: rec.Wrote.Tip, Taking: true}
			}
			s.mu.Unlock()
			if asItLeftIt {
				if err := s.writeSession(rec); err != nil {
					return nil, &ErrRestoreCanBeRetried{Err: err}
				}
			}
			beyond, err := s.AdoptWitnessedLog(aid)
			if asItLeftIt && s.noteWhatWasTaken(rec, aid, beyond, err) {
				if werr := s.writeSession(rec); werr != nil && err == nil {
					err = werr
				}
			}
			if err != nil {
				err = s.waitsWhereItMayNotBeAbandoned(rec, err)
				s.recordWaiting(rec, err)
				return nil, passOrRetry(err)
			}
			if beyond != nil && beyond.Events > 0 {
				s.mu.Lock()
				rec.Session.WitnessedBeyondBackup = beyond
				s.mu.Unlock()
			}
		}
		if err := s.rotateTheRestoredIdentity(sessionID, rec, aid); err != nil {
			return nil, err
		}
		s.mu.Lock()
		rec.Session.Stage = StageRotated
		s.mu.Unlock()
		if err := s.writeSession(rec); err != nil {
			return nil, &ErrRestoreCanBeRetried{Err: fmt.Errorf(
				"the rotation was made and that could not be recorded: %w", err)}
		}
	}

	s.mu.Lock()
	rotated, approved := rec.Session.RotationDone, rec.Session.ApprovedTip != ""
	s.mu.Unlock()
	if approved && !rotated {
		return nil, ErrKeyNotHeldHere
	}
	if rotated && s.RotationReceipted != nil {
		held, why, err := s.RotationReceipted(aid)
		if err == nil && !held {
			err = &ErrWaitingForWitnesses{WaitingForWitnesses{For: "receipts", Reason: why}}
		}
		if err != nil {
			var waiting *ErrWaitingForWitnesses
			if !errors.As(err, &waiting) {
				var another *ErrAnotherHistoryIsHeld
				err = &ErrWaitingForWitnesses{WaitingForWitnesses{For: "receipts", Reason: err.Error(),
					AnotherHistory: errors.As(err, &another)}}
			}
			s.recordWaiting(rec, err)
			return nil, err
		}
	}

	// Before a seed is asked for: a finish that stopped with none in use yet, the one
	// that was set aside, goes on from the copy.
	stays, err := s.whatStaysAtAFinish(sessionID)
	if err != nil {
		return nil, &ErrRestoreCanBeRetried{Err: err}
	}

	// Asked once the witnesses hold the rotation, which this device could
	// still send them without its seed.
	if rotated && sess.ApprovedTip == "" && s.DataDir != "" && !secureenclave.ARootSeedIsStored(s.DataDir) {
		return nil, ErrRootSeedNotHeld
	}

	// The owners' way back into an encrypted volume, given last: a restore
	// that does not finish has added nothing to the volume, so abandoning it
	// has nothing there to take away. Adding one is idempotent.
	if s.GiveTheOwnersTheVolume != nil {
		cfg, err := backup.NewConfigStore(s.DataDir).LoadConfig()
		if s.BackupService != nil && s.BackupService.ConfigStore != nil {
			cfg, err = s.BackupService.ConfigStore.LoadConfig()
		}
		if err == nil && len(cfg.SealToPublicKeysB64) > 0 {
			if err := s.GiveTheOwnersTheVolume(cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64); err != nil {
				return nil, &ErrRestoreCanBeRetried{Err: fmt.Errorf(
					"the owners could not be given a way back into this machine's encrypted volume: %w", err)}
			}
		}
	}

	// Before this session goes, so one stopped here ends the others when it is
	// carried on.
	s.endEveryOther(sessionID, stays)
	s.mu.Lock()
	rec.Session.State = SessionActivated
	rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = "", nil, nil
	done := rec.Session
	rec.Archive = nil
	delete(s.sessions, sessionID)
	s.mu.Unlock()
	s.Rotation.Forget(sessionID)
	s.forgetSession(sessionID)
	// The restore is live. What the act that replaced a machine's own seed
	// set aside is given up now, and not before: until here the restore could
	// still have been put back.
	if s.TheRestoreIsLive != nil {
		s.TheRestoreIsLive(sessionID)
	}
	// What the import replaced was kept only so an unfinished restore could
	// be abandoned. A finished one has no use for it, and on a restore in
	// place it is a whole copy of the identity it replaced.
	if err := s.forgetWhatWasKept(sessionID, stays[sessionID]...); err != nil {
		log.Printf("[recovery] could not remove what session %s kept before its import: %v", sessionID, err)
	}
	return &done, nil
}

// isARefusal is a refusal a restore answers with as it is: the ownership
// changed, or it cannot finish here.
func isARefusal(err error) bool {
	var owned *ErrOwnershipChangedSinceBackup
	var cannot *ErrRestoreCannotFinish
	var moved *ErrLogNotAsApproved
	var keysMoved *ErrKeysMovedSinceBackup
	var owners *ErrTheOwnersMustSign
	return errors.As(err, &owned) || errors.As(err, &cannot) || errors.As(err, &moved) || errors.As(err, &keysMoved) ||
		errors.As(err, &owners) ||
		errors.Is(err, ErrKeyNotHeldHere) || errors.Is(err, ErrIdentityNotHeld)
}

// ErrRootSeedNotHeld refuses to finish a recovery by the words on a device that
// holds the identity it imported and not that identity's root seed. Its
// rotation is made, so another recovery may begin, and that one's end ends this.
var ErrRootSeedNotHeld = errors.New("this device does not hold the root seed this recovery restored, " +
	"so it is not finished: start a new recovery from the same backup")

// ErrIdentityNotHeld refuses to carry on a restore by approval past its
// import on a machine that no longer holds the identity it imported.
var ErrIdentityNotHeld = errors.New("this machine no longer holds the identity this restore imported")

// ErrKeyNotHeldHere refuses a restore by an owner's approval whose identity's
// key in force is not one this machine derives: the rotation it must make
// cannot be made.
var ErrKeyNotHeldHere = errors.New("this machine does not hold the restored identity's key, so it cannot make the rotation a restore by approval makes")

// ErrLogNotAsApproved is a restore by an owner's approval whose identity's
// log, at the rotation, does not end where the owner approved: something
// still acts as the identity.
type ErrLogNotAsApproved struct{ Approved, Tip string }

func (e *ErrLogNotAsApproved) Error() string {
	return fmt.Sprintf("the identity's log ends at %s, and its owner approved a restore from %s", e.Tip, e.Approved)
}

// passOrRetry passes a wait or a refusal on as it is, and makes anything else
// an error the session stays open through.
func passOrRetry(err error) error {
	var waiting *ErrWaitingForWitnesses
	var dup *ErrDuplicitousHistory
	if errors.As(err, &waiting) || errors.As(err, &dup) || isARefusal(err) {
		return err
	}
	return &ErrRestoreCanBeRetried{Err: err}
}

// waitsWhereItMayNotBeAbandoned is err, or, in place of a refusal that says to
// abandon the restore where Abandon would refuse, what is open instead: to
// cancel it, or to wait. A restore an owner approved is ended by its exchange.
func (s *Service) waitsWhereItMayNotBeAbandoned(rec *sessionRecord, err error) error {
	s.mu.Lock()
	sess := rec.Session
	s.mu.Unlock()
	var cannot *ErrRestoreCannotFinish
	if sess.ApprovedTip != "" || !errors.As(err, &cannot) {
		return err
	}
	_, why := s.whatAnAbandonPutsBack(rec, sess)
	if why == nil {
		return err
	}
	made, readErr := s.theRecoveryRotationIsMade(sess)
	if readErr != nil {
		return readErr
	}
	wait := cannot.WaitingForWitnesses
	const tooFew = "too few of the witnesses this identity names can be found from here to read its key log"
	switch {
	case s.mayNotBeEndedAsItIs(rec) == nil:
		wait.Reason = tooFew + ". Cancel it to end it and keep what this device holds"
		return &ErrRestoreCannotFinish{WaitingForWitnesses: wait}
	case made:
		wait.Reason = "its recovery rotation is made, and " + tooFew + "; it goes on once they can be found"
	case !sess.FreshMachine:
		wait.Reason = tooFew + ", and this device held an identity when this recovery began, so nothing is taken away. " +
			"It goes on once they can be found; until then this device holds the identity as it is"
	default:
		wait.Reason = tooFew + ", and what this device holds is not shown to be this recovery's alone, so nothing is " +
			"taken away. It goes on once they can be found. If they never can be from here, recover from the " +
			"backup on a device that can find them"
	}
	return &ErrWaitingForWitnesses{WaitingForWitnesses: wait}
}

// rotationMadeFrom is the restore's own rotation where the identity's key log
// already holds it: a rotation whose prior event is the tip the rotation was
// to be made from (Session.RotateFrom), found by the event itself. A log that
// cannot be read is an error, never a log without it.
func (s *Service) rotationMadeFrom(aid, from string) (*RotationResult, error) {
	if s.Store == nil || from == "" {
		return nil, nil
	}
	events, err := s.Store.GetEvents(aid)
	if err != nil {
		return nil, fmt.Errorf("whether this restore's recovery rotation is made cannot be read: %w", err)
	}
	for _, ev := range events {
		var body struct {
			T string `json:"t"`
			P string `json:"p"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) == nil && body.T == "rot" && body.P == from {
			return &RotationResult{AID: aid, NewPublicKey: ev.PublicKey, SequenceNumber: ev.SequenceNumber,
				RotatedAt: ev.Timestamp}, nil
		}
	}
	return nil, nil
}

// tipOf is the digest of the newest event of aid's stored log, "" where it
// holds none.
func (s *Service) tipOf(aid string) (string, error) {
	if s.Store == nil {
		return "", nil
	}
	events, err := s.Store.GetEvents(aid)
	if err != nil {
		return "", fmt.Errorf("the restored key log cannot be read: %w", err)
	}
	if len(events) == 0 {
		return "", nil
	}
	return digestOf(events[len(events)-1]), nil
}

// rotateTheRestoredIdentity makes the recovery rotation of the identity just
// restored, where this Identity Agent holds its key.
//
// The rotation is made here because nothing else can make it. Before the
// restore there is no identity on this machine for a rotation to extend, and
// for a machine with owners the key derives from the machine's own seed,
// which only the archive held: no owner's device can sign it. It is made as
// every rotation of a key held here is (ADR-061), from the log the witnesses
// were shown to hold no further than the archive (CheckWitnessedLog).
//
// Where the key is held by the app that signs for the identity, the core
// cannot sign, and that app makes any rotation itself through prepare and
// commit (ADR-061). The stage completes and the session says no rotation was
// made here.
//
// A rotation made and not yet recorded, because the activation stopped in
// between, is found in the key log by its prior event rather than made twice.
func (s *Service) rotateTheRestoredIdentity(sessionID string, rec *sessionRecord, aid string) error {
	if s.RotateRestored == nil || s.Rotation.IsCompleted(sessionID) {
		return nil
	}
	// The tip this rotation is made from is written down before it is made,
	// so a rotation made and not recorded is found by its own prior event.
	s.mu.Lock()
	from := rec.Session.RotateFrom
	s.mu.Unlock()
	// The tip is read before the log is searched for the rotation: a
	// rotation recorded in between (an owner's signature arriving) is then
	// found by the search, and never taken for a log that moved.
	//
	// Neither is guessed where the log cannot be read: a rotation made from a
	// tip that was not written down first is one nothing finds again.
	tipNow, err := s.tipOf(aid)
	if err != nil {
		return &ErrRestoreCanBeRetried{Err: err}
	}
	result, err := s.rotationMadeFrom(aid, from)
	if err != nil {
		return &ErrRestoreCanBeRetried{Err: err}
	}
	s.mu.Lock()
	approved := rec.Session.ApprovedTip
	s.mu.Unlock()
	if result == nil && approved != "" && tipNow != approved {
		return &ErrLogNotAsApproved{Approved: approved, Tip: tipNow}
	}
	if result == nil {
		tip, err := s.tipOf(aid)
		if err != nil {
			return &ErrRestoreCanBeRetried{Err: err}
		}
		if tip != "" && tip != from {
			s.mu.Lock()
			rec.Session.RotateFrom = tip
			s.mu.Unlock()
			if err := s.writeSession(rec); err != nil {
				return &ErrRestoreCanBeRetried{Err: err}
			}
		}
	}
	if result == nil {
		s.mu.Lock()
		held := rec.Session.AwaitingOwners
		s.mu.Unlock()
		made, err := s.RotateRestored(aid, RotateWith{SessionID: sessionID, Held: held})
		if errors.Is(err, ErrKeyHeldElsewhere) {
			if approved != "" {
				// A restore by approval rotates with the key the archive's
				// seed derives, here; a key that is not here means the seed
				// held is not the identity's.
				return ErrKeyNotHeldHere
			}
			return nil
		}
		var waiting *ErrWaitingForWitnesses
		var dup *ErrDuplicitousHistory
		var owners *ErrAwaitingOwners
		if errors.As(err, &waiting) || errors.As(err, &dup) || errors.As(err, &owners) || isARefusal(err) {
			s.recordWaiting(rec, err)
			return err
		}
		if err != nil {
			return &ErrRestoreCanBeRetried{Err: fmt.Errorf(
				"the identity was restored, and the rotation this recovery makes of it failed: %w", err)}
		}
		result = made
	}
	if result.RotatedAt == "" {
		result.RotatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.mu.Lock()
	s.Rotation.MarkCompleted(sessionID, *result)
	rec.Session.RotationDone = true
	rec.Session.AwaitingOwners = nil
	s.mu.Unlock()
	return nil
}
