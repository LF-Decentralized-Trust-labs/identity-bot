package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"identity-agent-core/backup"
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
// after the backup, hands the keys its seed made to other holders: a rotation
// that names the seed's next key beside keys the seed does not make, and an
// establishment event after it that names only theirs. Nothing duplicitous
// happened; the identity's keys moved after the backup was made, so a machine
// restoring this archive cannot hold them. The identity is restored by its
// new holders, not from this archive.
type ErrKeysMovedSinceBackup struct {
	At int `json:"at"`
}

func (e *ErrKeysMovedSinceBackup) Error() string {
	return fmt.Sprintf("this identity's keys were handed to other holders after this backup was made (its key "+
		"log moved them at %d), so this machine cannot hold them. A restore from this backup cannot bring the "+
		"identity back; its owners restore it, by a restore they sign, which is not yet built", e.At)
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

// recordWaiting writes why an activation waits or was refused on the session,
// so a client reading the session is told.
func (s *Service) recordWaiting(rec *sessionRecord, err error) {
	var waiting *ErrWaitingForWitnesses
	var dup *ErrDuplicitousHistory
	switch {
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
	if sess.ApprovedTip != "" && s.Store != nil {
		if held, err := s.Store.GetIdentity(); err != nil || held == nil || held.AID != aid {
			return nil, ErrIdentityNotHeld
		}
	}

	if sess.Stage == StageWritten {
		if s.AdoptWitnessedLog != nil {
			beyond, err := s.AdoptWitnessedLog(aid)
			if err != nil {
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
				err = &ErrWaitingForWitnesses{WaitingForWitnesses{For: "receipts", Reason: err.Error()}}
			}
			s.recordWaiting(rec, err)
			return nil, err
		}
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
			if err := s.GiveTheOwnersTheVolume(cfg.SealToPublicKeysB64); err != nil {
				return nil, &ErrRestoreCanBeRetried{Err: fmt.Errorf(
					"the owners could not be given a way back into this machine's encrypted volume: %w", err)}
			}
		}
	}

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
	if err := os.RemoveAll(s.beforeDir(sessionID)); err != nil {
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
	return errors.As(err, &owned) || errors.As(err, &cannot) || errors.As(err, &moved) || errors.As(err, &keysMoved) ||
		errors.Is(err, ErrKeyNotHeldHere) || errors.Is(err, ErrIdentityNotHeld)
}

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

// rotationMadeFrom is the restore's own rotation where the identity's key log
// already holds it: a rotation whose prior event is the tip the rotation was
// to be made from (Session.RotateFrom), found by the event itself.
func (s *Service) rotationMadeFrom(aid, from string) *RotationResult {
	if s.Store == nil || from == "" {
		return nil
	}
	events, err := s.Store.GetEvents(aid)
	if err != nil {
		return nil
	}
	for _, ev := range events {
		var body struct {
			T string `json:"t"`
			P string `json:"p"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) == nil && body.T == "rot" && body.P == from {
			return &RotationResult{AID: aid, NewPublicKey: ev.PublicKey, SequenceNumber: ev.SequenceNumber,
				RotatedAt: ev.Timestamp}
		}
	}
	return nil
}

// tipOf is the digest of the newest event of aid's stored log.
func (s *Service) tipOf(aid string) string {
	if s.Store == nil {
		return ""
	}
	events, err := s.Store.GetEvents(aid)
	if err != nil || len(events) == 0 {
		return ""
	}
	var body struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal([]byte(events[len(events)-1].EventJSON), &body)
	return body.D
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
	result := s.rotationMadeFrom(aid, from)
	s.mu.Lock()
	approved := rec.Session.ApprovedTip
	s.mu.Unlock()
	if result == nil && approved != "" && s.tipOf(aid) != approved {
		return &ErrLogNotAsApproved{Approved: approved, Tip: s.tipOf(aid)}
	}
	if result == nil {
		if tip := s.tipOf(aid); tip != "" && tip != from {
			s.mu.Lock()
			rec.Session.RotateFrom = tip
			s.mu.Unlock()
			if err := s.writeSession(rec); err != nil {
				return &ErrRestoreCanBeRetried{Err: err}
			}
		}
	}
	if result == nil {
		made, err := s.RotateRestored(aid)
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
		if errors.As(err, &waiting) || errors.As(err, &dup) || isARefusal(err) {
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
	s.mu.Unlock()
	return nil
}
