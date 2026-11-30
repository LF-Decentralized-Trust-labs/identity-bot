package recovery

import (
	"errors"
	"fmt"
	"time"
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

// ErrMovedOnSinceBackup is a restore refused because the identity's witnesses
// hold its key log further than the archive does: the identity has moved on
// since this backup was made, and a newer backup is what restores it.
type ErrMovedOnSinceBackup struct {
	// ArchiveTip and WitnessedTip are the last event of each log, as a place
	// and a digest.
	ArchiveSN       int
	ArchiveDigest   string
	WitnessedSN     int
	WitnessedDigest string
	// Why is what the witnesses showed.
	Why string
}

func (e *ErrMovedOnSinceBackup) Error() string {
	return fmt.Sprintf("this identity has moved on since this backup was made: the backup's key log ends "+
		"at %d (%s) and its witnesses hold it to %d (%s). Restoring it would rotate from an old place; "+
		"restore a newer backup instead. %s",
		e.ArchiveSN, e.ArchiveDigest, e.WitnessedSN, e.WitnessedDigest, e.Why)
}

// ErrWaitingForWitnesses is an activation that cannot go on until the
// identity's witnesses answer, or hold its rotation with receipts. Nothing is
// lost by it: activating again goes on from where this one stopped.
type ErrWaitingForWitnesses struct {
	Reason string
}

func (e *ErrWaitingForWitnesses) Error() string {
	return "this recovery is waiting for the identity's witnesses: " + e.Reason
}

// recordWaiting writes why an activation is waiting on the session, so a
// client reading the session is told.
func (s *Service) recordWaiting(rec *sessionRecord, err error) {
	var waiting *ErrWaitingForWitnesses
	var moved *ErrMovedOnSinceBackup
	if !errors.As(err, &waiting) && !errors.As(err, &moved) {
		return
	}
	s.mu.Lock()
	rec.Session.Waiting = err.Error()
	s.mu.Unlock()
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

	if sess.Stage == StageWritten {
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
	rotated := rec.Session.RotationDone
	s.mu.Unlock()
	if rotated && s.RotationReceipted != nil {
		held, why, err := s.RotationReceipted(aid)
		if err == nil && !held {
			err = &ErrWaitingForWitnesses{Reason: why}
		}
		if err != nil {
			var waiting *ErrWaitingForWitnesses
			if !errors.As(err, &waiting) {
				err = &ErrWaitingForWitnesses{Reason: err.Error()}
			}
			s.recordWaiting(rec, err)
			return nil, err
		}
	}

	s.mu.Lock()
	rec.Session.State = SessionActivated
	rec.Session.Waiting = ""
	done := rec.Session
	rec.Archive = nil
	delete(s.sessions, sessionID)
	s.mu.Unlock()
	s.Rotation.Forget(sessionID)
	s.forgetSession(sessionID)
	return &done, nil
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
// between, is found in the key log rather than made twice.
func (s *Service) rotateTheRestoredIdentity(sessionID string, rec *sessionRecord, aid string) error {
	if s.RotateRestored == nil || s.Rotation.IsCompleted(sessionID) {
		return nil
	}
	s.mu.Lock()
	archived := rec.Session.ArchiveEvents
	s.mu.Unlock()
	var result *RotationResult
	if s.Store != nil && archived > 0 {
		if events, err := s.Store.GetEvents(aid); err == nil && len(events) > archived {
			last := events[len(events)-1]
			result = &RotationResult{AID: aid, NewPublicKey: last.PublicKey,
				SequenceNumber: last.SequenceNumber, RotatedAt: last.Timestamp}
		}
	}
	if result == nil {
		made, err := s.RotateRestored(aid)
		if errors.Is(err, ErrKeyHeldElsewhere) {
			return nil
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
