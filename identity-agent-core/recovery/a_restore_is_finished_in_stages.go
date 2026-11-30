package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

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
	rotated := rec.Session.RotationDone
	s.mu.Unlock()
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

	s.mu.Lock()
	rec.Session.State = SessionActivated
	rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = "", nil, nil
	done := rec.Session
	rec.Archive = nil
	delete(s.sessions, sessionID)
	s.mu.Unlock()
	s.Rotation.Forget(sessionID)
	s.forgetSession(sessionID)
	return &done, nil
}

// passOrRetry passes a wait or a refusal on as it is, and makes anything else
// an error the session stays open through.
func passOrRetry(err error) error {
	var waiting *ErrWaitingForWitnesses
	var dup *ErrDuplicitousHistory
	if errors.As(err, &waiting) || errors.As(err, &dup) {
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
			return nil
		}
		var waiting *ErrWaitingForWitnesses
		var dup *ErrDuplicitousHistory
		if errors.As(err, &waiting) || errors.As(err, &dup) {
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
