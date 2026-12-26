package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"identity-agent-core/foundingproof"
	"identity-agent-core/secureenclave"
)

// SessionIDFor is the session of the restore an exchange approved: named by
// the exchange itself, so whoever holds the exchange finds its session, after
// a restart too, and never takes another restore's for it.
func SessionIDFor(exchangeID string) string {
	return uuid.NewSHA1(restoreByApprovalSessions, []byte(exchangeID)).String()
}

var restoreByApprovalSessions = uuid.MustParse("6f1c2a52-7d0e-4c55-9a43-1f8e2b7c9d10")

// ErrNoSuchSession is a session this machine does not hold.
var ErrNoSuchSession = errors.New("recovery session not found")

// ErrDrivenByItsExchange refuses to finish, cancel or record a rotation for a
// restore by an owner's approval through the recovery routes: only its
// exchange carries it on or ends it, so that what its exchange says is what
// the machine holds.
var ErrDrivenByItsExchange = errors.New("this restore was approved by an owner through an exchange, and only that exchange carries it on")

// ErrMachineHoldsAnIdentity refuses a restore by approval on a machine that
// already holds an identity: nothing a refusal puts back could be told apart
// from what was there.
var ErrMachineHoldsAnIdentity = errors.New("this machine already holds an identity, so it takes no restore by approval")

// AbandonedByAnOwner is the code an approved restore that an owner abandoned
// through the recovery routes is put back with.
const AbandonedByAnOwner = "abandoned"

// ErrPuttingBack refuses to carry on a restore whose put-back has begun.
type ErrPuttingBack struct{ Code string }

func (e *ErrPuttingBack) Error() string {
	return "this restore was refused (" + e.Code + ") and what it wrote is being put back"
}

// ErrImportInterrupted is a restore whose import began and was not recorded
// as finished: the machine stopped part-way through it. It cannot be carried
// on without its archive opened again, and is ended (EndApproved).
var ErrImportInterrupted = errors.New("this restore's import was interrupted, so it cannot be carried on without its archive opened again")

// RestoreApproved restores an archive an owner approved restoring here,
// already opened in memory with the content key the owner's device sent
// (ADR-029 Amendments 6 and 7). It takes the one path a restore by a phrase
// takes once its archive is open: the duress policy, the witnessed log, the
// import, the recovery rotation and its receipts, each stage written down
// before the next. approvedTip is the digest of the tip of the identity's
// witnessed log the owner approved; the rotation is made from it and no
// other. The session keeps no archive: an approved restore is never imported
// again, and is carried on past its import or ended.
//
// It answers as Activate does: a session finished, a wait the caller asks
// again about with Resume, or a refusal. id is the session's, from
// SessionIDFor. A restore whose session has no stage when this answers did
// not import anything, or did not finish its import, and cannot be asked
// again (Stage).
//
// handOver is the evidence the exchange gathered of this restore: the
// identity's log as its witnesses hold it, their receipts, and the owner who
// approved it with that owner's log. An identity whose keys its machine
// handed to its owners is recorded only with it (foundingproof.HandOver), and
// only a restore by approval gives it.
func (s *Service) RestoreApproved(id string, payload *RestoredPayload, approvedTip string, handOver *foundingproof.HandOver) (*Session, error) {
	if !s.holdsNoIdentityRecord() {
		return nil, ErrMachineHoldsAnIdentity
	}
	payload.handOver = handOver
	// The owner's device opened the archive with its own key to approve this
	// restore: the content key the approval carries is what opened it here.
	payload.openedByAnOwnersDevice = true
	// As a restore by the words is asked at its start: this machine takes the
	// archive's root seed by act 3, and that seed makes its identity's key.
	if _, err := s.whichSeedActThisRestoreTakes(payload); err != nil {
		return nil, err
	}
	if err := s.verifyOwnKeyLog(payload); err != nil {
		return nil, err
	}
	pairwise, err := VerifyPairwiseContacts(payload.PairwiseRoot(), payload.Contacts)
	if err != nil {
		return nil, err
	}
	aid := payload.Manifest.IdentityAID
	if payload.Identity != nil && payload.Identity.AID != "" {
		aid = payload.Identity.AID
	}
	if aid == "" || approvedTip == "" {
		return nil, fmt.Errorf("a restore by approval names its identity and the tip its owner approved")
	}
	if err := acceptableSessionID(id); err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	sess := Session{
		ID: id, State: SessionVerified, IdentityAID: aid, ApprovedTip: approvedTip,
		StartedAt: started.Format(time.RFC3339), CompleteAfter: started.Format(time.RFC3339),
		ArchiveCreatedAt: payload.Manifest.CreatedAt, PairwiseChecks: pairwise.Checked,
		PairwiseUnchecked: pairwise.NotChecked, PairwiseNotReproduced: pairwise.NotReproduced,
	}
	rec := &sessionRecord{Session: sess}
	s.mu.Lock()
	if _, held := s.sessions[id]; held {
		s.mu.Unlock()
		return nil, fmt.Errorf("this restore has a session already")
	}
	if err := s.anotherIsUnderWayLocked(id, false); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.sessions[id] = rec
	release := s.claimLocked(id)
	s.mu.Unlock()
	defer release()
	if err := s.writeSession(rec); err != nil {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		s.forgetSession(id)
		return nil, fmt.Errorf("could not record this restore so it survives a restart: %w", err)
	}
	return s.activateOpened(id, rec, payload, aid)
}

// Resume carries a restore whose import has begun on from the stage it
// reached, with no archive opened again: the waits for the witnesses and the
// receipts after a restart or a pause.
func (s *Service) Resume(id string) (*Session, error) {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNoSuchSession
	}
	if rec.Session.PuttingBack != "" {
		code := rec.Session.PuttingBack
		s.mu.Unlock()
		return nil, &ErrPuttingBack{Code: code}
	}
	if s.activating[id] {
		s.mu.Unlock()
		return nil, ErrActivationInProgress
	}
	release := s.claimLocked(id)
	stage := rec.Session.Stage
	s.mu.Unlock()
	defer release()
	if stage == "" {
		return nil, ErrImportInterrupted
	}
	return s.finishActivation(id, rec)
}

// Stage is how far the session id has got, and whether this machine holds it.
func (s *Service) Stage(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok {
		return "", false
	}
	return rec.Session.Stage, true
}

// PuttingBack is every restore by approval whose put-back has begun and not
// finished, by session: a machine that stopped part-way through one finishes it
// when it starts (EndApproved with the code it was marked with).
func (s *Service) PuttingBack() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for id, rec := range s.sessions {
		if rec.Session.PuttingBack != "" {
			out[id] = rec.Session.PuttingBack
		}
	}
	return out
}

// EndApproved ends a restore by an owner's approval that will not finish,
// wherever it stopped, refused with code. The code is written to the session
// before anything is put back, so a machine that stops part-way through never
// carries the restore on: it finishes the put-back when it starts. What its import wrote is put back, from what was kept
// just before the import wrote anything, so the machine is as it began: no
// identity, and the root seed of its own it held before. A restore that wrote
// nothing is only forgotten. It answers nil where this machine holds no such
// session, and an error, with the session kept, where the put-back failed:
// the caller asks again.
//
// It differs from Abandon in two ways. A restore by approval begins on a
// machine that holds a root seed of its own (its offer was signed with a key
// derived from it), so the import keeps that seed and this puts it back. And a
// failed import, or a restore stopped before its import was recorded, is put
// back too, where Abandon refuses both.
func (s *Service) EndApproved(id, code string) error {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	if s.activating[id] {
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: "it is being activated or put back now"}
	}
	// One at a time: an owner's abandon and the exchange's own end never put
	// back at once.
	release := s.claimLocked(id)
	sess := rec.Session
	s.mu.Unlock()
	defer release()
	if sess.ApprovedTip == "" {
		return &ErrCannotAbandon{Why: "it is not a restore by an owner's approval"}
	}
	// An owner's abandon stops before the recovery rotation is published. Once
	// it is, the witnesses hold a key only the salt of this machine's new key
	// makes, and the archive's own seed no longer names the identity's keys: a
	// put-back here would leave the organisation with no machine and an archive
	// that no longer restores. The restore goes on and goes live, as the
	// owners' ceremony's own abandon answers once its rotation is made. A
	// restore the exchange ends, refused, still puts back, and keeps the salt.
	if code == AbandonedByAnOwner && sess.PuttingBack == "" {
		made, err := s.theRecoveryRotationIsMade(sess)
		if err != nil {
			return err
		}
		if made {
			return &ErrCannotAbandon{Why: "the recovery rotation of this restore is already made, " +
				"so the restore goes live and is not abandoned"}
		}
	}
	_, err := os.Stat(filepath.Join(s.beforeDir(id), "record.json"))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("whether this restore wrote anything cannot be read: %w", err)
	}
	var kept *whatTheImportReplaced
	if err == nil {
		if !sess.FreshMachine {
			return &ErrCannotAbandon{Why: "this machine held an identity before this restore began, " +
				"and putting back could remove what was here"}
		}
		kept, err = s.whatIsPutBack(rec)
		if errors.Is(err, errTheRecordIsDamaged) && sess.PuttingBack != "" {
			// Its put-back can never be finished. Where neither its identity
			// nor its root seed is here it is ended, so that the machine is
			// not kept from other work by it.
			held, _, rerr := s.theIdentityHeld()
			if rerr != nil {
				return rerr
			}
			seed, serr := secureenclave.LoadRootSeed(s.DataDir)
			clear(seed)
			if held != sess.IdentityAID && (errors.Is(serr, secureenclave.ErrNoRootSeed) || s.theSeedIsTheOneKept(id)) {
				return s.endSession(id)
			}
			return fmt.Errorf("%w. This machine may hold what the restore wrote: erase its data to begin again", err)
		}
		if err != nil {
			return err
		}
	}
	if sess.PuttingBack == "" {
		if code == "" {
			code = "interrupted"
		}
		s.mu.Lock()
		rec.Session.PuttingBack = code
		rec.Archive = nil
		s.mu.Unlock()
		if err := s.writeSession(rec); err != nil {
			s.mu.Lock()
			rec.Session.PuttingBack = ""
			s.mu.Unlock()
			return fmt.Errorf("could not record that this restore is being put back: %w", err)
		}
	}
	if kept != nil {
		if err := s.putBack(id, *kept); err != nil {
			return err
		}
	}
	return s.endSession(id)
}

// theRecoveryRotationIsMade is whether the restore sess has made its recovery
// rotation: recorded as made, or found in the identity's key log by its prior
// event where the activation stopped before recording it. At StageRotated a
// front end that holds the key may have made it. A log that cannot be read
// answers neither.
func (s *Service) theRecoveryRotationIsMade(sess Session) (bool, error) {
	if sess.Stage == StageRotated || sess.RotationDone {
		return true, nil
	}
	made, err := s.rotationMadeFrom(sess.IdentityAID, sess.RotateFrom)
	return made != nil, err
}

// holdsNoIdentityRecord is whether this machine's store holds no identity. A
// store that cannot be read is not taken to hold none.
func (s *Service) holdsNoIdentityRecord() bool {
	if s.Store != nil {
		if id, err := s.Store.GetIdentity(); err != nil || id != nil {
			return false
		}
	}
	return true
}
