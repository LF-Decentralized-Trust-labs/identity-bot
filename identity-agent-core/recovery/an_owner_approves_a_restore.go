package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// SessionIDFor is the session of the restore an exchange approved: named by
// the exchange itself, so whoever holds the exchange finds its session, after
// a restart too, and never takes another restore's for it.
func SessionIDFor(exchangeID string) string {
	return uuid.NewSHA1(restoreByApprovalSessions, []byte(exchangeID)).String()
}

var restoreByApprovalSessions = uuid.MustParse("6f1c2a52-7d0e-4c55-9a43-1f8e2b7c9d10")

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
// other. raw is kept as the session's archive, ciphertext only.
//
// It answers as Activate does: a session finished, a wait the caller asks
// again about with Resume, or a refusal. id is the session's, from
// SessionIDFor. A restore whose session has no stage when this answers did
// not import anything, or did not finish its import, and cannot be asked
// again (Stage).
func (s *Service) RestoreApproved(id string, raw []byte, payload *RestoredPayload, approvedTip string) (*Session, error) {
	if err := VerifyOwnKeyLog(payload, s.OwnKeyFrom); err != nil {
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
	rec := &sessionRecord{Session: sess, Archive: raw}
	s.mu.Lock()
	if _, held := s.sessions[id]; held {
		s.mu.Unlock()
		return nil, fmt.Errorf("this restore has a session already")
	}
	s.sessions[id] = rec
	if s.activating == nil {
		s.activating = map[string]bool{}
	}
	s.activating[id] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activating, id)
		s.mu.Unlock()
	}()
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
		return nil, fmt.Errorf("recovery session not found")
	}
	if s.activating[id] {
		s.mu.Unlock()
		return nil, ErrActivationInProgress
	}
	if s.activating == nil {
		s.activating = map[string]bool{}
	}
	s.activating[id] = true
	stage := rec.Session.Stage
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activating, id)
		s.mu.Unlock()
	}()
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

// EndApproved ends a restore by an owner's approval that will not finish,
// wherever it stopped. What its import wrote is put back, from what was kept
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
func (s *Service) EndApproved(id string) error {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	if s.activating[id] {
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: "it is being activated now"}
	}
	sess := rec.Session
	s.mu.Unlock()
	if sess.ApprovedTip == "" {
		return &ErrCannotAbandon{Why: "it is not a restore by an owner's approval"}
	}
	_, err := os.Stat(filepath.Join(s.beforeDir(id), "record.json"))
	switch {
	case err == nil:
		if !sess.FreshMachine {
			return &ErrCannotAbandon{Why: "this machine held an identity before this restore began, " +
				"and putting back could remove what was here"}
		}
		if err := s.putBack(id); err != nil {
			return err
		}
	case !os.IsNotExist(err):
		return fmt.Errorf("whether this restore wrote anything cannot be read: %w", err)
	}
	return s.endSession(id)
}
