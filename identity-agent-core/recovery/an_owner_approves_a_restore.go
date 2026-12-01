package recovery

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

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
// again about with Resume, or a refusal.
func (s *Service) RestoreApproved(raw []byte, payload *RestoredPayload, approvedTip string) (*Session, error) {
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
	started := time.Now().UTC()
	id := uuid.New().String()
	sess := Session{
		ID: id, State: SessionVerified, IdentityAID: aid, ApprovedTip: approvedTip,
		StartedAt: started.Format(time.RFC3339), CompleteAfter: started.Format(time.RFC3339),
		ArchiveCreatedAt: payload.Manifest.CreatedAt, PairwiseChecks: pairwise.Checked,
		PairwiseUnchecked: pairwise.NotChecked, PairwiseNotReproduced: pairwise.NotReproduced,
	}
	rec := &sessionRecord{Session: sess, Archive: raw}
	s.mu.Lock()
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
		return nil, fmt.Errorf("this restore's import has not begun, so it cannot be carried on without its archive opened")
	}
	return s.finishActivation(id, rec)
}
