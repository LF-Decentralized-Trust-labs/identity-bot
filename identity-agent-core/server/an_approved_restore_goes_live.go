package server

// A restore by an owner's approval that goes live (role restore_identity,
// ADR-029 Amendments 6, 7 and 8). It is the check run's exchange with one more
// stage: once every check has passed, the machine restores the identity
// through the one path a restore takes (ADR-029 Amendment 4, ADR-061
// Amendment 2): the witnessed log installed, the archive imported, the
// recovery rotation made from the tip the owner approved, and its receipts.
// Until the witnesses hold the rotation with receipts to its threshold the
// machine does not answer as the identity: it proves no key and publishes no
// address. Then it publishes its address, signed by the identity, makes a new
// archive sealed to the owners, and answers live.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/endpointrecord"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// goLive is the stage after the checks of a restore that goes live. It runs
// on the check's goroutine, with the archive already open in memory. The
// restore's session is named by the exchange (recovery.SessionIDFor), so the
// exchange always finds its own.
func (s *CoreServer) goLive(run *restoreRun, approval *restoreApproval, payload *recovery.RestoredPayload) {
	if err := s.DataStore.MoveExchange(run.id, restoreStateOpening, restoreStateRestoring); err != nil {
		s.endTheRestore(run.id, run, refusedAs("internal", "%v", err))
		return
	}
	run.mu.Lock()
	run.state, run.code = restoreStateRestoring, ""
	run.mu.Unlock()
	sessionID := recovery.SessionIDFor(run.id)
	_, err := s.recoveryService().RestoreApproved(sessionID, run.raw, payload, approval.WitnessedSAID)
	if stage, _ := s.recoveryService().Stage(sessionID); err != nil && stage == "" {
		// Nothing imported, or an import that did not finish: neither is
		// carried on without the archive opened again.
		s.endTheRestore(run.id, run, restoreRefusalOf(err))
		return
	}
	s.carryOnTheRestore(run.id, run, err)
}

// carryOnTheRestore waits out the restore's waits after its import, asking
// again, and ends the exchange live or refused. err is what the last step
// answered.
func (s *CoreServer) carryOnTheRestore(id string, run *restoreRun, err error) {
	sessionID := recovery.SessionIDFor(id)
	since := time.Now()
	for err != nil && isAWait(err) && time.Since(since) < restoreReceiptsWait {
		if run != nil {
			run.mu.Lock()
			run.code = "witnesses_unreachable"
			run.mu.Unlock()
		}
		time.Sleep(restoreWitnessRetry)
		_, err = s.recoveryService().Resume(sessionID)
	}
	if err != nil {
		s.endTheRestore(id, run, restoreRefusalOf(err))
		return
	}
	if aRestoreStopsBeforeItIsMarkedLive() {
		return
	}
	s.goneLive(id, run)
}

// goneLive is a restore whose rotation is receipted: the machine answers as
// the identity and the exchange ends live.
func (s *CoreServer) goneLive(id string, run *restoreRun) {
	s.answerAsTheIdentity(id)
	s.endTheRestore(id, run, nil)
}

// restoreReceiptsWait is how long a restore going live waits for its
// identity's witnesses. A variable so a test need not wait.
var restoreReceiptsWait = restoreCheckWitnessWait

// aRestoreStopsBeforeItIsMarkedLive stops a finished restore's goroutine
// where a test asks, as a machine that stopped there would. False in use.
var aRestoreStopsBeforeItIsMarkedLive = func() bool { return false }

// isAWait is a restore step the witnesses have not answered yet, or that can
// be asked again.
func isAWait(err error) bool {
	var waiting *recovery.ErrWaitingForWitnesses
	var again *recovery.ErrRestoreCanBeRetried
	return errors.As(err, &waiting) || errors.As(err, &again) || errors.Is(err, recovery.ErrActivationInProgress)
}

// restoreRefusalOf maps what the restore answered to the contract's codes.
func restoreRefusalOf(err error) *restoreRefusal {
	var rr *restoreRefusal
	var owned *recovery.ErrOwnershipChangedSinceBackup
	var cannot *recovery.ErrRestoreCannotFinish
	var dup *recovery.ErrDuplicitousHistory
	var moved *recovery.ErrLogNotAsApproved
	switch {
	case errors.As(err, &rr):
		return rr
	case errors.Is(err, recovery.ErrImportInterrupted):
		return refusedAs("interrupted", "%v", err)
	case errors.As(err, &moved):
		return refusedAs("log_not_as_approved", "%v", err)
	case errors.As(err, &owned):
		return refusedAs("ownership_changed", "%v", err)
	case errors.As(err, &dup):
		return refusedAs("duplicity", "%v", err)
	case errors.As(err, &cannot), isAWait(err):
		return refusedAs("witnesses_unreachable", "%v", err)
	}
	return refusedAs("internal", "%v", err)
}

// endTheRestore ends a restore that goes live: live where refusal is nil.
// Otherwise it is refused, and whatever its import wrote is put back first,
// so the machine is as it began (recovery.EndApproved). Where the put-back
// fails the exchange stays restoring with its refusal recorded, so this
// machine still answers as nobody and takes no other exchange, and a restart
// tries the put-back again. Only a restore that went live takes the
// expectation: a refused one leaves it as it was (ADR-034 Amendment 3), and
// spends nothing.
func (s *CoreServer) endTheRestore(id string, run *restoreRun, refusal *restoreRefusal) {
	state, code := restoreStateLive, ""
	if refusal != nil {
		state, code = restoreStateRefused, refusal.Code
		log.Printf("[restore] the restore ended refused: %v", refusal)
		if err := s.recoveryService().EndApproved(recovery.SessionIDFor(id)); err != nil {
			log.Printf("[restore] what the refused restore wrote could not be put back yet: %v", err)
			if err := s.DataStore.RefuseRestoreStillPuttingBack(id, code); err != nil {
				log.Printf("[restore] could not record the refusal: %v", err)
			}
			if run != nil {
				s.forgetRun(id)
			}
			return
		}
		if e, ok := s.KeriDriver.(interface{ Forget(aid string) }); ok {
			if ex, err := s.DataStore.FoundingExchange(id); err == nil && ex.MachineAID != "" {
				e.Forget(ex.MachineAID)
			}
		}
	}
	from := []string{restoreStateRestoring}
	if run != nil {
		from = []string{restoreStateOpening, restoreStateRestoring}
	}
	if err := s.DataStore.EndRestoreExchange(id, from, state, code); err != nil {
		log.Printf("[restore] could not end the exchange: %v", err)
	}
	if run != nil {
		run.mu.Lock()
		run.state, run.code, run.restoreKey, run.arch, run.approval, run.raw = state, code, nil, nil, nil, nil
		run.mu.Unlock()
		s.forgetRun(id)
	}
	_ = os.RemoveAll(s.restoreScratch(id))
	if refusal == nil {
		forgetExpectedClaim()
	}
}

// answerAsTheIdentity is what a restored machine does once its rotation is
// receipted: it publishes where it is reached, signed by the identity
// (ADR-062), and makes a new archive sealed to the owners, since every older
// archive holds keys no longer in force. Neither failing stops it going live;
// each is said.
func (s *CoreServer) answerAsTheIdentity(id string) {
	ex, err := s.DataStore.FoundingExchange(id)
	if err != nil {
		return
	}
	origin := restoreOriginOf(ex)
	if origin != "" {
		if err := s.publishOwnAddress(context.Background(), origin); err != nil {
			log.Printf("[restore] the restored identity's address was not published: %v", err)
		}
	}
	if _, err := s.backupService().ExportWithReason("", "", "", nil, backup.ReasonAskedFor); err != nil {
		log.Printf("[restore] the restored identity's first archive was not made: %v", err)
	}
}

// publishOwnAddress signs an endpoint record for this Identity Agent's own
// identity, where it holds the identity's key, and sends it to the identity's
// witnesses.
func (s *CoreServer) publishOwnAddress(ctx context.Context, origin string) error {
	if s.WitnessService == nil {
		return fmt.Errorf("witness service unavailable: nowhere to publish")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return fmt.Errorf("no identity to publish an address for")
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		return err
	}
	defer clear(seed)
	record, err := endpointrecord.Sign(identity.AID, origin, issueTimeFor(identity.AID), seed)
	if err != nil {
		return err
	}
	return s.WitnessService.PublishEndpointRecord(ctx, identity.AID, map[string]interface{}{
		"type": record.Type, "aid": record.AID, "origin": record.Origin,
		"issued": record.Issued, "signature": record.Signature,
	})
}

// restoreOriginOf is the origin a restore exchange's offer named.
func restoreOriginOf(ex *store.FoundingExchange) string {
	var offer struct {
		Origin string `json:"origin"`
	}
	_ = json.Unmarshal([]byte(ex.Offer), &offer)
	return offer.Origin
}

// restoreStatusKey is the seed of the key a restore exchange's answers are
// signed with: the one its offer was attested with, kept with the exchange;
// for an exchange this machine holds no such key for, its backup signing key.
func (s *CoreServer) restoreStatusKey(id string) ([]byte, error) {
	if ex, err := s.DataStore.FoundingExchange(id); err == nil && isARestoreKind(ex.Kind) && len(ex.StatusKey) == 32 {
		return append([]byte(nil), ex.StatusKey...), nil
	}
	key, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		return nil, err
	}
	seed := append([]byte(nil), key.Seed()...)
	clear(key)
	return seed, nil
}

// aRestoreIsGoingLive reports whether this machine is restoring an identity it
// must not yet answer as: the import has begun and the rotation is not yet
// receipted.
func (s *CoreServer) aRestoreIsGoingLive() bool {
	if s.DataStore == nil {
		return false
	}
	ex, err := s.DataStore.LiveExchange()
	return err == nil && ex.Kind == store.ExchangeKindRestoreIdentity && ex.State == restoreStateRestoring
}

// refuseToAnswerAsTheIdentityYet answers 503 while a restore is going live.
func (s *CoreServer) refuseToAnswerAsTheIdentityYet(w http.ResponseWriter) bool {
	if !s.aRestoreIsGoingLive() {
		return false
	}
	writeError(w, http.StatusServiceUnavailable, "Not yet",
		"this machine is restoring this identity and answers as it once the witnesses hold its recovery rotation")
	return true
}

// resumeARestoreGoingLive carries on, after a restart, a restore whose
// exchange is restoring, from what its session on disk says:
//   - a refusal recorded while what the import wrote was put back is put back
//     again, and ends refused;
//   - a session past its import is carried on, since the content key is not
//     needed again from there;
//   - a session whose import had not been recorded as finished is ended
//     interrupted, and what it wrote put back;
//   - no session, and the identity the exchange was for held here, is a
//     restore that finished and had not yet been marked live: it goes live;
//   - no session and no identity ended before it imported anything:
//     interrupted.
func (s *CoreServer) resumeARestoreGoingLive(ex *store.FoundingExchange) bool {
	if ex.Kind != store.ExchangeKindRestoreIdentity || ex.State != restoreStateRestoring {
		return false
	}
	if ex.Refusal != "" {
		s.endTheRestore(ex.ID, nil, refusedAs(ex.Refusal, "refused before the restart"))
		return true
	}
	sessionID := recovery.SessionIDFor(ex.ID)
	stage, held := s.recoveryService().Stage(sessionID)
	switch {
	case held && stage != "":
		go func() {
			_, err := s.recoveryService().Resume(sessionID)
			s.carryOnTheRestore(ex.ID, nil, err)
		}()
	case held:
		s.endTheRestore(ex.ID, nil, refusedAs("interrupted", "%v", recovery.ErrImportInterrupted))
	case ex.MachineAID != "" && s.thisIdentityAgentsIdentifier() == ex.MachineAID:
		go s.goneLive(ex.ID, nil)
	default:
		s.endTheRestore(ex.ID, nil, refusedAs("interrupted", "the restore's session was not found after a restart"))
	}
	return true
}
