package server

// A restore by an owner's approval that goes live (role restore_identity,
// ADR-029 Amendments 6, 7 and 8). It is the check run's exchange with one more
// stage: once every check has passed, the machine restores the identity
// through the one path a restore takes (ADR-029 Amendment 4, ADR-061
// Amendment 2): the witnessed log installed, the archive imported, the
// recovery rotation made from the tip the owner approved, and its receipts.
// Until the witnesses hold the rotation with receipts to its threshold the
// machine proves no key as the identity and publishes no address. Then it
// checks what it is about to announce, publishes its address, signed by the
// identity, answers live, and only then makes a new archive sealed to the
// owners.
//
// Only the exchange drives the restore's recovery session: the recovery
// routes refuse it (recovery.ErrDrivenByItsExchange), except an owner's
// abandon, which puts it back and is answered "abandoned". A refusal is
// written to the session before anything is put back, so a machine that stops
// part-way through a put-back finishes it when it starts.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// goLive is the stage after the checks of a restore that goes live. It runs
// on the check's goroutine, with the archive already open in memory. The
// restore's session is named by the exchange (recovery.SessionIDFor), so the
// exchange always finds its own; the approval is kept with the exchange, so
// what it approved is known after a restart.
func (s *CoreServer) goLive(run *restoreRun, approval *restoreApproval, payload *recovery.RestoredPayload) {
	if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
		// Nothing a refusal puts back could be told from what is here.
		s.endTheRestore(run.id, run, refusedAs("machine_holds_an_identity", "this machine holds an identity"))
		return
	}
	text, err := approval.text()
	if err == nil {
		err = s.DataStore.BeginRestoring(run.id, string(text))
	}
	if err != nil {
		s.endTheRestore(run.id, run, refusedAs("internal", "%v", err))
		return
	}
	run.mu.Lock()
	run.state, run.code = restoreStateRestoring, ""
	run.mu.Unlock()
	sessionID := recovery.SessionIDFor(run.id)
	run.mu.Lock()
	handOver := run.handOver
	run.mu.Unlock()
	_, err = s.recoveryService().RestoreApproved(sessionID, payload, approval.WitnessedSAID, handOver)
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
	stopping := s.backgroundContext().Done()
	for err != nil && isAWait(err) && time.Since(since) < restoreReceiptsWait.get() {
		// A wait for the owner's device says so by its state
		// (awaiting_owners, theStateARestoreAnswers), not by a code.
		code := "witnesses_unreachable"
		if isAWaitForTheOwners(err) {
			code = ""
		}
		if run != nil {
			run.mu.Lock()
			run.code = code
			run.mu.Unlock()
		}
		select {
		case <-time.After(restoreAsksAgainIn(err, restoreReceiptsWait.get()-time.Since(since))):
		case <-s.theOwnersSigned():
		case <-stopping:
			// The server is stopping. The session is kept on disk as it
			// stands, and the restore carries on from it at the next start.
			return
		}
		_, err = s.recoveryService().Resume(sessionID)
	}
	if errors.Is(err, recovery.ErrNoSuchSession) {
		s.decideWithoutItsSession(id, run)
		return
	}
	if err != nil {
		s.endTheRestore(id, run, restoreRefusalOf(err))
		return
	}
	if aRestoreStopsBeforeItIsMarkedLive.get()() {
		return
	}
	s.goneLive(id, run)
}

// decideWithoutItsSession ends a restore whose session is gone, by what the
// machine holds: the identity, finished as the exchange approved, goes live;
// nothing, which only an owner's abandon leaves, is refused "abandoned";
// anything else stays restoring, refused, and proves nothing as the identity.
func (s *CoreServer) decideWithoutItsSession(id string, run *restoreRun) {
	if held, err := s.DataStore.GetIdentity(); err == nil && held == nil {
		s.endTheRestore(id, run, refusedAs(recovery.AbandonedByAnOwner, "the restore's session was abandoned"))
		return
	}
	// Nothing is left to put back, so it is never refused: it goes live, or
	// waits for its witnesses, or is held restoring (goneLive).
	s.goneLive(id, run)
}

// whatLiveWouldAnnounce checks, before a restore answers live, everything
// live says: the machine holds the identity the exchange was for, holds its
// key, its log holds the recovery rotation made from the tip the owner
// approved, and the identity's witnesses hold that rotation with receipts.
// The first three are facts of this machine and fail as they are; witnesses
// that cannot be asked, or do not yet hold the rotation, are a wait
// (*recovery.ErrWaitingForWitnesses), never a refusal.
func (s *CoreServer) whatLiveWouldAnnounce(id string) error {
	ex, err := s.DataStore.FoundingExchange(id)
	if err != nil {
		return err
	}
	approval, err := readRestoreApproval(ex.SignedText)
	if err != nil || approval.WitnessedSAID == "" {
		return fmt.Errorf("the approval the restore was made from is not kept")
	}
	held, err := s.DataStore.GetIdentity()
	if err != nil || held == nil || held.AID != ex.MachineAID {
		return fmt.Errorf("this machine does not hold %s", ex.MachineAID)
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		return fmt.Errorf("this machine does not hold the identity's key: %w", err)
	}
	clear(seed)
	if !s.rotatedFrom(held.AID, approval.WitnessedSAID) {
		return fmt.Errorf("the identity's log holds no rotation made from the tip the owner approved")
	}
	ok, why, err := s.restoredRotationIsReceipted(held.AID)
	var waiting *recovery.ErrWaitingForWitnesses
	switch {
	case errors.As(err, &waiting):
		return err
	case err != nil && strings.Contains(err.Error(), "another history"):
		return err
	case err != nil:
		why = err.Error()
	case ok:
		return nil
	}
	return &recovery.ErrWaitingForWitnesses{WaitingForWitnesses: recovery.WaitingForWitnesses{
		For: "receipts", Reason: "the recovery rotation's receipts could not be confirmed: " + why}}
}

// rotatedFrom is whether aid's stored log holds a rotation whose prior event
// is tip.
func (s *CoreServer) rotatedFrom(aid, tip string) bool {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return false
	}
	for _, ev := range events {
		var body struct {
			T string `json:"t"`
			P string `json:"p"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) == nil && body.T == "rot" && body.P == tip {
			return true
		}
	}
	return false
}

// goneLive is a restore whose rotation is receipted: once what live announces
// is checked, the machine publishes its address, the exchange ends live, and
// then the first archive is made, so no copy of the live exchange is in it.
// A check that fails leaves the exchange restoring, refused, and proving
// nothing as the identity.
func (s *CoreServer) goneLive(id string, run *restoreRun) {
	err := s.whatLiveWouldAnnounce(id)
	// Witnesses that cannot be asked for a moment are waited for, as the
	// receipts are, for as long as the server runs: the restore is finished
	// and is not refused for them.
	for done := s.backgroundContext().Done(); err != nil && isAWait(err); {
		if run != nil {
			run.mu.Lock()
			run.code = "witnesses_unreachable"
			run.mu.Unlock()
		}
		select {
		case <-done:
			return // a restart carries it on
		case <-time.After(restoreWitnessRetry.get()):
		}
		err = s.whatLiveWouldAnnounce(id)
	}
	if err != nil {
		// A fact of this machine fails: it holds an identity it did not
		// finish restoring. It stays restoring, answering as nobody
		// (ADR-029 Amendment 8, limit 19).
		log.Printf("[restore] the restore does not go live: %v", err)
		s.holdRestoring(id, run, "internal")
		return
	}
	s.publishTheRestoredAddress(id)
	s.endTheRestore(id, run, nil)
	// What a start does for an identity, held while the restore went live.
	s.reviveAssetIdentities()
	if _, held := workHeldForARestore.LoadAndDelete(s); held {
		s.startWhatNeedsTheIdentityIfOpen()
	}
	result, err := s.backupService().ExportWithReason("", "", "", nil, backup.ReasonAskedFor)
	if err != nil {
		log.Printf("[restore] the restored identity's first archive was not made: %v", err)
		return
	}
	aRestoredIdentityMadeItsFirstArchive.get()(result)
}

// aRestoredIdentityMadeItsFirstArchive is told of the archive a restore makes
// once live. Nothing in use; a test keeps it.
var aRestoredIdentityMadeItsFirstArchive = settingOf(func(*backup.ExportResult) {})

// restoreAsksAgainIn is how long a restore going live waits before it is
// carried on again after err, a wait, with left of its whole wait to go.
// Witnesses that did not answer are asked again after restoreWitnessRetry. A
// recovery rotation held for the owner's device is carried on the moment the
// owner's signature is recorded (theOwnersSigned), and otherwise only after
// restoreOwnersRetry: each pass reads the identity's log from its witnesses,
// and a witness answers one caller at most 120 times a minute, so passes on
// the witnesses' retry clock while an owner takes their time could spend that
// allowance and leave the witnesses refusing the signed rotation when it is
// sent. A rotation never signed still ends refused when the whole wait ends.
func restoreAsksAgainIn(err error, left time.Duration) time.Duration {
	wait := restoreWitnessRetry.get()
	if isAWaitForTheOwners(err) {
		wait = restoreOwnersRetry.get()
	}
	return max(min(wait, left), 0)
}

// restoreOwnersRetry is how often a restore whose recovery rotation waits for
// the owner's device reads the identity's witnessed log again, so a log that
// moved meanwhile ends the restore without waiting for a signature the
// owner's device would refuse. A test shortens it (setFor) so it need not wait.
var restoreOwnersRetry = settingOf(30 * time.Second)

// restoreReceiptsWait is how long a restore going live waits for its
// identity's witnesses. A test shortens it (setFor) so it need not wait.
var restoreReceiptsWait = settingOf(restoreCheckWitnessWait)

// aRestoreStopsBeforeItIsMarkedLive stops a finished restore's goroutine
// where a test asks, as a machine that stopped there would. False in use.
var aRestoreStopsBeforeItIsMarkedLive = settingOf(func() bool { return false })

// aRefusedRestoreIsAboutToBePutBack is called once a refused restore has
// abandoned the owners' ceremony it opened, before what it wrote is put
// back; a test reads the ceremony there.
var aRefusedRestoreIsAboutToBePutBack = settingOf(func() {})

// isAWait is a restore step the witnesses have not answered yet, or that can
// be asked again.
func isAWait(err error) bool {
	var waiting *recovery.ErrWaitingForWitnesses
	var again *recovery.ErrRestoreCanBeRetried
	return errors.As(err, &waiting) || errors.As(err, &again) || errors.Is(err, recovery.ErrActivationInProgress) ||
		isAWaitForTheOwners(err)
}

// isAWaitForTheOwners is a recovery rotation this machine made and signed,
// held until the owner's device signs it.
func isAWaitForTheOwners(err error) bool {
	var owners *recovery.ErrAwaitingOwners
	return errors.As(err, &owners)
}

// restoreRefusalOf maps what the restore answered to the contract's codes.
func restoreRefusalOf(err error) *restoreRefusal {
	var rr *restoreRefusal
	var owned *recovery.ErrOwnershipChangedSinceBackup
	var cannot *recovery.ErrRestoreCannotFinish
	var dup *recovery.ErrDuplicitousHistory
	var moved *recovery.ErrLogNotAsApproved
	var puttingBack *recovery.ErrPuttingBack
	var keysMoved *recovery.ErrKeysMovedSinceBackup
	var owners *recovery.ErrTheOwnersMustSign
	var awaiting *recovery.ErrAwaitingOwners
	switch {
	case errors.As(err, &rr):
		return rr
	case secureenclave.IsRootSeedRefusal(err):
		// This machine cannot hold the archive's root seed: the same refusal,
		// by the same code, the root-seed route answers.
		return refusedAs(rootSeedRefusedCode, "%v", err)
	case errors.As(err, &owners):
		return refusedAs(owners.Code, "%v", err)
	case errors.As(err, &awaiting):
		return refusedAs(codeOwnerDidNotSign, "%v", err)
	case errors.As(err, &keysMoved):
		return refusedAs("keys_moved_since_this_backup", "%v", err)
	case errors.As(err, &puttingBack):
		return refusedAs(puttingBack.Code, "%v", err)
	case errors.Is(err, recovery.ErrMachineHoldsAnIdentity):
		return refusedAs("machine_holds_an_identity", "%v", err)
	case errors.Is(err, recovery.ErrImportInterrupted), errors.Is(err, recovery.ErrIdentityNotHeld):
		return refusedAs("interrupted", "%v", err)
	case errors.Is(err, recovery.ErrKeyNotHeldHere):
		return refusedAs("seed_does_not_match_log", "%v", err)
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
// Otherwise it is refused: the refusal is written to the restore's session,
// then whatever its import wrote is put back (recovery.EndApproved), and the
// exchange ends refused only once the machine is as it began: no identity, and
// the root seed its offer's key derives from. Until then the exchange stays
// restoring with its code, so this machine proves nothing as the identity and
// takes no other exchange, and a restart finishes the put-back. Only a restore
// that went live takes the expectation: a refused one leaves it as it was
// (ADR-034 Amendment 3), and spends nothing.
func (s *CoreServer) endTheRestore(id string, run *restoreRun, refusal *restoreRefusal) {
	state, code := restoreStateLive, ""
	if refusal != nil {
		state, code = restoreStateRefused, refusal.Code
		log.Printf("[restore] the restore ended refused: %v", refusal)
		s.abandonTheRestoresCeremony("the restore it was to finish ended refused (" + refusal.Code + ")")
		aRefusedRestoreIsAboutToBePutBack.get()()
		sessionID := recovery.SessionIDFor(id)
		err := s.recoveryService().EndApproved(sessionID, code)
		// An owner's abandon putting it back at the same moment is waited
		// for: the two never put back at once.
		var busy *recovery.ErrCannotAbandon
		for tries := 0; errors.As(err, &busy) && tries < 100; tries++ {
			time.Sleep(100 * time.Millisecond)
			err = s.recoveryService().EndApproved(sessionID, code)
		}
		if errors.Is(err, recovery.ErrTheOwnerSigned) {
			log.Printf("[restore] the owner signed as the wait ended, so the restore is carried on")
			s.inRestoreWork(func() {
				defer s.endARestoreThatPanicked(id)
				_, err := s.recoveryService().Resume(sessionID)
				s.carryOnTheRestore(id, run, err)
			})
			return
		}
		if err != nil {
			log.Printf("[restore] what the refused restore wrote could not be put back yet: %v", err)
			if ex, err := s.DataStore.FoundingExchange(id); err == nil {
				s.forgetWhatIsBeingPutBack(sessionID, ex.MachineAID)
			}
			s.holdRestoring(id, run, code)
			return
		}
		if ex, err := s.DataStore.FoundingExchange(id); err == nil && ex.State == restoreStateRestoring && !s.isAsItBegan(id) {
			// Callers never refuse a restore with no session and nothing kept
			// while an identity is held (goneLive decides that one), so this
			// is a machine its put-back did not leave as it began.
			log.Printf("[restore] the refused restore left an identity or another seed on this machine")
			s.holdRestoring(id, run, code)
			return
		}
		if e, ok := s.KeriDriver.(interface{ Forget(aid string) }); ok {
			if ex, err := s.DataStore.FoundingExchange(id); err == nil && ex.MachineAID != "" {
				e.Forget(ex.MachineAID)
			}
		}
	}
	// What was restored, and where the machine is reached, read before the
	// exchange is ended: from the run, or after a restart from what the
	// exchange kept of its offer, since the expectation did not outlive it.
	kind, origin := "", ""
	if run != nil {
		kind, origin = run.kind, run.origin
	} else if ex, err := s.DataStore.FoundingExchange(id); err == nil {
		var kept struct{ Purpose, Origin string }
		if json.Unmarshal([]byte(ex.Offer), &kept) == nil {
			kind, origin = kept.Purpose, kept.Origin
		}
	}
	// The identity is back, at the origin the restore named: kept before the
	// exchange says live, so an owner's device told it is live finds the
	// machine proving its keys there. Kept after, the device could ask in
	// between and be refused that origin as not this machine's (403).
	if refusal == nil && kind == store.ExchangeKindRestoreIdentity {
		if err := s.recordServedOrigin(origin); err != nil {
			log.Printf("[restore] WARNING: the identity is back, and the origin it is reached at could not be kept: %v", err)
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

// holdRestoring keeps a refused restore restoring, with its code: the machine
// is not yet as it began, so it proves nothing as the identity and takes no
// other exchange. A restart tries again.
func (s *CoreServer) holdRestoring(id string, run *restoreRun, code string) {
	if err := s.DataStore.RefuseRestoreStillPuttingBack(id, code); err != nil {
		log.Printf("[restore] could not record the refusal: %v", err)
	}
	if run != nil {
		s.forgetRun(id)
	}
}

// isAsItBegan is whether this machine holds no identity and the root seed the
// exchange's offer was signed from.
func (s *CoreServer) isAsItBegan(id string) bool {
	if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
		return false
	}
	ex, err := s.DataStore.FoundingExchange(id)
	if err != nil || len(ex.StatusKey) != ed25519.SeedSize {
		return err == nil // an exchange kept from before its key was kept
	}
	key, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		return false
	}
	defer clear(key)
	offered := ed25519.NewKeyFromSeed(ex.StatusKey)
	defer clear(offered)
	return key.Public().(ed25519.PublicKey).Equal(offered.Public())
}

// publishTheRestoredAddress publishes where the restored identity is reached,
// signed by the identity (ADR-062): the origin the exchange's offer named. A
// failure is said and does not stop it going live (ADR-029 Amendment 8,
// limit 12).
func (s *CoreServer) publishTheRestoredAddress(id string) {
	ex, err := s.DataStore.FoundingExchange(id)
	if err != nil {
		return
	}
	origin := restoreOriginOf(ex)
	if origin == "" {
		return
	}
	if err := s.publishOwnAddress(context.Background(), origin); err != nil {
		log.Printf("[restore] the restored identity's address was not published: %v", err)
	}
}

// publishOwnAddress signs an endpoint record for this Identity Agent's own
// identity, where it holds the identity's key, and sends it to the identity's
// witnesses.
func (s *CoreServer) publishOwnAddress(ctx context.Context, origin string) error {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return fmt.Errorf("no identity to publish an address for")
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		return err
	}
	defer clear(seed)
	return s.signAndSendEndpointRecord(ctx, identity.AID, origin, seed)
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
// must not yet answer as: a restore exchange is restoring. It fails closed: a
// store that cannot say counts as one.
func (s *CoreServer) aRestoreIsGoingLive() bool {
	if s.DataStore == nil {
		return false
	}
	ex, err := s.DataStore.LiveExchange()
	if errors.Is(err, store.ErrNoSuchExchange) {
		return false
	}
	if err != nil {
		return true
	}
	return ex.Kind == store.ExchangeKindRestoreIdentity && ex.State == restoreStateRestoring
}

// answeredWhileRestoring is what a machine restoring an identity still
// answers: the restore's own routes, its health, the proof that it is the
// core its app started, and the recovery session routes, which refuse to carry an approved restore on themselves
// (recovery.ErrDrivenByItsExchange) and let an owner abandon it.
func answeredWhileRestoring(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case p == "/api/health",
		// The app asks its own core this before it sends it anything. It says
		// nothing about an identity, and refused it, the app would take a core
		// in the middle of a restore for one that is gone and start it again.
		p == "/api/local-owner/proof",
		strings.HasPrefix(p, "/api/restore/") && !strings.HasPrefix(p, "/api/restore/device/"),
		strings.HasPrefix(p, "/api/recovery/sessions"),
		p == "/api/identity/proof": // answers 503 itself, and says why
		return true
	}
	return false
}

// refuseWhileRestoring answers 503 to every request but the restore's own
// while a restore is going live: from the import until the rotation is
// receipted the machine holds the identity and is not yet it, so it signs,
// proves, publishes, pairs, backs up and serves nothing as it, whoever asks.
func (s *CoreServer) refuseWhileRestoring(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answeredWhileRestoring(r) || !s.aRestoreIsGoingLive() {
			next.ServeHTTP(w, r)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "Restoring",
			"this machine is restoring an identity and answers as it once the restore goes live")
	})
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

// forgetInTheEngine has the engine stop serving and signing for aid, an
// identity whose restore was put back.
func (s *CoreServer) forgetInTheEngine(aid string) {
	if e, ok := s.KeriDriver.(interface{ Forget(aid string) }); ok && aid != "" {
		e.Forget(aid)
	}
}

// forgetWhatIsBeingPutBack is forgetInTheEngine for a restore whose put-back
// has begun and has not finished: nothing is served or signed for it meanwhile.
func (s *CoreServer) forgetWhatIsBeingPutBack(sessionID, aid string) {
	if _, begun := s.recoveryService().PuttingBack()[sessionID]; begun {
		s.forgetInTheEngine(aid)
	}
}

// finishPuttingBack finishes, at start, every put-back a machine stopped
// part-way through, whether or not its exchange's record survived, and
// answers the codes they were refused with, by session.
func (s *CoreServer) finishPuttingBack() map[string]string {
	marked := s.recoveryService().PuttingBack()
	for sessionID, code := range marked {
		restored := ""
		if sess, err := s.recoveryService().GetSession(sessionID); err == nil {
			restored = sess.IdentityAID
		}
		if err := s.recoveryService().Abandon(sessionID); err != nil {
			log.Printf("[restore] a put-back a restart found could not be finished: %v", err)
			s.forgetWhatIsBeingPutBack(sessionID, restored)
			continue
		}
		s.forgetInTheEngine(restored)
		if code == recovery.AbandonedByAnOwner {
			s.forgetTheRestoredMachinesSalt()
		}
	}
	return marked
}

// resumeARestoreGoingLive carries on, after a restart, a restore whose
// exchange is restoring, from what its session on disk says:
//   - a put-back that was under way (finishPuttingBack has finished it), or
//     a refusal recorded on the exchange, ends refused with its code once the
//     machine is as it began;
//   - a session past its import is carried on, since the content key is not
//     needed again from there;
//   - a session whose import had not been recorded as finished is put back
//     and refused interrupted;
//   - no session: decided by what the machine holds, as when a session goes
//     missing while it runs (decideWithoutItsSession), except that nothing
//     held is "interrupted".
func (s *CoreServer) resumeARestoreGoingLive(ex *store.FoundingExchange, puttingBack map[string]string) bool {
	if ex.Kind != store.ExchangeKindRestoreIdentity || ex.State != restoreStateRestoring {
		return false
	}
	sessionID := recovery.SessionIDFor(ex.ID)
	if code, ok := puttingBack[sessionID]; ok {
		s.endTheRestore(ex.ID, nil, refusedAs(code, "refused before the restart"))
		return true
	}
	// No session and the identity the exchange was for held: the restore
	// finished, whatever was recorded on the exchange since, and nothing is
	// left to put back. It goes live, waiting for its witnesses if need be.
	// This also frees a machine an earlier stop held restoring this way.
	if _, held := s.recoveryService().Stage(sessionID); !held && ex.MachineAID != "" &&
		s.thisIdentityAgentsIdentifier() == ex.MachineAID && !s.importWasKept(sessionID) {
		s.inRestoreWork(func() {
			defer s.endARestoreThatPanicked(ex.ID)
			s.goneLive(ex.ID, nil)
		})
		return true
	}
	if ex.Refusal != "" {
		s.endTheRestore(ex.ID, nil, refusedAs(ex.Refusal, "refused before the restart"))
		return true
	}
	stage, held := s.recoveryService().Stage(sessionID)
	switch {
	case held && stage != "":
		s.inRestoreWork(func() {
			defer s.endARestoreThatPanicked(ex.ID)
			_, err := s.recoveryService().Resume(sessionID)
			s.carryOnTheRestore(ex.ID, nil, err)
		})
	case held:
		s.endTheRestore(ex.ID, nil, refusedAs("interrupted", "%v", recovery.ErrImportInterrupted))
	default:
		// No session and no identity held: nothing was imported, or all of
		// it was put back.
		s.endTheRestore(ex.ID, nil, refusedAs("interrupted", "the restore's session was not found after a restart"))
	}
	return true
}

// importWasKept is whether what an import replaced is still kept for the
// session: a put-back could still be made from it.
func (s *CoreServer) importWasKept(sessionID string) bool {
	_, err := os.Stat(filepath.Join(s.DataDir, "recovery_sessions", sessionID+".before", "record.json"))
	return err == nil
}

// workHeldForARestore marks a server whose start held back the work that
// needs the identity because a restore was going live.
var workHeldForARestore sync.Map // *CoreServer -> bool

// restoreWorkOf counts, per server, the work a restore runs on its own, so
// it can be waited for.
var restoreWorkOf sync.Map // *CoreServer -> *sync.WaitGroup

func (s *CoreServer) restoreWork() *sync.WaitGroup {
	v, _ := restoreWorkOf.LoadOrStore(s, &sync.WaitGroup{})
	return v.(*sync.WaitGroup)
}

// inRestoreWork runs fn as the server's background work, which stopping the
// server waits for, and counts it as restore work.
func (s *CoreServer) inRestoreWork(fn func()) {
	wg := s.restoreWork()
	wg.Add(1)
	if !s.inBackground(func(context.Context) { defer wg.Done(); fn() }) {
		wg.Done()
	}
}

// endARestoreThatPanicked refuses, as internal, a restore whose goroutine
// panicked, putting back what it wrote.
func (s *CoreServer) endARestoreThatPanicked(id string) {
	if p := recover(); p != nil {
		log.Printf("[restore] the restore stopped: %v", p)
		s.endTheRestore(id, nil, refusedAs("internal", "the restore stopped: %v", p))
	}
}
