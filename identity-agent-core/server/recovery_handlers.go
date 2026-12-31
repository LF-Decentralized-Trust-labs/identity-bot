package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
	"identity-agent-core/witness"

	"github.com/google/uuid"
	keri "github.com/grapeid/keri-go"

	"github.com/go-chi/chi/v5"
	"identity-agent-core/secureenclave"

	"identity-agent-core/internal/jsonreply"
)

func (s *CoreServer) mountRecoveryRoutes(r chi.Router) {
	r.Route("/recovery", func(r chi.Router) {
		r.Post("/verify", s.handleRecoveryVerify)
		r.Post("/start", s.handleRecoveryStart)
		// Every recovery this agent is holding. Without it a session is
		// reachable only from the screen that started it, and the wait is
		// measured in days.
		r.Get("/sessions", s.handleRecoveryListSessions)
		r.Get("/sessions/{id}", s.handleRecoveryGetSession)
		r.Post("/sessions/{id}/rotation", s.handleRecoveryRotation)
		r.Post("/sessions/{id}/activate", s.handleRecoveryActivate)
		r.Post("/sessions/{id}/cancel", s.handleRecoveryCancel)
		// Abandoning a restore that began and cannot finish, which puts back
		// what it wrote. The owner only, never a controller.
		r.Post("/sessions/{id}/abandon", s.handleRecoveryAbandon)
		// What this identity has chosen about being coerced. Off unless
		// somebody turned it on.
		r.Get("/duress-policy", s.handleGetDuressPolicy)
		r.Put("/duress-policy", s.handlePutDuressPolicy)
		// Whether a restore here waits out a cancel window before it may be
		// activated. Off unless the owner turned it on.
		r.Get("/restore-wait", s.handleGetRestoreWait)
		r.Put("/restore-wait", s.handlePutRestoreWait)
		r.Post("/retrieve", s.handleRecoveryRetrieve)
		r.Post("/root-aid-rotation", s.handleRecoveryRootAIDRotation)
		r.Post("/root-aid-rotation/prepare", s.handleRecoveryRootAIDPrepare)
		r.Get("/root-aid-rotation/status", s.handleRecoveryRootAIDStatus)

		// Holding a share for somebody else's identity. Small on purpose: a
		// machine that agrees to help stores one key and one promise, and
		// learns nothing about the person it is helping.
		r.Post("/holdings", s.handleAgreeToHold)
		r.Get("/holdings", s.handleWhatThisMachineHolds)
		r.Post("/holdings/approve", s.handleApproveShare)
		r.Post("/holdings/stop", s.handleStopHolding)

		// Who holds a share of THIS identity's recovery — the other side of
		// holding, and the setting that makes any of it reachable.
		r.Get("/who-holds-this", s.handleGetWhoHoldsYourRecovery)
		r.Put("/who-holds-this", s.handleSetWhoHoldsYourRecovery)
		r.Post("/share-requests", s.handleReleaseShare)
	})
}

// recoveryMu guards building each Identity Agent's recovery service exactly
// once.
//
// Two requests arriving together both saw a nil field, both built a service
// over the same directory, both loaded the sessions, and the later assignment
// won — so a session written through one service was unreachable through the
// other and reported "not found" while sitting on disk. Handlers run
// concurrently, so this was reachable by two people, or one person and a
// retry.
var recoveryMu sync.Mutex

// Built per server rather than once per process.
//
// A package-level sync.Once binds whichever CoreServer ran first to the whole
// program: a second instance then serves the first one's holdings and writes
// its waiting clock into the first one's data directory. That is wrong in
// tests and worse in anything running two agents, and it is reached through an
// unauthenticated route.
var holderState sync.Map // *CoreServer -> *holderPair

type holderPair struct {
	once     sync.Once
	holdings *recovery.Holdings
	holder   *recovery.Holder
}

func (s *CoreServer) holderPairFor() *holderPair {
	v, _ := holderState.LoadOrStore(s, &holderPair{})
	pair := v.(*holderPair)
	pair.once.Do(func() {
		pair.holdings = &recovery.Holdings{DataDir: s.DataDir}
		pair.holder = &recovery.Holder{
			DataDir: s.DataDir,
			// How well established the person at THIS machine is, which is the
			// one authentication claim a holder can actually check — its own
			// agent measuring its own person, rather than a number arriving in
			// a request from somebody who chose it.
			WhoIsHere: func() authprovider.Result {
				res, err := s.recoveryService().Authenticator.Authenticate()
				if err != nil {
					// A provider that could not answer is not a provider that
					// found nothing. Unmeasured, which fails every minimum.
					return authprovider.Unmeasured(err.Error())
				}
				return res
			},
			Notify: func(identityAID string, first bool) {
				// Somebody is recovering an identity this machine helps
				// protect, and the owner is told.
				//
				// This is the property no other configuration has — a theft
				// becomes an event the owner hears about rather than one they
				// never do — so a log line was the wrong place for it. A log
				// line is not a warning; it is a warning nobody reads.
				log.Printf("[recovery] a share was asked for: identity=%s first=%v",
					identityAID, first)
				s.tellTheOwnerAShareWasAskedFor(identityAID)
			},
		}
	})
	return pair
}

// holdings is what this machine has agreed to hold for other identities.
func (s *CoreServer) holdings() *recovery.Holdings { return s.holderPairFor().holdings }

// shareHolder decides whether to release a share, and is the clock while it
// does.
func (s *CoreServer) shareHolder() *recovery.Holder { return s.holderPairFor().holder }

func (s *CoreServer) recoveryService() *recovery.Service {
	// Made once per Identity Agent, not once per process: a second one in
	// the same process (a test, or a core started again) would otherwise
	// be handed none.
	recoveryMu.Lock()
	defer recoveryMu.Unlock()
	if s.RecoveryService != nil {
		return s.RecoveryService
	}
	func() {
		s.RecoveryService = recovery.NewService(s.DataDir, s.DataStore, s.backupService())
		s.RecoveryService.RotateRestored = s.rotateTheRestoredIdentity
		s.RecoveryService.GiveTheOwnersTheVolume = s.addVolumeRecovery
		s.RecoveryService.HoldTheLists = s.holdTheLists
		s.RecoveryService.WhileNoSignInIsSaved = func(do func() error) error {
			browserKeysLock.Lock()
			defer browserKeysLock.Unlock()
			return do()
		}
		s.RecoveryService.CheckWitnessedLog = s.checkTheWitnessedLogBeforeARestore
		s.RecoveryService.AdoptWitnessedLog = s.adoptTheWitnessedLog
		s.RecoveryService.Kind = s.deviceKind()
		s.RecoveryService.SetAsideWhatThisMachinesSeedMade = s.setAsideWhatThisMachinesSeedMade
		s.RecoveryService.TheRestoreIsLive = func(string) {
			s.giveUpWhatWasSetAside()
			s.forgetTheRestoredMachinesSalt()
			s.theRelayNoLongerWaits()
			// What a start does with the lists it loads.
			s.restoreMintedPairwise()
			s.reviveAssetIdentities()
			s.settleTheCredentials()
		}
		s.RecoveryService.TheRestoreWasPutBack = func(string) {
			s.takeUpWhatWasSetAside()
			s.theEngineForgetsTheAssetsPutBack()
			s.logsShowed.forget()
			s.forgetTheLogSignersKey()
		}
		s.RecoveryService.RotationReceipted = s.restoredRotationIsReceipted
		s.RecoveryService.KeyIsElsewhere = func() bool {
			// One that somebody else rotated is rotated here by its recovery.
			_, _, err := s.theIdentityAndItsKey()
			return errors.Is(err, errKeyElsewhere) && !errors.Is(err, errRotatedElsewhere)
		}
		s.RecoveryService.TheRootSeedChanged = func() {
			if s.Vault != nil {
				s.Vault.ForgetKey()
			}
			// The log signer's key came from the root that is gone.
			s.forgetTheLogSignersKey()
		}
		// Sessions that were waiting out their window when this agent last
		// stopped. Loaded here rather than in a startup hook so it happens on
		// the first use of recovery however the agent was started — a session
		// that survives being written down and is not read back is no better
		// than one that was never written.
		if n, err := s.RecoveryService.LoadSessions(); err != nil {
			log.Printf("[recovery] could not read sessions waiting out their window: %v", err)
		} else if n > 0 {
			log.Printf("[recovery] %d recovery session(s) resumed after restart", n)
		}
	}()
	return s.RecoveryService
}

func (s *CoreServer) handleRecoveryVerify(w http.ResponseWriter, r *http.Request) {
	if s.refuseARestoreWhileBeingFounded(w) {
		return
	}
	// The archive travels in this body, so the bound is the archive's: the same
	// one the gate reads a signed request up to (signedBodyBounds).
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var req recovery.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if req.Mnemonic == "" {
		writeError(w, http.StatusBadRequest, "mnemonic required", "Provide seed phrase to decrypt archive")
		return
	}
	if req.ArchiveB64 == "" && req.ArchiveRef == "" {
		writeError(w, http.StatusBadRequest, "archive_b64 required", "Provide encrypted .iab archive")
		return
	}

	result, err := s.recoveryService().Verify(req)
	if err != nil {
		writeRefused(w, statusForAWordsRestoreRefused(err), "Verify failed", err)
		return
	}
	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleRecoveryStart(w http.ResponseWriter, r *http.Request) {
	if s.refuseARestoreWhileBeingFounded(w) {
		return
	}
	// The archive travels in this body, so the bound is the archive's: the same
	// one the gate reads a signed request up to (signedBodyBounds).
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var req recovery.StartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if req.Mnemonic == "" || (req.ArchiveB64 == "" && req.ArchiveRef == "") {
		writeError(w, http.StatusBadRequest, "Missing fields", "mnemonic and archive_b64 are required")
		return
	}

	sess, err := s.recoveryService().Start(req)
	if err != nil {
		writeRefused(w, statusForAWordsRestoreRefused(err), "Start failed", err)
		return
	}
	jsonreply.Write(w, http.StatusCreated, sess)
}

func (s *CoreServer) handleRecoveryGetSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sess, err := s.recoveryService().GetSession(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "Not found", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, sess)
}

func (s *CoreServer) handleRecoveryRotation(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")

	var req recovery.RotationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if err := recovery.ValidateRotationRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid rotation request", err.Error())
		return
	}
	// The session first: a rotation is not undone, so none is made for a
	// recovery that is not there to record it.
	if sess, err := s.recoveryService().GetSession(sessionID); err != nil {
		writeError(w, http.StatusNotFound, "Session not found", err.Error())
		return
	} else if sess.ApprovedTip != "" {
		// A restore by an owner's approval makes its own rotation, from the
		// tip the owner approved, and only its exchange carries it on.
		writeError(w, http.StatusConflict, "Carried on by its exchange", recovery.ErrDrivenByItsExchange.Error())
		return
	}

	if s.KeriDriver == nil {
		writeError(w, http.StatusServiceUnavailable, "KERI driver not available",
			"Rotate via /api/rotation on desktop, or via the embedded Go core on mobile, then record the result here")
		return
	}

	var rotResult recovery.RotationResult
	var result any
	if req.RawB64 != "" {
		// Prepared and signed by whoever holds the key: committed signed,
		// and as a recovery rotation where it follows an interaction it
		// keeps, superseding those after it.
		committed, ok := s.commitRecoveryRotation(w, req)
		if !ok {
			return
		}
		rotResult, result = committed, committed
	} else {
		if s.refuseAnIdentityNotOurOwn(w, req.Name) {
			return
		}
		if err := s.mayRotateHere(req.Name); err != nil {
			writeKeyNotHeldHere(w)
			return
		}
		// Carrying the post-quantum commitment, as every rotation does.
		rotated, err := s.rotateCarryingTheCommitment(req.Name, req.NewPublicKey, req.NewNextPublicKey)
		if errors.Is(err, errKeyElsewhere) {
			writeKeyNotHeldHere(w)
			return
		}
		if errors.Is(err, errTheOwnersNameTheMachinesKey) {
			writeTheOwnersNameTheMachinesKey(w)
			return
		}
		if refuseIfTheSeedDoesNotMakeTheKey(w, err) {
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Rotation failed", err.Error())
			return
		}
		if err := s.recordOwnRotation(rotated); err != nil {
			if refuseIfTheSeedDoesNotMakeTheKey(w, err) || refuseWhileARecoveryIsPutBack(w, err) {
				return
			}
			writeError(w, http.StatusInternalServerError, "Rotation failed", err.Error())
			return
		}
		rotResult = recovery.RotationResult{
			AID:            rotated.AID,
			NewPublicKey:   rotated.NewPublicKey,
			SequenceNumber: rotated.SequenceNumber,
		}
		result = rotated
	}
	sess, err := s.recoveryService().RecordRotation(sessionID, rotResult)
	if err != nil {
		writeError(w, http.StatusNotFound, "Session not found", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"session":         sess,
		"rotation_result": result,
	})
}

// activateRecovery finishes a recovery. A variable so a test can make it fail
// the way a real activation does on a machine that cannot hold the root seed,
// which would otherwise need a sealed archive built in another package.
var activateRecovery = func(s *CoreServer, id string, req recovery.ActivateRequest) (*recovery.Session, error) {
	return s.recoveryService().Activate(id, req)
}

func (s *CoreServer) handleRecoveryActivate(w http.ResponseWriter, r *http.Request) {
	if s.refuseARestoreWhileBeingFounded(w) {
		return
	}
	sessionID := chi.URLParam(r, "id")
	// The recovery phrase again. It is not held while the waiting period runs,
	// so the archive is opened here rather than kept open across two days.
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var req recovery.ActivateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Said plainly rather than swallowed. A malformed body used to fall
		// through to "the recovery phrase is needed again", which sends
		// somebody hunting for their phrase over a broken request.
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	sess, err := activateRecovery(s, sessionID, req)
	if err != nil {
		// The status comes from statusForActivateError alone, so the handler
		// and the function the tests pin cannot drift apart. A held recovery
		// keeps its own status (a client must tell it from a mistyped phrase,
		// and its "until" and "approvals" are in the message), and a machine
		// that cannot hold the root seed is 412, not a bad request.
		status := statusForActivateError(err)
		title := "Could not complete this recovery"
		switch {
		case secureenclave.IsRootSeedRefusal(err):
			title = rootSeedRefusalTitle
		case status == http.StatusConflict && !isNeedsShares(err):
			switch err.(type) {
			case *recovery.ErrCancelWindowActive:
				title = "Cancel window active"
			case *recovery.ErrHeldForDuress:
				title = "Held"
			}
		case status == http.StatusPreconditionFailed:
			title = "Rotation required"
		case status == http.StatusForbidden:
			title = "Not authenticated"
		}
		if secureenclave.IsRootSeedRefusal(err) {
			writeRootSeedRefused(w, err.Error())
			return
		}
		// A wait and a refusal on duplicity carry what a screen needs to say
		// them, beside the sentence.
		var waiting *recovery.ErrWaitingForWitnesses
		var dup *recovery.ErrDuplicitousHistory
		switch {
		case errors.As(err, &waiting):
			jsonreply.Write(w, status, map[string]any{"error": "Waiting for the witnesses",
				"details": err.Error(), "waiting_for": waiting.WaitingForWitnesses})
			return
		case errors.As(err, &dup):
			jsonreply.Write(w, status, map[string]any{"error": "Duplicitous key log",
				"details": err.Error(), "duplicity": dup.Duplicity})
			return
		}
		var owned *recovery.ErrOwnershipChangedSinceBackup
		var cannot *recovery.ErrRestoreCannotFinish
		var keysMoved *recovery.ErrKeysMovedSinceBackup
		var theOwners *recovery.ErrTheOwnersMustSign
		switch {
		case errors.As(err, &owned):
			jsonreply.Write(w, status, map[string]any{"error": "Ownership changed after this backup",
				"details": err.Error(), "ownership_changed": owned})
			return
		case errors.As(err, &keysMoved):
			jsonreply.Write(w, status, map[string]any{"error": "Keys moved since this backup",
				"code": "keys_moved_since_this_backup", "details": err.Error(), "keys_moved_since_this_backup": keysMoved})
			return
		case errors.As(err, &cannot):
			jsonreply.Write(w, status, map[string]any{"error": "This restore cannot finish here",
				"details": err.Error(), "cannot_finish": cannot.WaitingForWitnesses})
			return
		case errors.As(err, &theOwners):
			jsonreply.Write(w, status, map[string]any{"error": "The owners must sign this restore's rotation",
				"code": theOwners.Code, "details": err.Error()})
			return
		}
		writeRefused(w, status, title, err)
		return
	}
	jsonreply.Write(w, http.StatusOK, sess)
}

func (s *CoreServer) handleRecoveryRetrieve(w http.ResponseWriter, r *http.Request) {
	var req recovery.RetrieveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	resp, err := s.recoveryService().Retrieve(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Retrieve failed", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handleRecoveryRootAIDRotation(w http.ResponseWriter, r *http.Request) {
	// Named a rotation and it MINTS A NEW ROOT: a fresh identity at sequence
	// zero, with its own inception event, created on this machine. Whatever it
	// is called, it is a founding, and the name is exactly why it was missed.
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	if !recovery.RootAIDRotationAvailable() {
		writeError(w, http.StatusServiceUnavailable, "Root-AID rotation not available",
			"Break-glass root-AID rotation is gated pending security review of the signed old-root delegation anchor")
		return
	}
	if !recovery.RootAIDRotationSigned {
		writeError(w, http.StatusServiceUnavailable, "Root-AID rotation not available",
			"Break-glass root-AID rotation writes events that are not yet signed by their keys, "+
				"so it is refused before anything is made")
		return
	}
	// Three signed events: the bound is theirs, as the prepare route's is one's.
	r.Body = http.MaxBytesReader(w, r.Body, maxRootRotationBody)
	var req recovery.RootAIDRotationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if req.RecoverySessionID == "" {
		writeError(w, http.StatusBadRequest, "Invalid request", "recovery_session_id is required")
		return
	}
	// The session first, as the recovery rotation does: a new root is not
	// undone, so none is founded for a recovery that is not there to record it.
	if _, err := s.recoveryService().GetSession(req.RecoverySessionID); err != nil {
		writeError(w, http.StatusNotFound, "Session not found", err.Error())
		return
	}
	c, ok := s.committer(w)
	if !ok {
		return
	}
	if s.DataStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Store not available", "identity store is required")
		return
	}
	// A founding is made one at a time, as /api/events/commit makes one.
	s.founding.Lock()
	defer s.founding.Unlock()
	oldRootAID, ok := s.theNewRootMayBeFounded(w, req)
	if !ok {
		return
	}

	var watcherHints []string
	if s.WatcherService != nil {
		// Read before anything is founded: they are told of the new root, once.
		var err error
		if watcherHints, err = s.WatcherService.WatcherHints(); err != nil {
			writeError(w, http.StatusInternalServerError, "The watchers to tell could not be read", err.Error())
			return
		}
	}

	// Each event goes through the one commit path, signed. The old root's is
	// also sent to its own witnesses by name: once the identity record moves
	// to the new root, the identity-wide witnessing no longer reaches it.
	commit := func(raw []byte, sigs []string) error {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return err
		}
		// Each event is of the log it extends, whichever identity is kept here
		// by now: the rotation is of the old root after the record has moved to
		// the new one, as it is when a repeat finishes the run.
		name := ev.Identifier
		if ev.Ilk == "icp" {
			name = ""
		}
		res, err := s.commitAndNote(c, name, raw, ev, sigs)
		if err != nil {
			return err
		}
		if res.Status != "recorded" && res.Status != "already_recorded" {
			return fmt.Errorf("it is %s, so it was not added", res.Status)
		}
		if keeper, ok := s.KeriDriver.(drivers.KELKeeper); ok && ev.Ilk == "rot" {
			s.inBackground(func(context.Context) { s.witnessLogOf(keeper, ev.Identifier, true) })
		}
		return nil
	}
	result, err := recovery.RotateRootAID(req, commit, s.DataStore, s.DataDir, watcherHints)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Root-AID rotation failed", err.Error())
		return
	}
	s.theMessagingKeysAreTheNewRoots(req, oldRootAID, result.NewRootAID)
	// The run's end: its root map entry is written, so the old root is now a
	// root moved on from and its witnesses are brought up to date for it.
	s.inBackground(func(context.Context) { s.witnessOwnLog() })
	jsonreply.Write(w, http.StatusOK, result)
}

// handleRecoveryRootAIDPrepare builds the three events of a break-glass root
// rotation and adds none of them, for the app that holds the root keys to
// check and sign (ADR-061 section 3).
func (s *CoreServer) handleRecoveryRootAIDPrepare(w http.ResponseWriter, r *http.Request) {
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	if !recovery.RootAIDRotationAvailable() || !recovery.RootAIDRotationSigned {
		writeError(w, http.StatusServiceUnavailable, "Root-AID rotation not available",
			"Break-glass root-AID rotation is gated pending security review of the signed old-root delegation anchor")
		return
	}
	c, ok := s.committer(w)
	if !ok {
		return
	}
	if s.DataStore == nil {
		writeError(w, http.StatusServiceUnavailable, "Store not available", "identity store is required")
		return
	}
	// One at a time with the rotation route, which holds this lock for a whole
	// run: a prepare must not judge a run "not landed" while that run is between
	// keeping its request and committing its rotation.
	s.founding.Lock()
	defer s.founding.Unlock()
	// A rotation begun and not finished is finished, not begun again, once its
	// rotation is in the old root's log: a second set prepared after it would
	// leave two roots the old root's log authorises. A run that stopped before
	// its rotation landed has authorised nothing, so it is dropped and another
	// may be prepared, which keeps a run that can never land from blocking the
	// identity for good.
	if own, _ := s.DataStore.GetIdentity(); own != nil {
		run, err := recovery.UnfinishedRootAIDRotation(s.DataDir, own.AID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "The rotations begun could not be read", err.Error())
			return
		}
		if run != nil {
			events, err := s.DataStore.GetEvents(run.OldRootAID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "The old root's log could not be read", err.Error())
				return
			}
			if !run.RotationLanded(events) {
				if err := recovery.DropUnfinishedRootAIDRotation(s.DataDir, *run); err != nil {
					writeError(w, http.StatusInternalServerError, "The unfinished rotation could not be dropped", err.Error())
					return
				}
				run = nil
			}
		}
		if run != nil {
			writeError(w, http.StatusConflict, "A break-glass rotation of this identity was begun and not finished",
				"Send the same signed request again to finish it; no new one is prepared until it is done. This agent keeps it, "+
					"and offers it back to the owner as \"unfinished\" at GET /api/recovery/root-aid-rotation/status, for the old root "+
					run.OldRootAID+".")
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxKeyEventBody)
	var req recovery.PrepareRootAIDRotationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	// The new root is founded as an ordinary founding is (POST
	// /api/events/prepare): the same preparation, and the same gate except for
	// the identity kept here, which it replaces.
	founding := prepareEventRequest{T: "icp", K: req.NewRoot.K, Kt: one, N: req.NewRoot.N, Nt: one,
		A: req.NewRoot.A, OwnerAID: req.NewRoot.OwnerAID, B: req.NewRoot.B, Bt: req.NewRoot.Bt}
	if founding.B == nil {
		// Unless the app names others, the new root keeps the old root's witnesses.
		founding.B, founding.Bt = s.witnessesOfTheIdentityKept(founding.Bt)
	}
	if founding.OwnerAID == "" {
		// And its owner: a new root that named none would drop the owner of an
		// owned identity, which a core that does not require one would not notice.
		owner, err := s.ownerOfTheIdentityKept()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Could not read the owner of the identity kept here", err.Error())
			return
		}
		founding.OwnerAID = owner
	}
	pr, err := founding.engineRequest()
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid witness threshold", err.Error())
		return
	}
	pr, ok = s.foundingRequest(w, founding, pr, true)
	if !ok {
		return
	}
	prepared, err := recovery.PrepareRootAIDRotation(req, pr, c, s.DataStore)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Root-AID rotation could not be prepared", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, prepared)
}

// ownerOfTheIdentityKept is the owner the identity kept here was founded with,
// if its founding names one: the owner seal is written into the inception event. An
// error means that the owner is not known, not that there is none.
func (s *CoreServer) ownerOfTheIdentityKept() (string, error) {
	own, err := s.DataStore.GetIdentity()
	if err != nil || own == nil {
		return "", err
	}
	events, err := s.DataStore.GetEvents(own.AID)
	if err != nil || len(events) == 0 {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	if err != nil {
		return "", err
	}
	return ownerNamedIn(raw), nil
}

// maxRootRotationBody bounds a break-glass rotation: three signed events, each
// as large as a prepared or committed one may be.
const maxRootRotationBody = 3 * maxKeyEventBody

var one = json.RawMessage(`"1"`)

// witnessesOfTheIdentityKept are the witnesses and threshold the identity kept
// here names now, for a new root that is to keep them. bt, if the app named a
// threshold, is kept as it named it.
func (s *CoreServer) witnessesOfTheIdentityKept(bt *json.RawMessage) ([]string, *json.RawMessage) {
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	own, err := s.DataStore.GetIdentity()
	if !ok || err != nil || own == nil {
		return nil, bt
	}
	witnesses, toad, err := keeper.WitnessConfig(own.AID)
	if err != nil || len(witnesses) == 0 {
		return nil, bt
	}
	if bt == nil {
		threshold := json.RawMessage(fmt.Sprintf("%q", fmt.Sprintf("%x", toad)))
		bt = &threshold
	}
	return witnesses, bt
}

// theNewRootMayBeFounded applies to the new root of a break-glass rotation
// what a founding is held to when it is committed: the founding gate itself
// (mayFound, as /api/events/commit applies it to an icp), and the messaging
// keyset it anchors being one this Identity Agent holds. The keyset the app
// handed over while the old root was kept here is held aside as the old root's
// replacement; it is held for the new root's founding instead, and only once
// the request has passed every other check, so a refused request writes
// nothing. The caller holds s.founding. A refusal is answered here, before
// anything is written; ok is false then.
func (s *CoreServer) theNewRootMayBeFounded(w http.ResponseWriter, req recovery.RootAIDRotationRequest) (oldRootAID string, ok bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(req.NewRootFounding.RawB64)
	if err != nil {
		return "", true // the rotation's own checks refuse what is not the event
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "icp" {
		return "", true
	}
	if !s.mayFound(w, ownerNamedIn(raw), true) {
		return "", false
	}
	oldRootAID, err = recovery.CheckRootAIDRotation(req, s.DataStore)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Root-AID rotation failed", err.Error())
		return "", false
	}
	if len(messagingAnchorsIn(raw)) > 1 {
		title, detail := s.unheldKeySetRefusal(raw, ev.Identifier)
		writeError(w, http.StatusBadRequest, title, detail)
		return "", false
	}
	for _, anchor := range messagingAnchorsIn(raw) {
		if held, _ := s.keySetAnchorHeld(ev.Identifier, anchor); held {
			continue // an earlier run filed it under the new root
		}
		if held, _ := s.keySetAnchorHeld(pendingKeySetLabel(anchor), anchor); held {
			continue
		}
		if held, _ := s.keySetAnchorHeld(pendingReplacementLabel(oldRootAID), anchor); !held {
			continue // not held anywhere: refused below
		}
		ks, err := s.keySetFor(pendingReplacementLabel(oldRootAID))
		if err == nil {
			err = s.putKeySet(pendingKeySetLabel(anchor), ks)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "The messaging keys could not be kept", err.Error())
			return "", false
		}
	}
	if title, detail := s.unheldKeySetRefusal(raw, ev.Identifier); title != "" {
		writeError(w, http.StatusBadRequest, title, detail)
		return "", false
	}
	return oldRootAID, true
}

// theMessagingKeysAreTheNewRoots is what a finished rotation leaves of the
// keyset handed over: filed under the new root, with no copy waiting for a
// founding that is done and no replacement still held for the old root.
func (s *CoreServer) theMessagingKeysAreTheNewRoots(req recovery.RootAIDRotationRequest, oldRootAID, newRootAID string) {
	raw, err := base64.StdEncoding.Strict().DecodeString(req.NewRootFounding.RawB64)
	if err != nil {
		return
	}
	for _, anchor := range messagingAnchorsIn(raw) {
		if held, _ := s.keySetAnchorHeld(newRootAID, anchor); !held {
			continue
		}
		_ = s.forgetKeySet(pendingKeySetLabel(anchor))
		_ = s.forgetKeySet(pendingReplacementLabel(oldRootAID))
	}
}

func (s *CoreServer) handleRecoveryRootAIDStatus(w http.ResponseWriter, r *http.Request) {
	resp := map[string]interface{}{
		"available": recovery.RootAIDRotationAvailable(),
		"message":   "break-glass root-AID rotation requires an old-root signed rot event sealing the new inception SAID; gated pending security review",
	}
	if s.DataDir != "" {
		if m, err := recovery.LoadRootAIDMap(s.DataDir); err == nil && len(m.Entries) > 0 {
			resp["rotation_count"] = len(m.Entries)
			last := m.Entries[len(m.Entries)-1]
			resp["last_rotation_at"] = last.RotatedAt
			resp["current_root_aid"] = last.NewRootAID
		}
	}
	// The signed requests of runs begun and not finished are the owner's: an
	// app that lost its copy sends one again to finish its run.
	if s.theOwnerAsks(r) {
		unfinished, err := recovery.RunningRootAIDRotations(s.DataDir)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "The rotations begun could not be read", err.Error())
			return
		}
		if len(unfinished) > 0 {
			resp["unfinished"] = unfinished
		}
	}
	jsonreply.Write(w, http.StatusOK, resp)
}

// maxRecoveryBody bounds what a recovery request can make this agent hold.
//
// The archive routes are the large ones; a phrase and a passphrase are not. The
// backup side limits its upload and these did not, which is the same omission
// in the same package.
const maxRecoveryBody = 512 << 20 // 512 MiB, enough for an archive body

// handleRecoveryCancel stops a recovery during its window.
//
// No recovery phrase is asked for, deliberately. The window exists so somebody
// who did NOT start the recovery can stop it, and requiring the phrase would
// mean only the person who started it could.
func (s *CoreServer) handleRecoveryCancel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sess, err := s.recoveryService().Cancel(id)
	var begun *recovery.ErrHasBegun
	if errors.As(err, &begun) {
		// One that has begun is ended by whoever may abandon it, and nobody
		// else.
		if !s.mayAbandonARestore(r) {
			writeError(w, http.StatusForbidden, "Not the owner",
				"a restore that has begun is ended by the owner, never by a machine acting for them")
			return
		}
		sess, err = s.recoveryService().EndBegun(id)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "Could not cancel this recovery", err.Error())
		return
	}
	s.startWhatWasHeld() // a put-back that a cancel ended held it
	jsonreply.Write(w, http.StatusOK, sess)
}

func (s *CoreServer) handleGetRestoreWait(w http.ResponseWriter, r *http.Request) {
	jsonreply.Write(w, http.StatusOK, s.recoveryService().LoadRestoreWait())
}

// handlePutRestoreWait records whether a restore started here waits out a
// cancel window before it may be activated. It applies to restores started
// after it.
func (s *CoreServer) handlePutRestoreWait(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var choice recovery.RestoreWait
	if err := json.NewDecoder(r.Body).Decode(&choice); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if err := s.recoveryService().SaveRestoreWait(choice); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record the choice", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, choice)
}

func (s *CoreServer) handleGetDuressPolicy(w http.ResponseWriter, r *http.Request) {
	jsonreply.Write(w, http.StatusOK, s.recoveryService().LoadDuressPolicy())
}

// handlePutDuressPolicy records what an identity wants to happen when somebody
// may be being forced.
//
// A policy that cannot be satisfied is refused here rather than stored, so the
// moment somebody discovers they locked themselves out is not their recovery.
func (s *CoreServer) handlePutDuressPolicy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var p recovery.DuressPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if err := s.recoveryService().SaveDuressPolicy(p); err != nil {
		writeError(w, http.StatusBadRequest, "That setting would not work", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, s.recoveryService().LoadDuressPolicy())
}

// handleRecoveryListSessions answers what recoveries are in progress.
//
// So an app can offer to resume one. A recovery that survives the agent
// restarting but not the screen closing is not something anybody can actually
// wait out.
func (s *CoreServer) handleRecoveryListSessions(w http.ResponseWriter, r *http.Request) {
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"sessions": s.recoveryService().InProgress(),
	})
}

// statusForAWordsRestoreRefused is the status a refused check or start of a
// restore by the words answers: 409 where the words do not restore this at
// all, because the device is a machine or the identity has owners, whose
// restore an owner approves instead; 422 for any other refusal.
func statusForAWordsRestoreRefused(err error) int {
	switch recovery.RefusalCode(err) {
	case recovery.CodeTheOwnersApproveThisRestore, recovery.CodeAnotherRecoveryIsUnderWay:
		return http.StatusConflict
	}
	return http.StatusUnprocessableEntity
}

// statusForActivateError says which refusal this is.
//
// Lifted out of the handler so it can be tested, and so the two cannot drift.
// None of these is a server fault: each is a true statement about the request
// or about where the recovery has got to, and somebody reading it should be
// able to act on it.
func statusForActivateError(err error) int {
	// Needing shares is not a bad request. It is the archive working as
	// designed, and a client has to be able to tell it from a mistyped phrase
	// — which is what 400 already means here.
	var needs *backup.ErrNeedsShares
	if errors.As(err, &needs) {
		return http.StatusConflict
	}
	if secureenclave.IsRootSeedRefusal(err) {
		return http.StatusPreconditionFailed
	}
	var puttingBack *recovery.ErrPuttingBack
	if errors.Is(err, recovery.ErrDrivenByItsExchange) || errors.Is(err, recovery.ErrRootSeedNotHeld) || errors.As(err, &puttingBack) {
		return http.StatusConflict
	}
	// This device does not take this restore: it is the wrong kind of device,
	// it holds a root seed the restore does not replace, or the archive's
	// seed does not make its identity's key. Each has its code.
	switch recovery.RefusalCode(err) {
	case recovery.CodeNotOnThisKindOfDevice, recovery.CodeADifferentSeedIsHeld, recovery.CodeSeedDoesNotMakeThisKey,
		recovery.CodeAnotherIdentityIsHeld, recovery.CodeTheWordsHeldDoNotMakeThisSeed, recovery.CodeTheOwnersApproveThisRestore,
		recovery.CodeAnotherRecoveryIsUnderWay:
		return http.StatusConflict
	}
	switch err.(type) {
	case *recovery.ErrCancelWindowActive:
		return http.StatusConflict
	case *recovery.ErrRotationMandatory:
		return http.StatusPreconditionFailed
	case *recovery.ErrHeldForDuress:
		return http.StatusConflict
	case *recovery.ErrNotAuthenticated:
		return http.StatusForbidden
	case *recovery.ErrDuplicitousHistory, *recovery.ErrOwnershipChangedSinceBackup, *recovery.ErrRestoreCannotFinish,
		*recovery.ErrKeysMovedSinceBackup, *recovery.ErrTheOwnersMustSign:
		return http.StatusConflict
	case *recovery.ErrWaitingForWitnesses:
		return http.StatusServiceUnavailable
	}
	if errors.Is(err, recovery.ErrActivationInProgress) {
		return http.StatusConflict
	}
	switch err.(type) {
	default:
		return http.StatusBadRequest
	}
}

func isNeedsShares(err error) bool {
	var needs *backup.ErrNeedsShares
	return errors.As(err, &needs)
}

// --- holding a share for somebody else's identity -------------------------

// handleAgreeToHold takes on a share for another identity and answers with the
// public key to seal it to.
//
// The keypair is made here, by the machine that will have to use it, and only
// the public half goes back. If the asking agent generated it instead, the
// machine that wrote the backup would once have held every key needed to open
// it.
func (s *CoreServer) handleAgreeToHold(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var req recovery.AgreeToHold
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	agreed, err := s.holdings().Agree(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "This machine cannot hold that", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, agreed)
}

// handleWhatThisMachineHolds lists what somebody has taken on, without keys.
func (s *CoreServer) handleWhatThisMachineHolds(w http.ResponseWriter, r *http.Request) {
	held, err := s.holdings().All()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read what this machine holds", err.Error())
		return
	}
	asked, err := s.shareHolder().WhatHasBeenAsked()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read what has been asked", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"holding": held,
		"asked":   asked,
	})
}

// handleReleaseShare is a recovering machine asking for a share back.
//
// Unauthenticated by design, and the reason is the sealed share it carries:
// opening that needs a private key only this machine has, and holding it at
// all means the caller opened a bootstrap envelope, which needed the recovery
// words. So the request authenticates itself with something no stranger can
// forge, and everything that cannot be opened gets one answer.
func (s *CoreServer) handleReleaseShare(w http.ResponseWriter, r *http.Request) {
	// Kilobytes, not the half a gigabyte the rest of recovery allows. This
	// route is unauthenticated, so anybody at all can post to it, and a share
	// request is an identifier, a name and a sealed 32-byte secret. Reading
	// megabytes from a stranger before deciding anything is work they get for
	// free.
	r.Body = http.MaxBytesReader(w, r.Body, maxShareRequestBody)
	var req struct {
		IdentityAID string             `json:"identity_aid"`
		HolderID    string             `json:"holder_id"`
		Sealed      backup.SealedShare `json:"sealed_share"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}

	holding, err := s.holdings().Find(req.IdentityAID, req.HolderID)
	if err != nil || holding == nil {
		// Byte-for-byte the answer a share sealed to somebody else gets.
		// Anything that distinguishes them turns this route into a way for a
		// stranger to enumerate whose backups this machine helps protect.
		writeError(w, http.StatusForbidden, "This share was not released",
			notSealedToThisHolder)
		return
	}

	share, err := s.shareHolder().Release(*holding, req.Sealed, time.Now())
	if err != nil {
		writeShareRefusal(w, err)
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]string{"share_b64": backup.EncodeB64(share)})
}

// handleStopHolding is somebody deciding they no longer want to hold a share.
//
// Agreeing to hold part of a recovery is a commitment, and a commitment with
// no way out is not one somebody can make freely. Every share sealed to this
// key stops being openable, so whoever was being helped needs a fresh backup —
// which the answer says, because a holder quietly disappearing is the failure
// nobody finds out about until a recovery.
func (s *CoreServer) handleStopHolding(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxShareRequestBody)
	var req struct {
		IdentityAID string `json:"identity_aid"`
		HolderID    string `json:"holder_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if err := s.holdings().Forget(req.IdentityAID, req.HolderID); err != nil {
		writeError(w, http.StatusInternalServerError, "That could not be given up", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]string{
		"stopped_holding": req.HolderID,
		"tell_them": "Every backup already sealed to this machine can no longer be opened " +
			"by it. Whoever this was helping needs to take a fresh backup.",
	})
}

// tellTheOwnerAShareWasAskedFor puts a share request in front of somebody.
//
// Written where the owner already looks rather than into a log: the whole
// value of a holder being asked is that the person it protects finds out
// early enough to stop it, and a line in a server log does not reach them.
//
// A failure here does not fail the request. The holder still recorded the ask
// and still waits, and refusing to answer because a notification could not be
// written would turn a delivery problem into a broken recovery.
func (s *CoreServer) tellTheOwnerAShareWasAskedFor(identityAID string) {
	if s.DataStore == nil {
		return
	}
	if err := s.DataStore.SaveNotification(store.Notification{
		ID:       "share-asked-" + uuid.NewString(),
		Kind:     "recovery.share_requested",
		Severity: "warning",
		Title:    "Somebody is recovering an identity you hold part of",
		Body: "A machine asked this one for its share of a recovery. If this is not " +
			"something you expected, tell whoever this identity belongs to — they may " +
			"not know their recovery words have been used.",
		Payload: identityAID,
		Status:  "unread",
	}); err != nil {
		log.Printf("[recovery] a share was asked for and the owner could not be told: %v", err)
	}
}

// notSealedToThisHolder is the one answer every unopenable request gets.
//
// One string, used from both places, because two messages that mean "no" and
// differ by a word are a way to tell what a machine holds.
const notSealedToThisHolder = "this share was not sealed to this holder"

// maxShareRequestBody bounds what an unauthenticated caller may send.
const maxShareRequestBody = 64 << 10

// handleApproveShare records that a person said yes to a recovery.
func (s *CoreServer) handleApproveShare(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRecoveryBody)
	var req struct {
		IdentityAID string `json:"identity_aid"`
		HolderID    string `json:"holder_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	if err := s.shareHolder().Approve(req.IdentityAID, req.HolderID, time.Now()); err != nil {
		writeError(w, http.StatusBadRequest, "That could not be approved", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeShareRefusal answers a refusal in a way a screen can act on.
//
// Being held and being refused are different things and must not arrive as the
// same status, or no client can tell "come back on Tuesday" from "this will
// never work".
func writeShareRefusal(w http.ResponseWriter, err error) {
	var held *recovery.ErrHeldForWait
	if errors.As(err, &held) {
		jsonreply.Write(w, http.StatusConflict, map[string]interface{}{
			"error":         "This share is being held",
			"detail":        err.Error(),
			"release_after": held.Until.UTC().Format(time.RFC3339),
		})
		return
	}
	var approval *recovery.ErrNeedsApproval
	if errors.As(err, &approval) {
		writeError(w, http.StatusConflict, "This share is waiting to be approved", err.Error())
		return
	}
	writeError(w, http.StatusForbidden, "This share was not released", err.Error())
}

// commitRecoveryRotation commits a recovery's rotation that the identity's key
// holder prepared and signed, through the one commit path.
func (s *CoreServer) commitRecoveryRotation(w http.ResponseWriter, req recovery.RotationRequest) (recovery.RotationResult, bool) {
	c, ok := s.committer(w)
	if !ok {
		return recovery.RotationResult{}, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(req.RawB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "raw_b64 is not the event", err.Error())
		return recovery.RotationResult{}, false
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "rot" {
		writeError(w, http.StatusBadRequest, "That is not a rotation", fmt.Sprint(err))
		return recovery.RotationResult{}, false
	}
	own, err := s.DataStore.GetIdentity()
	if err != nil || own == nil || own.AID != ev.Identifier {
		writeError(w, http.StatusBadRequest, "That is not this Identity Agent's identity",
			"a recovery rotates the identity kept here")
		return recovery.RotationResult{}, false
	}
	res, ok := s.commitOwnEvent(w, c, own.AID, raw, ev, req.Sigs)
	if !ok {
		return recovery.RotationResult{}, false
	}
	switch res.Status {
	case "recorded", "already_recorded":
	default:
		// Not yet added, so the recovery's rotation is not done: said as the
		// commit route says it, and nothing is recorded against the session.
		jsonreply.Write(w, http.StatusAccepted, map[string]any{"status": res.Status, "s": fmt.Sprintf("%x", res.SN),
			"d": res.SAID, "signed": res.Signed, "keys": res.Keys, "expires": res.Expires.UTC().Format(time.RFC3339)})
		return recovery.RotationResult{}, false
	}
	return recovery.RotationResult{AID: own.AID, NewPublicKey: drivers.SigningKeyOfRaw(raw), SequenceNumber: res.SN}, true
}

// rotateTheRestoredIdentity makes the recovery rotation of the identity a
// restore has just written, where this Identity Agent holds its key: the key
// log is handed to the engine from the store, the key the last establishment
// event committed to is derived from the restored root seed and revealed, a
// fresh pair is committed to with the post-quantum commitment, and the
// rotation is recorded and sent to the witnesses as every rotation this
// Identity Agent makes of its own identity is (recordOwnRotation). An
// organisation whose owners name its keys is rotated as they name it
// (aRecoveryRotationTheOwnersName).
func (s *CoreServer) rotateTheRestoredIdentity(aid string, with recovery.RotateWith) (*recovery.RotationResult, error) {
	if s.KeriDriver == nil {
		return nil, fmt.Errorf("this Identity Agent has no KERI engine to rotate with")
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		return nil, fmt.Errorf("the restored key log could not be handed to the engine: %w", err)
	}
	// An organisation whose owners name its keys is rotated by them, with
	// the machine's new key (ADR-087 Amendment 6, rule 9).
	if kel, err := s.KeriDriver.GetKel(aid); err == nil && kel != nil {
		if owners, ok := ownersWhoNameTheMachinesKey(kel.KEL); ok {
			return s.aRecoveryRotationTheOwnersName(aid, owners, with)
		}
	}
	// This rotation is what recovers, on this device, an identity somebody
	// else rotated: the mark that stops the device does not stop it.
	done, err := s.recoversTheIdentityHere(aid)
	if err != nil {
		return nil, err
	}
	defer done()
	if s.keyIsElsewhere() {
		return nil, recovery.ErrKeyHeldElsewhere
	}
	keys, err := s.ownRotationKeys()
	if errors.Is(err, errKeyElsewhere) {
		return nil, recovery.ErrKeyHeldElsewhere
	}
	if err != nil {
		return nil, err
	}
	rotated, err := s.rotateCarryingTheCommitment(aid, keys.Current, keys.Next)
	if errors.Is(err, errKeyElsewhere) {
		return nil, recovery.ErrKeyHeldElsewhere
	}
	if err != nil {
		return nil, err
	}
	if err := s.recordOwnRotation(rotated); err != nil {
		return nil, err
	}
	return &recovery.RotationResult{
		AID:            rotated.AID,
		NewPublicKey:   rotated.NewPublicKey,
		SequenceNumber: rotated.SequenceNumber,
		RotatedAt:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// restoreWitnessWait bounds how long one activation waits for the witnesses to
// take and receipt the restored identity's rotation before it answers that it
// is waiting.
var restoreWitnessWait = 20 * time.Second

// restoredRotationIsReceipted sends the restored identity's log to the
// witnesses it names, as its own log is always sent (sendLogToWitnesses), and
// answers whether they now hold it, the rotation included, with receipts to
// its threshold (witness.Corroborate). An identity that names no witnesses
// has nobody to wait for.
func (s *CoreServer) restoredRotationIsReceipted(aid string) (bool, string, error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return false, "", fmt.Errorf("the restored key log could not be read: %w", err)
	}
	if len(events) == 0 {
		// Nothing restored is nothing receipted.
		return false, "", fmt.Errorf("this machine holds no key log of %s", aid)
	}
	presented := ownLogForVerification(events)
	keys := witness.WitnessKeysInForce(presented)
	if len(keys) == 0 {
		return true, "", nil
	}
	// The witnesses in force at the end of the log and the threshold its last
	// establishment event set, both read from the log itself.
	if before := s.askTheWitnesses(aid, presented); before.Corroborated() {
		return true, "", nil
	} else if s.WitnessService != nil {
		ctx, cancel := context.WithTimeout(context.Background(), restoreWitnessWait)
		s.sendLogToWitnesses(ctx, aid, keys, before.Required)
		cancel()
	}
	c := s.askTheWitnesses(aid, presented)
	if c.Corroborated() {
		return true, "", nil
	}
	if c.Contradicted {
		return false, "", &recovery.ErrAnotherHistoryIsHeld{Why: c.Why}
	}
	return false, "", &recovery.ErrWaitingForWitnesses{WaitingForWitnesses: recovery.WaitingForWitnesses{
		For: "receipts", Named: c.Designated, Answered: c.Held, Needed: c.Required,
		Reason: fmt.Sprintf("the rotation this recovery made is held with receipts by %d of the %d "+
			"witnesses this identity names, and %d must hold it. It is being sent again; ask again shortly",
			c.Held, c.Designated, c.Required)}}
}

// mayAbandonARestore is whether r asks as somebody who may end a restore that
// has begun: the owner, by a signature the gate already checked and spent, or
// as the person at this computer; never a controller acting for them.
func (s *CoreServer) mayAbandonARestore(r *http.Request) bool {
	_, aController := TheControllerThatAsked(r)
	return !aController && (theGateAdmittedTheOwner(r) || s.isOwner(r))
}

// handleRecoveryAbandon ends a restore that has begun and not finished and puts
// back what its import replaced (recovery.Service.Abandon). The owner only:
// the person at this computer, or an owner proving it by signing. Never a
// controller, which the gate would otherwise admit, since abandoning removes
// an identity's key material.
func (s *CoreServer) handleRecoveryAbandon(w http.ResponseWriter, r *http.Request) {
	if !s.mayAbandonARestore(r) {
		writeError(w, http.StatusForbidden, "Not the owner",
			"a restore is abandoned by the owner, never by a machine acting for them")
		return
	}
	id := chi.URLParam(r, "id")
	abandoned := ""
	if sess, gerr := s.recoveryService().GetSession(id); gerr == nil {
		abandoned = sess.IdentityAID
	}
	// The restore and the owners' ceremony it opened are abandoned in one
	// step, under the ceremony's lock, so no rotation completes for a restore
	// that is then put back, and a refused abandon leaves the ceremony as it
	// was.
	why, err := s.abandonTheRestoreAndItsCeremony(id)
	if why != "" {
		writeError(w, http.StatusConflict, "Cannot abandon this restore", why)
		return
	}
	s.forgetWhatIsBeingPutBack(id, abandoned)
	var cannot *recovery.ErrCannotAbandon
	switch {
	case err == nil:
		// In memory too: the engine the restore handed the identity's key log
		// to stops serving it and signing for it.
		s.forgetInTheEngine(abandoned)
		// The salt of the key the restore named for this machine goes.
		s.forgetTheRestoredMachinesSalt()
		s.startWhatWasHeld()
		jsonreply.Write(w, http.StatusOK, map[string]any{"abandoned": true})
	case errors.As(err, &cannot):
		writeError(w, http.StatusConflict, "Cannot abandon this restore", err.Error())
	case strings.Contains(err.Error(), "not found"):
		writeError(w, http.StatusNotFound, "Not found", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "Could not abandon this restore", err.Error())
	}
}
