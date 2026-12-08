package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/endpointrecord"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/login"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// The owner's device founds a machine's Identity Agent (ADR-087 decisions 5,
// 6, 7, 11 and 14, and Amendment 1).
//
// It writes the attempt down before it sends anything, and each step before it
// takes it, so a device that stops anywhere resumes from what it wrote. The
// steps: take the machine's offer and check its attestation; sign and send the
// request to prepare; check the prepared inception in full; keep the bytes it
// checked; anchor them in the owner identity's own key log; present that log
// at commit; have the address prove it holds M's key; check both logs; and
// record the machine with its standing, anchored or confirmed.
//
// A lost answer is not a failed founding. When the device does not hear the
// result of a commit, it asks the machine what became of the exchange and
// commits again. It gives the owner identity up only on an "expired" the
// machine signed with its offer's backup signing key, or when the person
// abandons the attempt; the next attempt then names a fresh owner identity.

// foundingAttemptMu is held while an attempt is advanced, so one step of one
// attempt runs at a time on this device.
var foundingAttemptMu sync.Mutex

// adoptRequest is what a person asks for when they found a machine.
type adoptRequest struct {
	BoxURL string `json:"box_url"`
	// AdoptionCode is the claim token, from whoever set the machine up or off
	// a computer's own screen.
	AdoptionCode string `json:"adoption_code"`
	// Kind is what the person now owns: a computer of their own
	// (individual) or an organisation. The machine is not told it.
	Kind string `json:"kind,omitempty"`
	// AcceptedMeasurements is software this owner accepts for this founding
	// only, as hex, added to the standing policy.
	AcceptedMeasurements []string `json:"accepted_measurements,omitempty"`
	// OwnerAID names an identity minted before the machine was asked for,
	// which whoever set the machine up was told may claim it. It is the
	// claimer; the founding always names a fresh owner identity beside it, so
	// the provider cannot recognise its customer in the published inception
	// (ADR-038).
	OwnerAID string `json:"owner_aid,omitempty"`
	// AcceptNeverConfirmed is the person's explicit choice to found a machine
	// that names no witnesses: it can be anchored and never confirmed
	// (ADR-087 decision 4). Left false, such a founding is refused.
	AcceptNeverConfirmed bool `json:"accept_never_confirmed,omitempty"`
}

// attemptParams are kept with an attempt so a resume asks for the same thing.
type attemptParams struct {
	adoptRequest
	// Endpoint is where the machine reaches this device, as it was reached.
	Endpoint string `json:"endpoint,omitempty"`
}

// handlePairingAdopt begins a founding and advances it as far as it goes now.
// It answers with the attempt and its state: founded, refused, expired, or a
// state to resume from with what stopped it.
func (s *CoreServer) handlePairingAdopt(w http.ResponseWriter, r *http.Request) {
	var req adoptRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.BoxURL == "" {
		writeError(w, http.StatusBadRequest, "Missing box_url",
			`send {"box_url": "http://…", "adoption_code": "…"}`)
		return
	}
	if s.KeriDriver == nil {
		writeError(w, http.StatusServiceUnavailable, "No KERI engine",
			"founding a machine mints the identity it answers to, and that needs the local KERI engine")
		return
	}
	if root, err := s.DataStore.GetIdentity(); err != nil || root == nil {
		writeError(w, http.StatusConflict, "No identity",
			"this Identity Agent has no identity yet, and a machine has to belong to somebody")
		return
	}
	if req.Kind == "" {
		req.Kind = machineKindIndividual
	}
	if !isAMachineKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "Unknown kind",
			"a founding says what it is for: a computer of your own (individual) or an organisation, and "+
				req.Kind+" is neither")
		return
	}
	if len(req.AcceptedMeasurements) == 0 {
		if _, why := s.currentMeasurements(); why != "" {
			writeError(w, http.StatusForbidden, "This machine was not founded", why)
			return
		}
	} else if _, err := parseMeasurements(req.AcceptedMeasurements); err != nil {
		writeError(w, http.StatusBadRequest, "Unreadable measurement", err.Error())
		return
	}

	// The claimer, and the owner identity the founding names. Where whoever
	// set the machine up was told the claimer, the owner is a fresh identity
	// beside it. A computer paired from its own screen told nobody, so there
	// the claimer is the owner.
	claimer := req.OwnerAID
	if claimer != "" {
		id, known, err := s.DataStore.MachineOwnerIdentity(claimer)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Could not read the owner identity", err.Error())
			return
		}
		if !known {
			writeError(w, http.StatusBadRequest, "Unknown owner identity",
				"this device did not mint that identity, so it holds no key for it")
			return
		}
		if id.DuplicitousAt != nil {
			writeError(w, http.StatusConflict, "This owner identity cannot claim a machine",
				fmt.Sprintf("two events are known at sequence number %d of the key log of %s, so it signs nothing; "+
					"mint a fresh owner identity for this machine", *id.DuplicitousAt, claimer))
			return
		}
	}
	owner, _, err := s.mintAMachineOwnerIdentity("machine-owner", req.Kind)
	if err != nil {
		if refuseIfRootSeedRefused(w, err) || refuseIfADrawIsRefused(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Could not mint an identity for this machine", err.Error())
		return
	}
	if claimer == "" {
		claimer = owner
	}

	params, _ := json.Marshal(attemptParams{adoptRequest: req, Endpoint: s.getPublicURL(r)})
	a := store.FoundingAttempt{
		ID: newAttemptID(), MachineURL: strings.TrimRight(req.BoxURL, "/"), ClaimerAID: claimer, OwnerAID: owner,
		Kind: req.Kind, Params: string(params), State: store.AttemptStarted,
	}
	// Written before anything is sent.
	if err := s.DataStore.SaveFoundingAttempt(a); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not keep the attempt", err.Error())
		return
	}
	s.advanceAndAnswer(w, a.ID)
}

func newAttemptID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// handleListFoundingAttempts lists every founding attempt, the newest first.
func (s *CoreServer) handleListFoundingAttempts(w http.ResponseWriter, r *http.Request) {
	all, err := s.DataStore.FoundingAttempts()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not list the attempts", err.Error())
		return
	}
	if all == nil {
		all = []store.FoundingAttempt{}
	}
	writeJSON(w, map[string]interface{}{"attempts": foundingAnswers(all), "count": len(all)})
}

// handleResumeFoundingAttempt advances an attempt from where it stopped.
func (s *CoreServer) handleResumeFoundingAttempt(w http.ResponseWriter, r *http.Request) {
	s.advanceAndAnswer(w, chi.URLParam(r, "id"))
}

// handleAbandonFoundingAttempt gives an attempt up at the person's word. An
// owner identity that may have anchored the machine is given up with it
// (decision 7), and a prepared founding is cancelled at the machine where it
// can be reached.
func (s *CoreServer) handleAbandonFoundingAttempt(w http.ResponseWriter, r *http.Request) {
	foundingAttemptMu.Lock()
	defer foundingAttemptMu.Unlock()
	a, err := s.DataStore.FoundingAttempt(chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNoSuchAttempt) {
		writeError(w, http.StatusNotFound, "No such attempt", "this device holds no founding attempt by that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the attempt", err.Error())
		return
	}
	if store.AttemptIsFinal(a.State) {
		writeError(w, http.StatusConflict, "This attempt has ended", "it is "+a.State)
		return
	}
	if err := s.abandonOnceTheMachineIsAsked(a); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not give the founding up", err.Error())
		return
	}
	status := http.StatusOK
	if a.State == store.AttemptFounded {
		// The machine had committed the founding: it is not given up.
		status = http.StatusConflict
	}
	writeJSONStatus(w, status, foundingAnswer(*a))
}

// abandonOnceTheMachineIsAsked gives an attempt up only after learning what
// the machine did. It cancels the founding where the machine may have
// prepared it, then asks, signed, what became of the exchange:
//   - committed, with the identifier this device checked: the founding had
//     completed, so it is taken (the address proves it holds M's key and the
//     machine is recorded), and nothing is given up;
//   - ended without a commit, said with the machine's signature: the owner
//     identity that anchored is given up (decision 7);
//   - no answer: the person may still abandon (decision 7). The owner
//     identity that anchored is given up for M, the outcome at the machine
//     is recorded as unknown, and resuming the attempt asks again: a machine
//     later found to have committed M is owned by that owner identity, which
//     the record forbids for every other Identity Agent only.
func (s *CoreServer) abandonOnceTheMachineIsAsked(a *store.FoundingAttempt) error {
	if a.ExchangeID != "" {
		s.cancelAtTheMachine(a)
	}
	anchored := false
	if a.MachineAID != "" {
		if id, known, err := s.DataStore.MachineOwnerIdentity(a.OwnerAID); err == nil && known {
			anchored = id.AnchoredM == a.MachineAID
		}
	}
	state, identifier, err := "", "", error(nil)
	if a.ExchangeID != "" {
		state, identifier, err = s.askWhatBecameOfIt(a, foundingClient())
	}
	switch {
	case err == nil && state == store.ExchangeCommitted && anchored && identifier == a.MachineAID:
		return s.takeTheCommitAfterAll(a)
	case !anchored:
		// Nothing was anchored, so nothing is given up, whatever the machine did.
		a.State, a.Error, a.Reason = store.AttemptAbandoned, "abandoned by the person", reasonAbandoned
	case err == nil && (state == store.ExchangeExpired || state == "unknown" || state == store.ExchangeOffered):
		if err := s.giveUpIfItAnchored(a); err != nil {
			return err
		}
		a.State, a.Error, a.Reason = store.AttemptAbandoned, "abandoned by the person; the machine says the founding ended", reasonAbandoned
	default:
		if err := s.giveUpIfItAnchored(a); err != nil {
			return err
		}
		why := "the machine did not say what became of the founding"
		if err != nil {
			why = "the machine could not be asked what became of the founding: " + err.Error()
		}
		a.State, a.Error, a.Reason = store.AttemptAbandoned, "abandoned by the person; "+why, reasonAbandonedOutcomeUnknown
	}
	return s.DataStore.SaveFoundingAttempt(*a)
}

// takeTheCommitAfterAll completes an attempt whose machine turns out to have
// committed: the commit is asked for again for its answer, the address
// proves it holds M's key, and the machine is recorded.
func (s *CoreServer) takeTheCommitAfterAll(a *store.FoundingAttempt) error {
	if id, _, _ := s.DataStore.MachineOwnerIdentity(a.OwnerAID); id.GivenUpFor == a.MachineAID {
		// Given up earlier with the outcome unknown; it owns M after all.
		log.Printf("[pairing] %s was given up for %s, which turns out to be founded; it owns that Identity Agent", a.OwnerAID, a.MachineAID)
	}
	a.State = store.AttemptCommitSent
	if err := s.advanceAttempt(a); err != nil {
		return err
	}
	if a.State == store.AttemptFounded {
		a.Reason = reasonFoundedBeforeAbandon
		a.Error = "the founding had in fact completed before it was abandoned, so it was not given up"
		return s.DataStore.SaveFoundingAttempt(*a)
	}
	// The machine says it committed and has not proved it holds M's key, so
	// the founding is not completed here. The person's abandon stands: the
	// owner identity is given up for M, and resuming asks again, completing
	// the founding if the proof arrives.
	if err := s.giveUpIfItAnchored(a); err != nil {
		return err
	}
	a.State, a.Reason = store.AttemptAbandoned, reasonAbandonedOutcomeUnknown
	a.Error = "abandoned by the person; the machine says the founding was committed and has not proved it holds the founded key: " + a.Error
	return s.DataStore.SaveFoundingAttempt(*a)
}

// giveUpIfItAnchored records that the attempt's owner identity was given up
// for M where it reserved or wrote the anchor of M (decision 7): it then
// belongs to M for good, and never anchors or signs an owner request again.
func (s *CoreServer) giveUpIfItAnchored(a *store.FoundingAttempt) error {
	id, known, err := s.DataStore.MachineOwnerIdentity(a.OwnerAID)
	if err != nil || !known {
		return err
	}
	if id.AnchoredM != a.MachineAID {
		return nil
	}
	return s.DataStore.GiveUpMachineOwnerIdentity(a.OwnerAID, a.MachineAID)
}

// cancelAtTheMachine asks the machine to end a prepared founding, signed by
// the claimer. Best effort: a founding the machine never hears about expires.
//
// The claimer signs it even where it was given up. ADR-087 decision 7: a
// given-up owner identity "never again anchors or signs an owner request as
// X. It may still sign, as X, the claim a machine was told to expect from X."
// A cancellation is the claimer ending its own claim in that exchange, signed
// with role cancel_founding; it is no owner request and anchors nothing.
func (s *CoreServer) cancelAtTheMachine(a *store.FoundingAttempt) {
	var offer pairingBeginResponse
	if json.Unmarshal([]byte(a.Offer), &offer) != nil || a.ExchangeID == "" {
		return
	}
	text, err := cancelFoundingText(offer.Challenge, a.ExchangeID, a.ClaimerAID)
	if err != nil {
		return
	}
	sig, err := s.signAsOwnerIdentity(a.ClaimerAID, text)
	if err != nil {
		return
	}
	body, _ := json.Marshal(map[string]string{"exchange_id": a.ExchangeID, "signature": sig})
	resp, err := foundingClient().Post(a.MachineURL+"/api/pairing/cancel", "application/json", bytes.NewReader(body))
	if err == nil {
		resp.Body.Close()
	}
}

// foundingClient is how the device reaches a machine.
var foundingClient = func() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// advanceAndAnswer advances an attempt as far as it goes now and answers with
// it: 200 founded, 202 waiting to be resumed, 410 expired, 403 refused.
func (s *CoreServer) advanceAndAnswer(w http.ResponseWriter, id string) {
	foundingAttemptMu.Lock()
	a, err := s.DataStore.FoundingAttempt(id)
	if err == nil && a.State == store.AttemptAbandoned && a.Reason == reasonAbandonedOutcomeUnknown {
		// Abandoned while the machine could not be asked: ask again.
		err = s.abandonOnceTheMachineIsAsked(a)
	} else if err == nil {
		err = s.advanceAttempt(a)
	}
	foundingAttemptMu.Unlock()
	if errors.Is(err, store.ErrNoSuchAttempt) {
		writeError(w, http.StatusNotFound, "No such attempt", "this device holds no founding attempt by that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not advance the attempt", err.Error())
		return
	}
	status := http.StatusAccepted
	switch a.State {
	case store.AttemptFounded:
		status = http.StatusOK
	case store.AttemptExpired:
		status = http.StatusGone
	case store.AttemptRefused:
		status = http.StatusForbidden
	case store.AttemptAbandoned:
		status = http.StatusConflict
	}
	writeJSONStatus(w, status, foundingAnswer(*a))
}

// The reason an attempt carries beside its state, for a screen to switch on:
// what it waits for, or why it ended. A failed check of the prepared founding
// is reasonCheckFailed followed by the ownership package's refusal code.
const (
	reasonWaitingForMachine         = "waiting_for_machine"
	reasonWaitingForAttestation     = "waiting_for_attestation_service"
	reasonWaitingForOwnerLog        = "waiting_for_owner_log"
	reasonWaitingForWitnesses       = "waiting_for_witnesses"
	reasonWaitingForProof           = "waiting_for_proof"
	reasonCannotSign                = "cannot_sign"
	reasonUpdateNeeded              = "update_needed"
	reasonMachineRefused            = "machine_refused"
	reasonAttestationRefused        = "attestation_refused"
	reasonUnreadableMeasurement     = "unreadable_measurement"
	reasonOwnerIdentityCannotAnchor = "owner_identity_cannot_anchor"
	reasonCheckFailed               = "check_failed:"
	reasonExpired                   = "expired"
	reasonAbandoned                 = "abandoned"
	// reasonAbandonedOutcomeUnknown is an attempt the person abandoned while
	// the machine could not say what became of it. Resuming it asks again.
	reasonAbandonedOutcomeUnknown = "abandoned_outcome_unknown"
	// reasonFoundedBeforeAbandon is an attempt the person asked to abandon
	// whose machine had already committed it: it was founded instead.
	reasonFoundedBeforeAbandon = "founded_before_abandon"
	reasonInternal             = "internal"
)

// errWait is a step that could not be taken now and is resumed later.
type errWait struct{ reason, why string }

func (e *errWait) Error() string { return e.why }

// errRefuse is a step that ended the attempt.
type errRefuse struct{ reason, why string }

func (e *errRefuse) Error() string { return e.why }

func wait(reason, format string, args ...any) error {
	return &errWait{reason, fmt.Sprintf(format, args...)}
}
func refuse(reason, format string, args ...any) error {
	return &errRefuse{reason, fmt.Sprintf(format, args...)}
}

// advanceAttempt takes steps until the attempt ends or a step must wait. Each
// step's result is kept before the next is taken. It returns an error only
// where the attempt itself could not be kept.
func (s *CoreServer) advanceAttempt(a *store.FoundingAttempt) error {
	for steps := 0; !store.AttemptIsFinal(a.State) && steps < 12; steps++ {
		err := s.foundingStep(a)
		var w *errWait
		var r *errRefuse
		switch {
		case err == nil:
			a.Error, a.Reason = "", ""
			if a.State == store.AttemptExpired {
				a.Reason = reasonExpired
			}
		case errors.As(err, &w):
			a.Error, a.Reason = w.why, w.reason
		case errors.As(err, &r):
			a.State, a.Error, a.Reason = store.AttemptRefused, r.why, r.reason
		default:
			a.Error, a.Reason = err.Error(), reasonInternal
		}
		if serr := s.DataStore.SaveFoundingAttempt(*a); serr != nil {
			return serr
		}
		if err != nil {
			if errors.As(err, &r) {
				log.Printf("[pairing] the founding at %s was refused: %s", a.MachineURL, r.why)
			}
			return nil
		}
	}
	return nil
}

// foundingStep takes the one step the attempt's state calls for, and moves
// the state on where it succeeds.
func (s *CoreServer) foundingStep(a *store.FoundingAttempt) error {
	var params attemptParams
	_ = json.Unmarshal([]byte(a.Params), &params)
	if err := s.checkTheKeptOfferAgain(a, params); err != nil {
		return err
	}
	client := foundingClient()
	switch a.State {
	case store.AttemptStarted:
		return s.takeTheOffer(a, params, client)
	case store.AttemptOffered:
		return s.askToPrepare(a, params, client)
	case store.AttemptPrepareSent:
		return s.sendPrepareAndCheck(a, params, client)
	case store.AttemptChecked:
		ev, err := s.anchorInOwnerLog(a.OwnerAID, a.MachineAID, 0, a.MachineAID)
		if err != nil {
			if errors.Is(err, store.ErrOwnerIdentityGivenUp) || errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
				return refuse(reasonOwnerIdentityCannotAnchor, "the owner identity %s cannot anchor this machine: %v", a.OwnerAID, err)
			}
			return wait(reasonWaitingForOwnerLog, "the owner identity's log was not extended yet: %v", err)
		}
		a.AnchorSAID, a.State = ev.SAID, store.AttemptAnchored
		return nil
	case store.AttemptAnchored:
		// Written before the commit is sent, so a device that stops while it
		// waits for the answer asks what became of the exchange.
		a.State = store.AttemptCommitSent
		return nil
	case store.AttemptCommitSent:
		return s.commitAndLearn(a, client)
	case store.AttemptCommitted:
		return s.proveAndRecord(a, params, client)
	}
	return refuse(reasonInternal, "an attempt in state %q cannot be advanced", a.State)
}

// takeTheOffer asks the machine for its offer and checks its attestation
// before anything is signed over it.
func (s *CoreServer) takeTheOffer(a *store.FoundingAttempt, params attemptParams, client *http.Client) error {
	offer, err := boxPairingBegin(client, a.MachineURL)
	if errors.Is(err, errMachineNeedsAnUpdate) {
		return refuse(reasonUpdateNeeded, "%v", err)
	} else if err != nil {
		return wait(reasonWaitingForMachine, "the machine did not offer its keys: %v", err)
	}
	accept, err := s.acceptableFor(params)
	if err != nil {
		return err
	}
	report, measurementNotChecked, err := checkTheOffersReport(offer, accept, s.verifySNPChain)
	if errors.Is(err, secureenclave.ErrChainUnavailable) {
		// Nothing is known yet: the service that says whether the proof is
		// genuine did not answer. Resumed later, with the same owner identity.
		return wait(reasonWaitingForAttestation, "%v", err)
	} else if err != nil {
		return refuse(reasonAttestationRefused, "%v", err)
	}
	kept := keptOfferOf(offer, report, measurementNotChecked)
	raw, _ := json.Marshal(kept)
	a.Offer, a.ExchangeID, a.State, a.UncheckedMeasurement = string(raw), offer.ExchangeID, store.AttemptOffered,
		kept.UncheckedMeasurement
	return nil
}

// askToPrepare tells the machine whom to expect, then signs the request to
// prepare and keeps it before it is sent.
func (s *CoreServer) askToPrepare(a *store.FoundingAttempt, params attemptParams, client *http.Client) error {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(a.Offer), &offer); err != nil {
		return refuse(reasonInternal, "the kept offer cannot be read: %v", err)
	}
	if status, err := boxExpectOwner(client, a.MachineURL, params.AdoptionCode, a.ClaimerAID); err != nil {
		if status == 0 || status >= 500 {
			return wait(reasonWaitingForMachine, "the machine could not be told whom to expect: %v", err)
		}
		return refuse(reasonMachineRefused, "the machine would not accept that identity: %v", err)
	}
	req, err := s.signedPrepareRequest(a, params, offer)
	if err != nil {
		return wait(reasonCannotSign, "the request to prepare could not be signed: %v", err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	a.PrepareRequest, a.State = raw, store.AttemptPrepareSent
	return nil
}

// signedPrepareRequest builds the request to prepare, signed by the claimer
// and, where the owner identity is separate, by the founding owner.
func (s *CoreServer) signedPrepareRequest(a *store.FoundingAttempt, params attemptParams,
	offer pairingBeginResponse) (*prepareFoundingRequest, error) {
	claimerKey, claimerKEL, err := s.ownerIdentityProof(a.ClaimerAID)
	if err != nil {
		return nil, err
	}
	// Keyed on the identity the owner seal names, which anchors (decision 11),
	// not the claimer: that is the owner identity minted for this one machine.
	sealKeys, sealOwnerBytes, err := s.ownerBackupSealPublicKeys(a.OwnerAID)
	if err != nil {
		return nil, fmt.Errorf("the machine would be founded with no way to back up: %w", err)
	}
	req := &prepareFoundingRequest{
		ExchangeID: offer.ExchangeID, AdoptionCode: params.AdoptionCode,
		OwnerAID: a.ClaimerAID, OwnerPublicKey: claimerKey, OwnerKEL: claimerKEL,
		BackupSealPublicKeysB64: sealKeys, BackupSealOwnerBytesB64: sealOwnerBytes, OwnerAgentEndpoint: params.Endpoint,
	}
	if ks, err := s.keySetFor(a.OwnerAID); err == nil {
		if did, err := ks.DID(); err == nil {
			req.OwnerDID = did
		}
	}
	if a.OwnerAID != a.ClaimerAID {
		ownerKey, ownerKEL, err := s.ownerIdentityProof(a.OwnerAID)
		if err != nil {
			return nil, err
		}
		req.FoundedOwner = &foundedOwner{AID: a.OwnerAID, PublicKey: ownerKey, KEL: ownerKEL}
	}
	// The owner key the founding lists beside the machine's, made for the
	// owner identity the founding names and never for the claimer (ADR-087
	// Amendment 6, rule 2), with its next pair.
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, fmt.Errorf("the owner key cannot be made: %w", err)
	}
	defer clear(root)
	ownerKey, err := ownerKeyAt(root, a.OwnerAID, 0)
	if err != nil {
		return nil, err
	}
	defer zero(ownerKey)
	next, err := ownerCommitmentAt(root, a.OwnerAID, 1)
	if err != nil {
		return nil, err
	}
	req.OwnerKey = iacrypto.VerkeyQB64(ownerKey.Public().(ed25519.PublicKey))
	req.OwnerNextDigest, req.OwnerNextPostQuantumDigest = next.Classical, next.PostQuantum
	keyText, err := prepareFoundingText(*req, offer, ownerKeyRole)
	if err != nil {
		return nil, err
	}
	if req.OwnerKeySignature, err = login.SignString(string(keyText), ownerKey.Seed()); err != nil {
		return nil, err
	}
	text, err := prepareFoundingText(*req, offer, prepareFoundingRole)
	if err != nil {
		return nil, err
	}
	if req.OwnerSignature, err = s.signAsOwnerIdentity(a.ClaimerAID, text); err != nil {
		return nil, err
	}
	if req.FoundedOwner != nil {
		ownerText, err := prepareFoundingText(*req, offer, foundedOwnerRole)
		if err != nil {
			return nil, err
		}
		if req.FoundedOwner.Signature, err = s.signAsOwnerIdentity(a.OwnerAID, ownerText); err != nil {
			return nil, err
		}
	}
	return req, nil
}

// ownerIdentityProof is an owner identity's key and its key log as this
// device presents them.
func (s *CoreServer) ownerIdentityProof(aid string) (string, []map[string]interface{}, error) {
	id, known, err := s.DataStore.MachineOwnerIdentity(aid)
	if err != nil || !known {
		return "", nil, fmt.Errorf("this device did not mint %s", aid)
	}
	key, err := s.ownerIdentityPublicKey(id)
	if err != nil {
		return "", nil, err
	}
	kel := s.kelToPresent(aid)
	if len(kel) == 0 {
		return "", nil, fmt.Errorf("this device has no key log for %s to present", aid)
	}
	return key, kel, nil
}

// signAsOwnerIdentity signs text with the key an owner identity's log puts in
// force, found from the index it was minted at.
func (s *CoreServer) signAsOwnerIdentity(aid string, text []byte) (string, error) {
	id, known, err := s.DataStore.MachineOwnerIdentity(aid)
	if err != nil || !known {
		return "", fmt.Errorf("this device did not mint %s", aid)
	}
	seed, err := s.ownerIdentitySigningSeed(id)
	if err != nil {
		return "", err
	}
	defer clear(seed)
	return login.SignString(string(text), seed)
}

// sendPrepareAndCheck sends the kept request to prepare and checks what comes
// back in full before anything is anchored (decision 6 step 2).
func (s *CoreServer) sendPrepareAndCheck(a *store.FoundingAttempt, params attemptParams, client *http.Client) error {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(a.Offer), &offer); err != nil {
		return refuse(reasonInternal, "the kept offer cannot be read: %v", err)
	}
	resp, err := client.Post(a.MachineURL+"/api/pairing/prepare", "application/json", bytes.NewReader(a.PrepareRequest))
	if err != nil {
		return wait(reasonWaitingForMachine, "the machine did not answer the request to prepare: %v", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusGone:
		// Nothing was anchored, so the owner identity is not given up.
		a.State = store.AttemptExpired
		return nil
	case resp.StatusCode >= 500:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		return wait(reasonWaitingForMachine, "the machine could not prepare yet: %s", strings.TrimSpace(string(msg)))
	case resp.StatusCode != http.StatusOK:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		why := reasonMachineRefused
		if bytes.Contains(msg, []byte("update_needed")) {
			why = reasonUpdateNeeded
		}
		return refuse(why, "the machine refused to prepare: status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var got preparedFoundingResponse
	if err := boundedread.Decode(resp.Body, boundedread.Document, &got); err != nil {
		return wait(reasonWaitingForMachine, "the machine's answer could not be read: %v", err)
	}
	var sent prepareFoundingRequest
	if err := json.Unmarshal(a.PrepareRequest, &sent); err != nil {
		return refuse(reasonInternal, "the kept request to prepare cannot be read: %v", err)
	}
	pf, err := ownership.CheckPreparedFounding([]byte(got.Prepared), ownership.Expected{
		Key: offer.PublicKey, OwnerKey: sent.OwnerKey, OwnerNextDigest: sent.OwnerNextDigest,
		OwnerNextPostQuantumDigest: sent.OwnerNextPostQuantumDigest,
		Owner:                      a.OwnerAID, Witnesses: s.foundingWitnessRule(params),
	})
	if err != nil {
		why := reasonInternal
		var r *ownership.Refusal
		if errors.As(err, &r) {
			why = reasonCheckFailed + r.Code()
		}
		return refuse(why, "the prepared founding was not anchored: %v", err)
	}
	if got.Identifier != pf.Machine || got.ExchangeID != a.ExchangeID {
		return refuse(reasonMachineRefused, "the machine named %s for exchange %s, and the founding it prepared is %s",
			got.Identifier, got.ExchangeID, pf.Machine)
	}
	a.CheckedEvent = pf.Event
	a.CheckedSignature = strings.TrimPrefix(got.Prepared, string(pf.Event))
	a.MachineAID, a.ExpiresAt, a.State = pf.Machine, got.ExpiresAt, store.AttemptChecked
	if len(pf.Witnesses) == 0 {
		log.Printf("[pairing] %s names no witnesses: it is anchored and can never be confirmed", pf.Machine)
	}
	return nil
}

// foundingWitnessRule is which witnesses this device accepts in a founding it
// anchors: those the provider registry lists as offering the witness
// capability, at a threshold of at least one. A founding that names no
// witnesses can be anchored and never confirmed (decision 4), so it is
// accepted only where the person chose that explicitly for this founding.
func (s *CoreServer) foundingWitnessRule(params attemptParams) ownership.WitnessRule {
	rule := ownership.WitnessRule{LeastThreshold: 1, NoneAllowed: params.AcceptNeverConfirmed}
	for _, w := range witness.BootstrapPool() {
		if w.WitnessKey != "" {
			rule.Accepted = append(rule.Accepted, w.WitnessKey)
		}
	}
	return rule
}

// commitAndLearn presents the owner identity's log at commit. Where no answer
// is heard, it asks what became of the exchange: committed is checked and the
// commit sent again for its answer, a signed expired gives the owner identity
// up, and anything else keeps the attempt waiting.
func (s *CoreServer) commitAndLearn(a *store.FoundingAttempt, client *http.Client) error {
	result, commitErr := s.sendCommit(a, client)
	if commitErr == nil {
		return s.takeTheCommit(a, result)
	}
	state, identifier, serr := s.askWhatBecameOfIt(a, client)
	if serr != nil {
		return wait(reasonWaitingForMachine, "the machine cannot be reached (%v; %v); the founding expires at %s", commitErr, serr, a.ExpiresAt)
	}
	switch state {
	case store.ExchangeExpired:
		// Signed by the machine: the founding is never committed. The owner
		// identity anchored it, so it is given up for it (decision 7).
		if err := s.DataStore.GiveUpMachineOwnerIdentity(a.OwnerAID, a.MachineAID); err != nil {
			return wait(reasonWaitingForOwnerLog, "the founding expired and the owner identity could not be given up yet: %v", err)
		}
		a.State = store.AttemptExpired
		return nil
	case store.ExchangeCommitted:
		if identifier != a.MachineAID {
			return wait(reasonWaitingForMachine, "the machine says it founded %s, and the founding this device checked is %s", identifier, a.MachineAID)
		}
		return wait(reasonWaitingForMachine, "the machine committed the founding; its answer is asked for again: %v", commitErr)
	}
	return wait(reasonWaitingForMachine, "the commit was not taken (%v); the machine says the exchange is %s, and it expires at %s",
		commitErr, state, a.ExpiresAt)
}

func (s *CoreServer) sendCommit(a *store.FoundingAttempt, client *http.Client) (map[string]interface{}, error) {
	kel := s.kelToPresent(a.OwnerAID)
	body, _ := json.Marshal(commitFoundingRequest{ExchangeID: a.ExchangeID, OwnerKEL: kel})
	resp, err := client.Post(a.MachineURL+"/api/pairing/complete", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out map[string]interface{}
	if err := boundedread.Decode(resp.Body, boundedread.Document, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// takeTheCommit checks the machine founded the event this device checked, and
// completes the private channel from the keys it returned.
func (s *CoreServer) takeTheCommit(a *store.FoundingAttempt, result map[string]interface{}) error {
	if root, _ := result["root_aid"].(string); root != a.MachineAID {
		return wait(reasonWaitingForMachine, "the machine says it founded %q, and the founding this device checked is %s", root, a.MachineAID)
	}
	if raw, ok := result["agent_did"]; ok {
		if did, err := didFromResult(raw); err == nil {
			if err := s.rememberPeerFromAdoption(did, a.MachineURL); err != nil {
				log.Printf("[pairing] founded %s and did not record its keys: %v", a.MachineURL, err)
			}
		}
	}
	a.State = store.AttemptCommitted
	return nil
}

// askWhatBecameOfIt asks the machine about the exchange with a fresh nonce,
// and returns its answer only when the offer's backup signing key signed it
// over the exchange and that nonce.
func (s *CoreServer) askWhatBecameOfIt(a *store.FoundingAttempt, client *http.Client) (state, identifier string, err error) {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(a.Offer), &offer); err != nil {
		return "", "", err
	}
	nonce := newAttemptID()
	resp, err := client.Get(a.MachineURL + "/api/pairing/exchanges/" + url.PathEscape(a.ExchangeID) + "?nonce=" + url.QueryEscape(nonce))
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var got struct {
		Answer    string `json:"answer"`
		Signature string `json:"signature"`
	}
	if err := boundedread.Decode(resp.Body, boundedread.Document, &got); err != nil {
		return "", "", err
	}
	return checkTheStatusAnswer(offer.BackupSigningKey, a.ExchangeID, nonce, got.Answer, got.Signature)
}

// checkTheStatusAnswer reads a machine's signed answer about an exchange.
// Nothing in it counts unless the signature is the offer's backup signing
// key's over exactly the text a status answer is written in, for this
// exchange and this nonce.
func checkTheStatusAnswer(backupKeyB64, exchangeID, nonce, answer, signature string) (state, identifier string, err error) {
	pub, err := base64.StdEncoding.DecodeString(backupKeyB64)
	if err != nil || len(pub) != 32 {
		return "", "", fmt.Errorf("the offer carries no backup signing key to check the answer with")
	}
	var fields struct {
		ExchangeID string `json:"exchange_id"`
		ExpiresAt  string `json:"expires_at"`
		Identifier string `json:"identifier"`
		Nonce      string `json:"nonce"`
		Role       string `json:"role"`
		State      string `json:"state"`
	}
	if err := json.Unmarshal([]byte(answer), &fields); err != nil {
		return "", "", fmt.Errorf("the answer cannot be read")
	}
	want, err := foundingStatusText(fields.ExchangeID, fields.ExpiresAt, fields.Identifier, fields.Nonce, fields.State)
	if err != nil || string(want) != answer {
		return "", "", fmt.Errorf("the answer is not written as a status answer is")
	}
	if fields.ExchangeID != exchangeID || fields.Nonce != nonce || fields.Role != foundingStatusRole {
		return "", "", fmt.Errorf("the answer is about another question")
	}
	if ok, err := login.VerifyString(answer, signature, pub); err != nil || !ok {
		return "", "", fmt.Errorf("the answer is not signed by the machine's backup signing key")
	}
	return fields.State, fields.Identifier, nil
}

// proveAndRecord has the address prove it holds M's key (decision 5), checks
// both logs (decision 3), and records the machine with its standing.
func (s *CoreServer) proveAndRecord(a *store.FoundingAttempt, params attemptParams, client *http.Client) error {
	machineMsg := append(append([]byte{}, a.CheckedEvent...), []byte(a.CheckedSignature)...)
	if err := s.theAddressHoldsTheKey(a, client); err != nil {
		return wait(reasonWaitingForProof, "the machine at %s has not proved it holds the founded identity's key: %v", a.MachineURL, err)
	}
	kept := s.kelToPresent(a.OwnerAID)
	ownerMsgs, err := drivers.SignedMessagesFromRecords(kept)
	if err != nil {
		return wait(reasonWaitingForOwnerLog, "the owner identity's log cannot be read: %v", err)
	}
	got := ownership.Check(ownership.Log{Messages: [][]byte{machineMsg}}, ownership.Log{Messages: ownerMsgs}, ownership.Options{})
	if !got.Owned() || got.Machine != a.MachineAID || got.Owner != a.OwnerAID {
		return wait(reasonWaitingForProof, "the two logs do not show this machine owned: %s %s", got.Reason, got.Detail)
	}
	// The owner identity's witnesses must not hold its log otherwise than it
	// is kept: that is an error, never a standing.
	if _, err := s.ownerLogStandingOf(a.OwnerAID); err != nil {
		return wait(reasonWaitingForWitnesses, "the owner identity's witnesses do not agree with its log: %v", err)
	}
	// Recorded as anchored. Confirmed needs both logs as their own witnesses
	// hold them, each event receipted to its threshold (ADR-087 decision 3
	// step 8), and this device has M's inception only as the machine handed it
	// over. It is reached later, by a check that takes M's log and receipts
	// from the witnesses M's inception names, and the owner identity's from
	// its own, and passes ownership.Check on them; until then the machine is
	// anchored, which is owned.
	standing := ownerLogAnchored
	var offer pairingBeginResponse
	_ = json.Unmarshal([]byte(a.Offer), &offer)
	// Keyed on M, the identity this device checked and anchored. The
	// identifier the machine published for discovery is never checked, and a
	// machine founded again may keep it.
	agent := store.AdoptedAgent{
		AID: a.MachineAID, SignsAsAID: a.MachineAID, BackupSigningKeyB64: offer.BackupSigningKey,
		URL: a.MachineURL, Kind: a.Kind, Sealed: offer.Attestation != "", Measurement: measurementOf(offer.Attestation),
		OwnerAID: a.OwnerAID, Standing: string(standing),
	}
	if err := s.DataStore.SaveAdoptedAgent(agent); errors.Is(err, store.ErrAnotherFounding) {
		return refuse(reasonInternal, "%v", err)
	} else if err != nil {
		return wait(reasonInternal, "the machine is founded and could not be recorded yet: %v", err)
	}
	a.Standing, a.State = string(standing), store.AttemptFounded
	log.Printf("[pairing] founded %s at %s, owned by %s (%s)", a.MachineAID, a.MachineURL, a.OwnerAID, standing)
	return nil
}

// theAddressHoldsTheKey asks the address for a fresh proof that it holds M's
// keys in force (ADR-062, decision 5): two valid logs can be served by
// anybody, so the party answering there signs a challenge this device chose.
func (s *CoreServer) theAddressHoldsTheKey(a *store.FoundingAttempt, client *http.Client) error {
	origin, err := endpointrecord.OriginOf(a.MachineURL)
	if err != nil {
		return err
	}
	challenge := newAttemptID()
	q := url.Values{"aid": {a.MachineAID}, "origin": {origin}, "challenge": {challenge}}
	resp, err := client.Get(a.MachineURL + "/api/identity/proof?" + q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var proof didcomm.KeyProof
	if err := boundedread.Decode(resp.Body, boundedread.Document, &proof); err != nil {
		return err
	}
	var event map[string]interface{}
	if err := json.Unmarshal(a.CheckedEvent, &event); err != nil {
		return err
	}
	ev, err := keri.ParseEvent(a.CheckedEvent)
	if err != nil || len(ev.Keys) == 0 {
		return fmt.Errorf("the checked founding cannot be read")
	}
	// The machine proves its own key, which a founding lists first by place.
	return didcomm.CheckKeyProof(&proof, a.MachineAID, origin, challenge, []map[string]interface{}{event},
		ev.Keys[0], time.Now())
}
