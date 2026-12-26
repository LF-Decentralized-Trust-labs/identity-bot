package server

// The machine's side of a restore by an owner's approval (ADR-034 Amendment
// 3, ADR-029 Amendment 6, contracts/recovery/recovery-exchange.md).
//
// A machine told to expect a restore takes an archive it cannot open, offers a
// restore key its hardware vouches for, and waits for the approval of the owner
// identity it was told to expect: the content key sealed to that restore key
// by HPKE, with a signed approval naming every value that decides the outcome.
// It checks the approval, opens the archive into memory, and checks the
// restored identity against its witnessed key log and its owner's.
//
// One exchange, two purposes. backup_check stops there: nothing of the
// identity is written durably, the machine answers passed, wipes, and is spent.
// restore_identity is the same exchange with one more stage, the durable
// restore of ADR-029 Amendment 4 and going live (an_approved_restore_goes_live.go,
// ADR-029 Amendment 8); refused, it leaves the machine as it began and is not
// spent.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/buildmode"
	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ownership"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// The limits of contracts/recovery/recovery-exchange.md.
const (
	maxRestoreArchive       = 512 << 20
	maxRestoreRequest       = 4 << 20
	maxRestoreLogEvents     = 4096
	restoreOfferLife        = 15 * time.Minute
	restoreNoncesKept       = 16
	restoreCheckWitnessWait = 24 * time.Hour
)

// restoreRefusal is a stable code and the words behind it.
type restoreRefusal struct {
	Code   string
	Detail string
}

func (r *restoreRefusal) Error() string { return r.Code + ": " + r.Detail }

func refusedAs(code, format string, args ...any) *restoreRefusal {
	return &restoreRefusal{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// codeOf is the stable code of an error from the exchange.
func codeOf(err error) string {
	var r *restoreRefusal
	if errors.As(err, &r) {
		return r.Code
	}
	return "internal"
}

// restoreRun is what a machine holds of one restore exchange in memory: the
// secrets the store never keeps.
type restoreRun struct {
	mu sync.Mutex

	// origin is the machine's origin, and url where its restore routes are
	// reached: the origin, then the path it is served under, if any.
	id, kind, origin, url, expiresAt string
	expect                           restoreExpectation
	header                           []byte
	raw                              []byte
	headerDigest                     string
	arch                             *backup.ArchiveFile
	restoreKey                       kem.PrivateKey
	restorePub                       string
	backupSigningKey                 string
	measurement                      string
	nonces                           []string

	state, code string
	// waitingSince is when an approval accepted began waiting for witnesses.
	waitingSince time.Time
	approval     *restoreApprovalBody
	// handOver is the evidence a restore that goes live records an identity
	// whose keys were handed to its owners with: gathered by the check, once
	// every step of it has passed (handOverEvidence).
	handOver *foundingproof.HandOver
}

type restoreRuns struct {
	mu   sync.Mutex
	runs map[string]*restoreRun
}

var restoreRunsOf sync.Map // *CoreServer -> *restoreRuns

func (s *CoreServer) restoreRuns() *restoreRuns {
	v, _ := restoreRunsOf.LoadOrStore(s, &restoreRuns{runs: map[string]*restoreRun{}})
	return v.(*restoreRuns)
}

func (s *CoreServer) restoreRun(id string) *restoreRun {
	rr := s.restoreRuns()
	rr.mu.Lock()
	run := rr.runs[id]
	rr.mu.Unlock()
	return run
}

func (s *CoreServer) mountRestoreRoutes(r chi.Router) {
	r.Post("/restore/begin", s.handleRestoreBegin)
	r.Get("/restore/exchanges/{id}/offer", s.handleRestoreOffer)
	r.Get("/restore/exchanges/{id}", s.handleRestoreStatus)
	r.Get("/restore/exchanges/{id}/rotation", s.handleRestoreRotation)
	r.Post("/restore/exchanges/{id}/rotation-signature", s.handleRestoreRotationSignature)
	r.Post("/restore/approve", s.handleRestoreApprove)
	r.Post("/restore/decline", s.handleRestoreDecline)
	r.Post("/restore/cancel", s.handleRestoreCancel)
}

// --- the expectation ---

// checkSpentMarker is written when a check run has answered; the machine is
// then spent until its store is erased.
const checkSpentMarker = "backup_check_answered"

func (s *CoreServer) aCheckIsSpent() bool {
	_, err := os.Stat(filepath.Join(s.DataDir, checkSpentMarker))
	return err == nil
}

func (s *CoreServer) refuseWhileACheckIsSpent(w http.ResponseWriter) bool {
	if !s.aCheckIsSpent() {
		return false
	}
	writeRestoreRefusal(w, http.StatusConflict, refusedAs("check_machine_spent",
		"this machine has answered a check run, and takes nothing more until its store is erased"))
	return true
}

func (s *CoreServer) expectARestore(w http.ResponseWriter, e restoreExpectation) {
	if s.refuseWhileACheckIsSpent(w) {
		return
	}
	if _, fromScreen := localPairingOffer(); fromScreen {
		writeError(w, http.StatusForbidden, "Not from a screen",
			"a restore is expected only on a machine set up for it, never from a code on a screen")
		return
	}
	// The answer names what it now expects, so whoever set the machine up can
	// tell a restore expectation held from a founding one set by software that
	// does not read expect (ADR-034 Amendment 4).
	if err := SetExpectedRestore(e); err != nil {
		if held, ok := expectedRestore(); ok && held == e {
			writeJSON(w, map[string]any{"ok": true, "already_held": true, "expect": e.Kind})
			return
		}
		status := http.StatusBadRequest
		if anyExpectationHeld() {
			status = http.StatusConflict
		}
		writeError(w, status, "Not told", err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "expect": e.Kind})
}

// --- begin and the offer ---

type restoreOffer struct {
	ExchangeID          string `json:"exchange_id"`
	Purpose             string `json:"purpose"`
	ExpiresAt           string `json:"expires_at"`
	MachineURL          string `json:"machine_url"`
	HeaderB64           string `json:"header_b64"`
	HeaderDigest        string `json:"header_digest"`
	RestorePublicKeyB64 string `json:"restore_public_key_b64"`
	BackupSigningKey    string `json:"backup_signing_key"`
	Attestation         string `json:"attestation,omitempty"`
	AttestationBinding  string `json:"attestation_binding"`

	// nonce is, on the owner's device, the nonce it fetched this offer with.
	nonce string
}

// writeRestoreRefusal answers a refusal's code and its words, except for
// internal, whose words could say something about this machine and are only
// logged.
func writeRestoreRefusal(w http.ResponseWriter, status int, r *restoreRefusal) {
	if r.Code == "internal" {
		log.Printf("[restore] refused as internal: %s", r.Detail)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"error": r.Code, "code": r.Code})
		return
	}
	writeJSONStatus(w, status, map[string]any{"error": r.Code, "code": r.Code, "details": r.Detail})
}

// restoreClaimTokenHeader carries the claim token on a begin, whose body is
// the archive itself, so the token is checked before a byte of it is read.
const restoreClaimTokenHeader = "X-Claim-Token"

func (s *CoreServer) handleRestoreBegin(w http.ResponseWriter, r *http.Request) {
	// Everything cheap first, and nothing of the body read until the caller
	// has shown it is whoever set this machine up.
	if s.refuseWhileACheckIsSpent(w) {
		return
	}
	if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
		writeError(w, http.StatusConflict, "Already founded", "this machine holds an identity")
		return
	}
	expect, ok := expectedRestore()
	if !ok {
		writeError(w, http.StatusForbidden, "Not told", "this machine was not told to expect a restore")
		return
	}
	if !constantTimeEqual(r.Header.Get(restoreClaimTokenHeader), expect.ClaimToken) {
		writeError(w, http.StatusForbidden, "Wrong claim token", "only whoever set this machine up begins its restore")
		return
	}
	if _, err := s.DataStore.LiveExchange(); err == nil {
		writeRestoreRefusal(w, http.StatusConflict, refusedAs("exchange_in_progress", "this machine holds another exchange"))
		return
	}
	if r.ContentLength > maxRestoreArchive {
		writeRestoreRefusal(w, http.StatusRequestEntityTooLarge, refusedAs("archive_too_large", "the archive is over %d bytes", maxRestoreArchive))
		return
	}
	// Read as it streams in, refused the moment it passes the cap.
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRestoreArchive+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "The archive did not arrive", err.Error())
		return
	}
	if len(raw) > maxRestoreArchive {
		writeRestoreRefusal(w, http.StatusRequestEntityTooLarge, refusedAs("archive_too_large", "the archive is over %d bytes", maxRestoreArchive))
		return
	}
	// An archive takes a while to arrive, and the machine may have answered a
	// check meanwhile. Whether it came to hold an identity or another exchange
	// is asked as this one is kept (OfferRestoreExchange).
	if s.refuseWhileACheckIsSpent(w) {
		return
	}
	run, rerr := s.beginRestore(expect, raw)
	if rerr != nil {
		status := http.StatusUnprocessableEntity
		if rerr.Code == "exchange_in_progress" || rerr.Code == "machine_holds_an_identity" || rerr.Code == "check_machine_spent" {
			status = http.StatusConflict
		}
		writeRestoreRefusal(w, status, rerr)
		return
	}
	offer, _ := s.offerOf(run, "")
	writeJSONStatus(w, http.StatusCreated, map[string]any{"offer": offer, "code": restoreCode(run.url, run.id)})
}

// beginRestore checks the archive's header and mints the exchange.
func (s *CoreServer) beginRestore(expect restoreExpectation, raw []byte) (*restoreRun, *restoreRefusal) {
	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		return nil, refusedAs("header_not_canonical", "%v", err)
	}
	// The header alone, as the owner's device will judge it from the offer:
	// a version this software reads, in its one form, signed by its identity.
	if _, err := backup.ReadSignedHeader(arch.RawManifest); err != nil {
		return nil, archiveRefusal(err)
	}
	if err := backup.CheckEligible(arch.Manifest); err != nil {
		code := "archive_needs_more_than_an_owner"
		if errors.Is(err, backup.ErrNotEligibleForApproval) {
			code = "archive_not_eligible"
		}
		return nil, refusedAs(code, "%v", err)
	}
	if arch.Manifest.IdentityAID != expect.Identifier {
		return nil, refusedAs("not_this_identity", "the archive is of %s, and this machine was told to expect %s",
			arch.Manifest.IdentityAID, expect.Identifier)
	}
	headerDigest, _ := backup.HeaderDigest(arch.RawManifest)
	priv, pub, err := backup.NewRestoreKey()
	if err != nil {
		return nil, refusedAs("internal", "%v", err)
	}
	signingKey, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		return nil, refusedAs("internal", "this machine cannot say what it signs with: %v", err)
	}
	signing := signingKey.Public().(ed25519.PublicKey)
	// Kept with the exchange: a restore's import replaces the seed this key
	// comes from, and its answers stay signed by the key its offer attested.
	statusKey := append([]byte(nil), signingKey.Seed()...)
	clear(signingKey)
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	run := &restoreRun{
		id: base64.RawURLEncoding.EncodeToString(id), kind: expect.Kind, origin: expect.Origin, url: expect.MachineURL(), expect: expect,
		expiresAt: time.Now().UTC().Add(restoreOfferLife).Truncate(time.Second).Format(time.RFC3339),
		header:    arch.RawManifest, headerDigest: headerDigest, arch: arch, restoreKey: priv,
		restorePub:       base64.StdEncoding.EncodeToString(pub),
		backupSigningKey: base64.StdEncoding.EncodeToString(signing), state: restoreStateOffered,
	}
	offerJSON, _ := json.Marshal(map[string]string{"purpose": run.kind, "origin": run.origin, "header_digest": headerDigest})
	run.raw = raw
	if err := s.DataStore.OfferRestoreExchange(store.FoundingExchange{ID: run.id, Kind: run.kind,
		Offer: string(offerJSON), ExpiresAt: run.expiresAt, MachineAID: expect.Identifier, StatusKey: statusKey}); err != nil {
		if errors.Is(err, store.ErrAnotherKindOfExchange) || errors.Is(err, store.ErrExchangeLive) {
			return nil, refusedAs("exchange_in_progress", "this machine holds another exchange")
		}
		if errors.Is(err, store.ErrHoldsAnIdentity) {
			return nil, refusedAs("machine_holds_an_identity", "%v", err)
		}
		return nil, refusedAs("internal", "%v", err)
	}
	// Asked once more now that this one is kept: a check marks the machine spent
	// before its own exchange ends, so one that ended just before this was kept
	// shows here.
	if s.aCheckIsSpent() {
		if err := s.DataStore.EndRestoreExchange(run.id, []string{restoreStateOffered}, restoreStateRefused, "check_machine_spent"); err != nil {
			return nil, refusedAs("internal", "%v", err)
		}
		return nil, refusedAs("check_machine_spent", "this machine has answered a check run, and takes nothing more until its store is erased")
	}
	rr := s.restoreRuns()
	rr.mu.Lock()
	rr.runs[run.id] = run
	rr.mu.Unlock()
	return run, nil
}

// offerOf is the offer, with a report bound to nonce where one is given.
func (s *CoreServer) offerOf(run *restoreRun, nonce string) (restoreOffer, error) {
	binding, err := iacrypto.RestoreBinding(run.id, run.kind, run.url, run.restorePub, run.backupSigningKey,
		run.headerDigest, run.expiresAt)
	if err != nil {
		return restoreOffer{}, err
	}
	out := restoreOffer{ExchangeID: run.id, Purpose: run.kind, ExpiresAt: run.expiresAt, MachineURL: run.url,
		HeaderB64: base64.StdEncoding.EncodeToString(run.header), HeaderDigest: run.headerDigest,
		RestorePublicKeyB64: run.restorePub, BackupSigningKey: run.backupSigningKey, AttestationBinding: binding}
	if nonce == "" {
		return out, nil
	}
	// The first nonces are kept: a flood of reads cannot push an owner's
	// device's nonce out. Past them, no more reports are made.
	run.mu.Lock()
	full := len(run.nonces) >= restoreNoncesKept
	run.mu.Unlock()
	if full {
		return out, errTooManyOfferReads
	}
	value := iacrypto.RestoreReportValue(binding, nonce)
	var report []byte
	if rep, rerr := snpReportForOffer(value); rerr == nil && rep != nil {
		report = rep.Raw
	} else if buildmode.IsDev() {
		if dev, derr := secureenclave.DevAttestationReport(value); derr == nil {
			report = dev
			log.Printf("[restore] *** DEVELOPMENT BUILD *** the restore offer carries a development attestation; production refuses it")
		}
	}
	if report == nil {
		return out, nil
	}
	if parsed, perr := secureenclave.ParseSNPReport(report); perr == nil {
		run.mu.Lock()
		run.measurement = parsed.MeasurementHex()
		run.nonces = append(run.nonces, nonce)
		run.mu.Unlock()
	}
	out.Attestation = base64.StdEncoding.EncodeToString(report)
	return out, nil
}

// errTooManyOfferReads is an offer read more often than it keeps nonces.
var errTooManyOfferReads = errors.New("this exchange's offer has been read as often as it attests")

func (s *CoreServer) handleRestoreOffer(w http.ResponseWriter, r *http.Request) {
	run := s.restoreRun(chi.URLParam(r, "id"))
	if run == nil {
		writeRestoreRefusal(w, http.StatusNotFound, refusedAs("exchange_unknown", "no such exchange"))
		return
	}
	// An offer past its life is ended here, which frees its archive.
	if state, _ := s.stateOf(run); state != restoreStateOffered {
		writeRestoreRefusal(w, http.StatusGone, refusedAs("offer_expired", "the exchange is %s", state))
		return
	}
	nonce := r.URL.Query().Get("nonce")
	if raw, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(raw) != 32 {
		writeError(w, http.StatusBadRequest, "A nonce is needed", "ask with ?nonce= 32 random bytes as unpadded base64url")
		return
	}
	offer, err := s.offerOf(run, nonce)
	if errors.Is(err, errTooManyOfferReads) {
		writeError(w, http.StatusTooManyRequests, "Read too often", err.Error())
		return
	}
	if err != nil {
		writeRestoreRefusal(w, http.StatusInternalServerError, refusedAs("internal", "%v", err))
		return
	}
	writeJSON(w, offer)
}

// --- the approval ---

type restoreApprovalBody struct {
	ExchangeID string `json:"exchange_id"`
	Approvals  []struct {
		Text         string                   `json:"text"`
		Signatures   []string                 `json:"signatures"`
		OwnerKEL     []map[string]interface{} `json:"owner_kel"`
		SealedKeyB64 string                   `json:"sealed_key_b64"`
	} `json:"approvals"`
}

func (s *CoreServer) handleRestoreApprove(w http.ResponseWriter, r *http.Request) {
	var body restoreApprovalBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeRestoreRefusal(w, http.StatusRequestEntityTooLarge, refusedAs("request_too_large", "%v", err))
		return
	}
	run := s.restoreRun(body.ExchangeID)
	if run == nil {
		writeRestoreRefusal(w, http.StatusNotFound, refusedAs("exchange_unknown", "no such exchange"))
		return
	}
	approval, sealed, rerr := s.checkTheApprovalLocally(run, &body)
	if rerr != nil {
		// Nothing moves: an approval that is not a correct one by the expected
		// owner identity changes no exchange.
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, rerr)
		return
	}
	if beforeTheApprovalMoves != nil {
		beforeTheApprovalMoves()
	}
	// The state, the expiry and the move together, under the run's lock, so a
	// cancel, a decline or an expiry in between either ends the exchange first
	// or finds it opening, never both.
	run.mu.Lock()
	if rerr := run.stillOffered(); rerr != nil {
		run.mu.Unlock()
		writeRestoreRefusal(w, http.StatusConflict, rerr)
		return
	}
	if err := s.DataStore.MoveExchange(run.id, store.ExchangeOffered, restoreStateOpening); err != nil {
		run.mu.Unlock()
		writeRestoreRefusal(w, http.StatusConflict, refusedAs("already_approved_or_ended", "%v", err))
		return
	}
	run.state, run.approval, run.waitingSince = restoreStateOpening, &body, time.Now()
	run.mu.Unlock()
	// A check is spent from here: one a restart interrupts after its approval
	// is not run again on this machine.
	if run.kind == store.ExchangeKindBackupCheck {
		s.markTheCheckSpent()
	}
	// Counted as the server's background work, so stopping the server waits
	// for it rather than leaving it writing into the data directory.
	s.inRestoreWork(func() { s.carryOnWithTheCheck(run, approval, sealed) })
	writeJSONStatus(w, http.StatusAccepted, map[string]any{"state": restoreStateOpening})
}

// beforeTheApprovalMoves lets a test act between an approval's checks and the
// exchange's move. Nil outside tests.
var beforeTheApprovalMoves func()

// stillOffered refuses an exchange no longer offered or past its expiry. The
// caller holds run.mu.
func (run *restoreRun) stillOffered() *restoreRefusal {
	if run.state != restoreStateOffered {
		return refusedAs("already_approved_or_ended", "the exchange is %s", run.state)
	}
	if t, _ := time.Parse(time.RFC3339, run.expiresAt); time.Now().After(t) {
		return refusedAs("offer_expired", "the offer expired at %s", run.expiresAt)
	}
	return nil
}

// checkTheApprovalLocally is the machine's steps 1 to 5: nothing here moves
// the exchange.
func (s *CoreServer) checkTheApprovalLocally(run *restoreRun, body *restoreApprovalBody) (*restoreApproval, []byte, *restoreRefusal) {
	run.mu.Lock()
	state, expires, nonces, measurement := run.state, run.expiresAt, append([]string(nil), run.nonces...), run.measurement
	run.mu.Unlock()
	if state != restoreStateOffered {
		return nil, nil, refusedAs("already_approved_or_ended", "the exchange is %s", state)
	}
	if t, _ := time.Parse(time.RFC3339, expires); time.Now().After(t) {
		return nil, nil, refusedAs("offer_expired", "the offer expired at %s", expires)
	}
	if len(body.Approvals) != 1 {
		return nil, nil, refusedAs("approvals_count", "an approval request carries exactly one approval, and this one carries %d", len(body.Approvals))
	}
	a := body.Approvals[0]
	if len(a.OwnerKEL) > maxRestoreLogEvents {
		return nil, nil, refusedAs("request_too_large", "the owner's key log is over %d events", maxRestoreLogEvents)
	}
	m := run.arch.Manifest
	approval, rerr := judgeTheApprovalText(machineValues{
		Kind: run.kind, ExchangeID: run.id, ExpiresAt: run.expiresAt, URL: run.url,
		RestorePublicKeyB64: run.restorePub, BackupSigningKey: run.backupSigningKey, HeaderDigest: run.headerDigest,
		CiphertextDigest: m.CiphertextDigestQB64, Identifier: m.IdentityAID, KelSN: m.KelSN, KelSAID: m.KelSAID,
		Measurement: measurement, ExpectedOwner: run.expect.OwnerAID, Nonces: nonces,
	}, a.Text)
	if rerr != nil && rerr.Code != "not_the_expected_owner" {
		return nil, nil, rerr
	}
	// The signatures before who signed: nothing about the expected owner is
	// said to a caller that cannot sign as the identity it names.
	if err := verifyOwnerSignatures(approval.OwnerAID, a.OwnerKEL, []byte(a.Text), a.Signatures); err != nil {
		var rr *restoreRefusal
		if errors.As(err, &rr) {
			return nil, nil, rr
		}
		return nil, nil, refusedAs("signature_invalid", "%v", err)
	}
	if rerr != nil {
		return nil, nil, rerr
	}
	// The sealed key travels beside the text the owner signed, which names its
	// digest.
	sealed, err := base64.StdEncoding.DecodeString(a.SealedKeyB64)
	if err != nil {
		return nil, nil, refusedAs("sealed_key_mismatch", "the sealed key is unreadable")
	}
	if d, err := backup.SealedKeyDigest(sealed); err != nil || d != approval.SealedKeyDigest {
		return nil, nil, refusedAs("sealed_key_mismatch", "the sealed key is not the one the approval names")
	}
	if c := s.askTheWitnesses(approval.OwnerAID, a.OwnerKEL); c.Designated > 0 {
		if c.Contradicted {
			return nil, nil, refusedAs("owner_log_invalid", "a witness of the owner identity holds another log: %s", c.Why)
		}
		if !c.Corroborated() {
			return nil, nil, refusedAs("witnesses_unreachable", "the owner identity's witnesses do not hold its log yet: %d of %d", c.Held, c.Required)
		}
	}
	return approval, sealed, nil
}

// machineValues are the values a machine supplies itself to an approval, and
// what it checks the rest against (contracts/recovery/recovery-exchange.md, the
// approval's table).
type machineValues struct {
	Kind, ExchangeID, ExpiresAt, URL, RestorePublicKeyB64, BackupSigningKey string
	HeaderDigest, CiphertextDigest, Identifier, KelSN, KelSAID, Measurement string
	ExpectedOwner                                                           string
	Nonces                                                                  []string
}

// judgeTheApprovalText is the machine's step 2 and 3 on an approval's text:
// the one form, the role, every field it supplies equal to its own, and the
// owner identity and nonce it expects. Signatures are checked afterwards.
func judgeTheApprovalText(own machineValues, text string) (*restoreApproval, *restoreRefusal) {
	approval, err := readRestoreApproval(text)
	if err != nil {
		return nil, refusedAs("text_mismatch", "%v", err)
	}
	if approval.Role != own.Kind {
		return nil, refusedAs("wrong_purpose", "the approval is for %s, and this machine was told to expect %s", approval.Role, own.Kind)
	}
	if names, whole := approval.namesTheOwnersKeys(); !whole || (names && approval.Role != restoreRoleRestore) {
		return nil, refusedAs("text_mismatch", "an owner's key is named whole, and only by a restore that goes live")
	}
	want := approval
	want.BackupSigningKey, want.CiphertextDigest, want.ExchangeID = own.BackupSigningKey, own.CiphertextDigest, own.ExchangeID
	want.ExpiresAt, want.HeaderDigest, want.Identifier = own.ExpiresAt, own.HeaderDigest, own.Identifier
	want.KelSAID, want.KelSN, want.MachineURL = own.KelSAID, own.KelSN, own.URL
	want.Measurement, want.RestorePublicKeyB64 = own.Measurement, own.RestorePublicKeyB64
	if want != approval {
		return nil, refusedAs("text_mismatch", "a field the machine supplies differs from its own value")
	}
	if approval.OwnerAID != own.ExpectedOwner || !containsString(own.Nonces, approval.AttestationNonce) {
		// Answered with the approval read, so the caller checks signatures
		// before saying this.
		return &approval, refusedAs("not_the_expected_owner", "the approval is not by the owner identity this machine expects, or names a nonce it did not attest")
	}
	return &approval, nil
}

// verifyOwnerSignatures checks indexed signatures over text by the keys an
// owner identity's verified log puts in force, to its threshold.
func verifyOwnerSignatures(aid string, records []map[string]interface{}, text []byte, sigs []string) error {
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return refusedAs("owner_log_invalid", "%v", err)
	}
	// key log not taken in: the owner's log that came with the approval being checked; nothing of it is kept.
	res, err := keri.ValidateSignedKEL(msgs)
	if err != nil || res.Identifier != aid {
		return refusedAs("owner_log_invalid", "the owner identity's log does not verify as %s: %v", aid, err)
	}
	kt, err := lastThreshold(records)
	if err != nil {
		return refusedAs("owner_log_invalid", "%v", err)
	}
	var at []int
	seen := map[int]bool{}
	for _, sq := range sigs {
		sig, err := keri.ParseIndexedSignature(sq)
		if err != nil || sig.At.Index >= len(res.Keys) || seen[sig.At.Index] {
			return refusedAs("signature_invalid", "an owner signature is unreadable or repeats a key")
		}
		if err := keri.VerifySignature(res.Keys[sig.At.Index], text, sig.Raw); err != nil {
			return refusedAs("signature_invalid", "an owner signature does not check: %v", err)
		}
		seen[sig.At.Index] = true
		at = append(at, sig.At.Index)
	}
	if ok, err := keri.SatisfiesThreshold(kt, at); err != nil || !ok {
		return refusedAs("signature_invalid", "the owner signatures do not meet the owner identity's threshold")
	}
	return nil
}

// lastThreshold is the signing threshold of the last establishment event of
// a verified log's records.
func lastThreshold(records []map[string]interface{}) (json.RawMessage, error) {
	var kt json.RawMessage
	for _, rec := range records {
		ev := recordEvent(rec)
		switch ev.T {
		case "icp", "rot", "dip", "drt":
			kt = ev.Kt
		}
	}
	if kt == nil {
		return nil, fmt.Errorf("the log has no establishment event")
	}
	return kt, nil
}

type parsedRecordEvent struct {
	T  string          `json:"t"`
	S  string          `json:"s"`
	D  string          `json:"d"`
	K  []string        `json:"k"`
	Kt json.RawMessage `json:"kt"`
	// B are an inception's witnesses; Br and Ba a rotation's cuts and adds.
	B  []string `json:"b"`
	Br []string `json:"br"`
	Ba []string `json:"ba"`
}

// whatARestoreThatGoesLiveRefuses is what refuses a restore that goes live
// for the key state at the tip of the identity's verified log, sn, before
// anything is approved or written: an identity that names no witnesses, so
// nothing outside the machine would hold its recovery rotation or show an
// older archive or a second machine (no_witnesses); and an identity whose
// owners name its keys and are not the approver alone (other_owners_must_sign),
// or whose key state otherwise holds more than one key (more_than_one_key):
// whatTheOwnersOfARestoreRefuse. approver is the owner identity approving.
func whatARestoreThatGoesLiveRefuses(records []map[string]interface{}, sn, approver string) *restoreRefusal {
	want, err := strconv.ParseUint(sn, 16, 64)
	if err != nil {
		return refusedAs("archive_not_in_log", "no place %q in the identity's log", sn)
	}
	witnesses := map[string]bool{}
	for _, rec := range records {
		ev := recordEvent(rec)
		at, err := strconv.ParseUint(ev.S, 16, 64)
		if err != nil || at > want {
			break
		}
		switch ev.T {
		case "icp", "dip":
			witnesses = map[string]bool{}
			for _, b := range ev.B {
				witnesses[b] = true
			}
		case "rot", "drt":
			for _, b := range ev.Br {
				delete(witnesses, b)
			}
			for _, b := range ev.Ba {
				witnesses[b] = true
			}
		}
	}
	if len(witnesses) == 0 {
		return refusedAs("no_witnesses", "the identity names no witnesses, so nothing outside the machine would hold its recovery")
	}
	return whatTheOwnersOfARestoreRefuse(records, sn, approver)
}

// recordEvent reads a key event from a record: its published bytes, or, for a
// record that carries none, its event_json.
func recordEvent(rec map[string]interface{}) parsedRecordEvent {
	var ev parsedRecordEvent
	// The signed bytes first: they are what the log's verification checked.
	// The text a sender writes beside them is not, so a threshold read from it
	// could be any the sender liked.
	if b64, ok := rec["raw_bytes_b64"].(string); ok && b64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			_ = json.Unmarshal(raw, &ev)
			return ev
		}
	}
	if js, ok := rec["event_json"].(string); ok && js != "" {
		_ = json.Unmarshal([]byte(js), &ev)
	}
	return ev
}

// placeInRecords is the key state in force at sn of a verified log: the digest
// of the event there and the last establishment event's keys and threshold.
func placeInRecords(records []map[string]interface{}, sn string) (backup.KeyLogPlace, bool) {
	place := backup.KeyLogPlace{SN: sn}
	want, err := strconv.ParseUint(sn, 16, 64)
	if err != nil {
		return place, false
	}
	found := false
	for _, rec := range records {
		ev := recordEvent(rec)
		at, err := strconv.ParseUint(ev.S, 16, 64)
		if err != nil || at > want {
			break
		}
		switch ev.T {
		case "icp", "rot", "dip", "drt":
			place.Keys, place.Threshold = ev.K, ev.Kt
		}
		if at == want {
			place.SAID, found = ev.D, true
		}
	}
	return place, found && len(place.Keys) > 0
}

// --- the check ---

// carryOnWithTheCheck runs steps 6 to 8 of a check run and answers. Witnesses
// that do not answer are waited for, up to restoreCheckWitnessWait.
func (s *CoreServer) carryOnWithTheCheck(run *restoreRun, approval *restoreApproval, sealed []byte) {
	defer func() {
		if p := recover(); p != nil {
			s.endTheCheck(run, refusedAs("internal", "the check stopped: %v", p))
		}
	}()
	payload, signed, err := s.openTheArchive(run, approval, sealed)
	if err != nil {
		s.endTheCheck(run, err)
		return
	}
	defer payload.Wipe()
	for {
		err := s.checkWhatItRestores(run, approval, payload, signed)
		if codeOf(err) == "witnesses_unreachable" && time.Since(run.waitingSince) < restoreCheckWitnessWait {
			run.mu.Lock()
			run.code = "witnesses_unreachable"
			run.mu.Unlock()
			select {
			case <-time.After(restoreWitnessRetry.get()):
			case <-s.backgroundContext().Done():
				// The server is stopping: the check wrote nothing durable,
				// and is asked again from the start.
				return
			}
			continue
		}
		if err == nil && run.kind == store.ExchangeKindRestoreIdentity {
			s.goLive(run, approval, payload)
			return
		}
		s.endTheCheck(run, err)
		return
	}
}

// restoreWitnessRetry is how long a check waits before asking the witnesses
// again. A test shortens it (setFor) so it need not wait.
var restoreWitnessRetry = settingOf(30 * time.Second)

// archiveRefusal names, in the contract's codes, what the one check of an
// archive's signature by its identity refused it with (backup.ReadSigned,
// CommitsTo, SignedBy).
func archiveRefusal(err error) *restoreRefusal {
	code := "header_not_canonical"
	switch {
	case errors.Is(err, backup.ErrArchiveNotSigned):
		code = "archive_not_eligible"
	case errors.Is(err, backup.ErrNewerThanThisSoftware):
		code = backup.CodeNewerThanThisSoftware
	case errors.Is(err, backup.ErrCiphertextMismatch):
		code = "ciphertext_mismatch"
	case errors.Is(err, backup.ErrContentKeyMismatch):
		code = "content_key_mismatch"
	case errors.Is(err, backup.ErrArchiveNotInLog):
		code = "archive_not_in_log"
	case errors.Is(err, backup.ErrNotTheMachinesKey):
		code = "not_the_machines_key"
	case errors.Is(err, backup.ErrIdentitySignatureInvalid):
		code = "identity_signature_invalid"
	}
	return refusedAs(code, "%v", err)
}

// openTheArchive is step 7: it reads the archive as a signed one, which
// checks the ciphertext against the digest its header names, opens the
// content key the owner's device sealed, checks it against the header's
// commitment, and decrypts the archive into memory, once. The caller wipes
// it, and checks the signature itself against the witnessed log
// (checkWhatItRestores).
func (s *CoreServer) openTheArchive(run *restoreRun, approval *restoreApproval, sealed []byte) (*recovery.RestoredPayload, *backup.SignedArchive, error) {
	signed, err := backup.ReadSigned(run.raw)
	if err != nil {
		return nil, nil, archiveRefusal(err)
	}
	aad, err := restoreAAD(run.id, run.headerDigest, approval.OwnerAID, run.restorePub)
	if err != nil {
		return nil, nil, refusedAs("internal", "%v", err)
	}
	key, err := backup.OpenContentKey(run.restoreKey, sealed, aad)
	if err != nil {
		return nil, nil, refusedAs("sealed_key_mismatch", "%v", err)
	}
	defer clear(key)
	if err := signed.CommitsTo(key); err != nil {
		return nil, nil, archiveRefusal(err)
	}
	payload, err := recovery.OpenWithContentKey(signed.File(), key)
	if err != nil {
		return nil, nil, refusedAs("archive_damaged", "%v", err)
	}
	return payload, signed, nil
}

// checkWhatItRestores is steps 6 and 8 on the decrypted archive, writing
// nothing durable. It may be asked again while the witnesses do not answer.
func (s *CoreServer) checkWhatItRestores(run *restoreRun, approval *restoreApproval, payload *recovery.RestoredPayload, signed *backup.SignedArchive) error {
	m := run.arch.Manifest
	seed := payload.RootSeed()

	// Step 6: M's log, read by the machine from M's witnesses, the archive's
	// own log the starting point that names them.
	if payload.Identity == nil || payload.Identity.AID != m.IdentityAID || len(payload.KelEvents) == 0 {
		return refusedAs("not_this_identity", "the archive does not restore %s", m.IdentityAID)
	}
	witnessed, err := s.takeTheWitnessedLog(m.IdentityAID, payload.KelEvents, payload.Identity, [][]byte{seed})
	if err != nil {
		return witnessedLogRefusal(err)
	}
	records := append(ownLogForVerification(payload.KelEvents), witnessed.beyond...)
	if len(records) > maxRestoreLogEvents {
		return refusedAs("request_too_large", "the identity's key log is over %d events", maxRestoreLogEvents)
	}
	// The signature, against the key state in force at the archive's place
	// in the log the witnesses hold: the keys then, whatever they are now.
	signer, err := signed.SignedBy(func(sn string) (backup.KeyLogPlace, bool) { return placeInRecords(records, sn) })
	if err != nil {
		return archiveRefusal(err)
	}
	if tip, ok := placeInRecords(records, approval.WitnessedSN); !ok || tip.SAID != approval.WitnessedSAID {
		return refusedAs("log_not_as_approved", "the identity's witnessed log does not hold %s at %s", approval.WitnessedSAID, approval.WitnessedSN)
	}
	if run.kind == store.ExchangeKindRestoreIdentity && recordEvent(records[len(records)-1]).S != approval.WitnessedSN {
		return refusedAs("log_not_as_approved", "the identity's witnesses hold events beyond the approved tip")
	}
	if run.kind == store.ExchangeKindRestoreIdentity {
		if rr := whatARestoreThatGoesLiveRefuses(records, approval.WitnessedSN, approval.OwnerAID); rr != nil {
			return rr
		}
	}
	machineMsgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return refusedAs("not_this_identity", "%v", err)
	}
	ownerMsgs, err := drivers.SignedMessagesFromRecords(run.approval.Approvals[0].OwnerKEL)
	if err != nil {
		return refusedAs("owner_log_invalid", "%v", err)
	}
	if got := ownership.Check(ownership.Log{Messages: machineMsgs}, ownership.Log{Messages: ownerMsgs}, ownership.Options{}); !got.Owned() || got.Owner != approval.OwnerAID {
		return refusedAs("not_owned", "%s: %s", got.Reason, got.Detail)
	}
	if run.kind == store.ExchangeKindRestoreIdentity {
		// Once the approver is known to own M: the owner's part of the
		// recovery rotation the approval names.
		if rr := theApprovalNamesTheKeyTheOwnerCommittedTo(records, *approval); rr != nil {
			return rr
		}
		h, err := s.handOverEvidence(m.IdentityAID, records, approval.OwnerAID, run.approval.Approvals[0].OwnerKEL)
		if err != nil {
			return refusedAs("not_this_identity", "%v", err)
		}
		run.mu.Lock()
		run.handOver = h
		run.mu.Unlock()
	}

	// Step 8, after decrypting: the archive is M's, made by the machine whose
	// seed it carries.
	if !seedMakesKey(payload.Identity, seed) || payload.Identity.PublicKey != signer {
		return refusedAs("identity_signature_invalid", "the archive's seed does not derive the key that signed it")
	}
	if _, carried, err := backup.SealRecipientsIn(payload.Bundle.Sections); err != nil || !carried {
		return refusedAs("archive_damaged", "the archive does not carry the keys its backups are sealed to")
	}
	// What a restore would check before writing. On a sealed machine the
	// database is unpacked and migrated in a scratch place on its encrypted
	// volume, if there is room; anywhere else nothing of the plaintext touches
	// a disk, and the check stays in memory.
	scratch := ""
	if dataDirIsOnTheSealedVolume.get()(s.DataDir) {
		scratch = s.restoreScratch(run.id)
		need := recovery.RoomToCheck(payload) + restoreScratchMargin
		if free, err := restoreFreeBytes.get()(s.DataDir); err != nil || free < need {
			return refusedAs("no_room", "the sealed volume has %d bytes free, and checking this archive needs %d", free, need)
		}
	} else {
		log.Printf("[restore] this machine's data directory is not on a sealed volume: the check runs in memory, and the archive's database is checked by its header only")
	}
	if err := recovery.CheckItWouldRestore(scratch, payload); errors.Is(err, backup.ErrNewerThanThisSoftware) {
		return archiveRefusal(err)
	} else if err != nil {
		return refusedAs("archive_damaged", "%v", err)
	}
	return nil
}

// restoreScratchMargin is room kept free beside a check's scratch copy.
const restoreScratchMargin = 64 << 20

// dataDirIsOnTheSealedVolume is the sealed volume's own question: a setting, so a
// test can stand either kind of machine.
var dataDirIsOnTheSealedVolume = settingOf(secureenclave.DataDirIsOnTheSealedVolume)

// restoreFreeBytes is the free space on the volume a check would unpack on.
var restoreFreeBytes = settingOf(backup.FreeBytes)

// witnessedLogRefusal maps what the witnessed log refused to the contract's codes.
func witnessedLogRefusal(err error) error {
	var waiting *recovery.ErrWaitingForWitnesses
	var owned *recovery.ErrOwnershipChangedSinceBackup
	var dup *recovery.ErrDuplicitousHistory
	var keysMoved *recovery.ErrKeysMovedSinceBackup
	switch {
	case errors.As(err, &waiting):
		return refusedAs("witnesses_unreachable", "%v", err)
	case errors.As(err, &owned):
		return refusedAs("ownership_changed", "%v", err)
	case errors.As(err, &keysMoved):
		return refusedAs("keys_moved_since_this_backup", "%v", err)
	case errors.As(err, &dup):
		return refusedAs("duplicity", "%v", err)
	}
	return refusedAs("seed_does_not_match_log", "%v", err)
}

// restoreScratch is where a check unpacks what it checks: inside this
// machine's data directory, which on a sealed machine is its sealed volume.
func (s *CoreServer) restoreScratch(id string) string {
	return filepath.Join(s.DataDir, "restore-scratch", id)
}

// endTheCheck answers a check run, wipes what it held, and spends the machine.
func (s *CoreServer) endTheCheck(run *restoreRun, err error) {
	if run.kind == store.ExchangeKindRestoreIdentity {
		// Only a check run is spent; a restore that goes live and is
		// refused leaves the machine and its expectation as they were.
		var refusal *restoreRefusal
		if err != nil {
			refusal = restoreRefusalOf(err)
		} else {
			refusal = refusedAs("internal", "a restore that goes live ended without going live")
		}
		s.endTheRestore(run.id, run, refusal)
		return
	}
	state, code := restoreStatePassed, ""
	if err != nil {
		state, code = restoreStateRefused, codeOf(err)
		log.Printf("[restore] the check run ended refused: %v", err)
	}
	_ = os.RemoveAll(s.restoreScratch(run.id))
	s.markTheCheckSpent()
	if eerr := s.DataStore.EndRestoreExchange(run.id, []string{restoreStateOpening}, state, code); eerr != nil {
		log.Printf("[restore] could not end the exchange: %v", eerr)
	}
	run.mu.Lock()
	run.state, run.code, run.restoreKey, run.arch, run.approval = state, code, nil, nil, nil
	run.mu.Unlock()
	s.forgetRun(run.id)
	forgetExpectedClaim()
}

// --- decline, cancel and status ---

func (s *CoreServer) handleRestoreDecline(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text       string                   `json:"text"`
		Signatures []string                 `json:"signatures"`
		OwnerKEL   []map[string]interface{} `json:"owner_kel"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil || len(body.OwnerKEL) > maxRestoreLogEvents {
		writeRestoreRefusal(w, http.StatusRequestEntityTooLarge, refusedAs("request_too_large", "the decline is over its limit or unreadable"))
		return
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(body.Text), &fields); err != nil {
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, refusedAs("text_mismatch", "%v", err))
		return
	}
	again, err := restoreDeclineText(fields["code"], fields["exchange_id"], fields["owner_aid"])
	if err != nil || string(again) != body.Text || fields["role"] != restoreRoleDecline || len(fields) != 4 {
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, refusedAs("text_mismatch", "the decline is not in the one form"))
		return
	}
	run := s.restoreRun(fields["exchange_id"])
	if run == nil {
		writeRestoreRefusal(w, http.StatusNotFound, refusedAs("exchange_unknown", "no such exchange"))
		return
	}
	if err := verifyOwnerSignatures(fields["owner_aid"], body.OwnerKEL, []byte(body.Text), body.Signatures); err != nil {
		writeRestoreRefusal(w, http.StatusForbidden, refusedAs(codeOf(err), "%v", err))
		return
	}
	if fields["owner_aid"] != run.expect.OwnerAID {
		writeRestoreRefusal(w, http.StatusForbidden, refusedAs("not_the_expected_owner", "the decline is not by the owner identity this machine expects"))
		return
	}
	if err := s.endBeforeApproval(run, restoreStateRefused, fields["code"]); err != nil {
		writeRestoreRefusal(w, http.StatusConflict, refusedAs("already_approved_or_ended", "%v", err))
		return
	}
	writeJSON(w, map[string]any{"state": restoreStateRefused, "code": fields["code"]})
}

func (s *CoreServer) handleRestoreCancel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ClaimToken string `json:"claim_token"`
		ExchangeID string `json:"exchange_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	run := s.restoreRun(body.ExchangeID)
	if run == nil {
		writeRestoreRefusal(w, http.StatusNotFound, refusedAs("exchange_unknown", "no such exchange"))
		return
	}
	if !constantTimeEqual(body.ClaimToken, run.expect.ClaimToken) {
		writeError(w, http.StatusForbidden, "Wrong claim token", "only whoever set this machine up cancels its restore")
		return
	}
	if err := s.endBeforeApproval(run, restoreStateExpired, ""); err != nil {
		writeRestoreRefusal(w, http.StatusConflict, refusedAs("already_approved_or_ended", "%v", err))
		return
	}
	writeJSON(w, map[string]any{"state": restoreStateExpired})
}

// endBeforeApproval ends an offered exchange, keeping the expectation as it
// was, so the same party may begin again (ADR-034 Amendment 3).
func (s *CoreServer) endBeforeApproval(run *restoreRun, state, code string) error {
	run.mu.Lock()
	defer run.mu.Unlock()
	if run.state != restoreStateOffered {
		return fmt.Errorf("the exchange is %s", run.state)
	}
	if err := s.DataStore.EndRestoreExchange(run.id, []string{restoreStateOffered}, state, code); err != nil {
		return err
	}
	run.state, run.code, run.restoreKey, run.arch = state, code, nil, nil
	s.forgetRun(run.id)
	return nil
}

// forgetRun drops an ended exchange from memory, archive and keys with it;
// its end stays in the store, which status reads.
func (s *CoreServer) forgetRun(id string) {
	rr := s.restoreRuns()
	rr.mu.Lock()
	delete(rr.runs, id)
	rr.mu.Unlock()
}

// stateOf is what the machine says of an exchange: expired once its offer's
// life is over and it is still offered.
func (s *CoreServer) stateOf(run *restoreRun) (string, string) {
	run.mu.Lock()
	state, code, expires := run.state, run.code, run.expiresAt
	run.mu.Unlock()
	if state == restoreStateOffered {
		if t, _ := time.Parse(time.RFC3339, expires); time.Now().After(t) {
			_ = s.endBeforeApproval(run, restoreStateExpired, "")
			return restoreStateExpired, ""
		}
	}
	if state == restoreStateOpening && code != "witnesses_unreachable" {
		code = ""
	}
	return state, code
}

func (s *CoreServer) handleRestoreStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	nonce := r.URL.Query().Get("nonce")
	if nonce == "" || len(nonce) > 128 || len(id) > 128 {
		writeError(w, http.StatusBadRequest, "A nonce is needed", "ask with ?nonce= a fresh random value of at most 128 characters")
		return
	}
	state, code, identifier := restoreStateUnknown, "", ""
	if run := s.restoreRun(id); run != nil {
		state, code = s.stateOf(run)
		identifier = run.expect.Identifier
	} else if ex, err := s.DataStore.FoundingExchange(id); err == nil && isARestoreKind(ex.Kind) {
		state, code, identifier = ex.State, ex.Refusal, ex.MachineAID
	}
	// A restore whose recovery rotation waits for its owner's signature says
	// so, read from its session, so it says the same after a restart.
	if state == restoreStateRestoring && s.theRotationARestoreHolds(id) != nil {
		state, code = restoreStateAwaitingOwners, ""
	}
	text, err := restoreStatusText(code, id, identifier, nonce, state)
	if err != nil {
		writeError(w, http.StatusBadRequest, "This question cannot be answered", err.Error())
		return
	}
	seed, err := s.restoreStatusKey(id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "This machine cannot sign its answer", err.Error())
		return
	}
	sig, err := signEventBytes(text, seed)
	clear(seed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "This machine cannot sign its answer", err.Error())
		return
	}
	writeJSON(w, map[string]string{"answer": string(text), "signature": sig})
}

// endRestoreExchangesLeftByARestart ends every restore exchange a restart
// interrupted: its restore key and any content key were in memory only. A
// check run interrupted after its approval was accepted has answered nothing
// and is refused; the scratch place is erased. A restore that goes on is
// answered as carryOn, for the start to call once the server is ready for it.
//
// A put-back ends the relay session and waits for the server's own lock (s.mu),
// so this is called without it, and before the start reads anything a restore
// writes.
func (s *CoreServer) endRestoreExchangesLeftByARestart() (carryOn func()) {
	carryOn = func() {}
	if s.DataStore == nil {
		return carryOn
	}
	_ = os.RemoveAll(filepath.Join(s.DataDir, "restore-scratch"))
	// First every put-back a stop interrupted: it may put back the exchange's
	// own record, so the exchange is read after it.
	puttingBack := s.finishPuttingBack()
	ex, err := s.DataStore.LiveExchange()
	if err != nil || !isARestoreKind(ex.Kind) {
		return carryOn
	}
	if goesOn, decided := s.resumeARestoreGoingLive(ex, puttingBack); decided {
		if goesOn != nil {
			carryOn = func() { s.inRestoreWork(goesOn) }
		}
		return carryOn
	}
	state, code := restoreStateExpired, ""
	if ex.State == restoreStateOpening {
		state, code = restoreStateRefused, "interrupted"
	}
	if err := s.DataStore.EndRestoreExchange(ex.ID, []string{ex.State}, state, code); err != nil {
		log.Printf("[restore] could not end the exchange a restart interrupted: %v", err)
	}
	return carryOn
}

func constantTimeEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// markTheCheckSpent records that this machine has taken a check's approval,
// so it takes nothing more until its store is erased.
func (s *CoreServer) markTheCheckSpent() {
	if err := os.WriteFile(filepath.Join(s.DataDir, checkSpentMarker), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		log.Printf("[restore] could not record that this machine is spent: %v", err)
	}
}

// handOverEvidence is what a restore that goes live gives the proof its
// identity record is written behind (foundingproof.HandOver): records, the
// identity's log as the check took it from its witnesses, with the receipts
// those witnesses hold for it, asked for now; and the owner who approved the
// restore, with that owner's log, whose signatures over the approval the
// check has verified. An identity whose keys its machine handed to its owners
// is recorded only where these bear the hand-over out; for any other identity
// they are not read. Receipts that fall short are handed on as they are, and
// judged there. Today no handed-over identity gets this far: the check above
// refuses it first (foundingproof.HandOver says how), so the evidence is read
// by nothing yet.
func (s *CoreServer) handOverEvidence(aid string, records []map[string]interface{}, owner string, ownerLog []map[string]interface{}) (*foundingproof.HandOver, error) {
	witnessed, err := signedEventsOfRecords(records)
	if err != nil {
		return nil, fmt.Errorf("the identity's witnessed log: %w", err)
	}
	approverLog, err := signedEventsOfRecords(ownerLog)
	if err != nil {
		return nil, fmt.Errorf("the owner identity's log: %w", err)
	}
	return &foundingproof.HandOver{Witnessed: witnessed, Receipts: s.askTheWitnesses(aid, records).Receipts,
		Approver: owner, ApproverLog: approverLog}, nil
}

// signedEventsOfRecords is a verified log's records as signed events: each
// event's bytes and every controller signature it carries.
func signedEventsOfRecords(records []map[string]interface{}) ([]drivers.SignedEventBytes, error) {
	out := make([]drivers.SignedEventBytes, 0, len(records))
	for i, rec := range records {
		rawB64, _ := rec["raw_bytes_b64"].(string)
		raw, err := drivers.DecodeRawBytes(rawB64)
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("event %d carries no signed bytes", i)
		}
		var sigs []string
		for _, sig := range drivers.RecordSignatures(rec) {
			at, err := drivers.ReadControllerSignature(sig)
			if err != nil {
				return nil, fmt.Errorf("event %d: %w", i, err)
			}
			sigs = append(sigs, at.QB64)
		}
		out = append(out, drivers.SignedEventBytes{RawB64: base64.StdEncoding.EncodeToString(raw), Sigs: sigs})
	}
	return out, nil
}
