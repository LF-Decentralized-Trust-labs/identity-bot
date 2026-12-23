package server

// The owner's device's side of a restore by an owner's approval (ADR-029
// Amendment 6, contracts/recovery/recovery-exchange.md, "The owner's device, in
// order").
//
// The device reads the code a carrier shows, fetches the offer from the
// machine itself with its own nonce, and checks, in order and before it
// releases anything: the archive's header; the machine (the one attestation
// check, chain last, against the restore binding and the nonce); that it owns
// the identity, from both logs; the identity's log from its witnesses and the
// archive's signature at index 0 under the key in force at its place; and that
// its own owner seal key opens the archive. It then answers what a screen shows
// and holds the content key in memory until the person approves or declines.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/endpointrecord"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/keyderivation"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// restoreLook is one code a person scanned, as the device checked it, kept in
// memory only.
type restoreLook struct {
	ID string
	// url is where the machine's restore routes are reached, from the code.
	url        string
	offer      restoreOffer
	manifest   backup.Manifest
	owner      store.MachineOwnerIdentity
	contentKey []byte
	witnessed  backup.KeyLogPlace
	// records is the identity's log as its witnesses hold it, verified: the
	// approval of a restore that goes live names the owner's part of the
	// recovery rotation from it.
	records []map[string]interface{}
	// measurement and development are what the machine's report said, for
	// the record of where the identity runs once it is live.
	measurement string
	development bool
	// runningNotChecked is that this device holds no address for the
	// identity, so it could not ask whether it still runs: the person must
	// say it has stopped before the approval goes.
	runningNotChecked bool
	created           time.Time
}

var restoreLooksOf sync.Map // *CoreServer -> *sync.Map of id -> *restoreLook

func (s *CoreServer) restoreLooks() *sync.Map {
	v, _ := restoreLooksOf.LoadOrStore(s, &sync.Map{})
	return v.(*sync.Map)
}

// restoreHTTP is how the device reaches a machine. A variable so a test can
// point it at a test server.
var restoreHTTP = &http.Client{Timeout: 30 * time.Second}

func (s *CoreServer) mountRestoreDeviceRoutes(r chi.Router) {
	r.Post("/restore/device/look", s.handleRestoreLook)
	r.Post("/restore/device/approve", s.handleRestoreDeviceApprove)
	r.Post("/restore/device/decline", s.handleRestoreDeviceDecline)
	r.Post("/restore/device/outcome", s.handleRestoreDeviceOutcome)
}

// restoreConsent is what the consent call answers for a screen to show.
type restoreConsent struct {
	LookID           string `json:"look_id"`
	Purpose          string `json:"purpose"`
	Identifier       string `json:"identifier"`
	ArchiveMadeAt    string `json:"archive_made_at"`
	ChangedAfter     bool   `json:"changed_after"`
	NewerArchiveSeen string `json:"newer_archive_seen,omitempty"`
	MachineURL       string `json:"machine_url"`
	Measurement      string `json:"measurement"`
	MatchNumber      string `json:"match_number"`
	DevelopmentOnly  bool   `json:"development_attestation,omitempty"`
	// FirmwareNotChecked is that this device's list sets no minimum firmware
	// level for the machine's software, so its firmware was not checked. Only
	// a development build goes on without one; a production build refuses
	// (tcb_policy_missing).
	FirmwareNotChecked bool `json:"firmware_not_checked,omitempty"`
	// RunningNotChecked is, for a restore that goes live, that this device
	// holds no address for the identity, so it could not ask whether the
	// identity still answers there: the person must say it has stopped.
	RunningNotChecked bool `json:"running_not_checked,omitempty"`
	// MeasurementNotChecked is that a development build accepted the
	// machine's measurement without its being on this device's list,
	// because the report chained to the hardware vendor and carries the
	// debug marker (checkTheReportFully decides it). A report the development
	// root signed is accepted only at the development measurement, which is
	// a check, so it never sets this. Never set in a production build, which
	// refuses (measurement_not_accepted).
	MeasurementNotChecked bool `json:"measurement_not_checked,omitempty"`
}

func (s *CoreServer) handleRestoreLook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	look, consent, err := s.lookAtARestore(body.Code)
	if err != nil {
		var rr *restoreRefusal
		if !errors.As(err, &rr) {
			rr = refusedAs("internal", "%v", err)
		}
		// A refusal after the device knows it owns the identity is said to the
		// machine too, signed, so the carrier can say why.
		if look != nil && look.owner.AID != "" {
			_ = s.declineTo(look, rr.Code)
		}
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, rr)
		return
	}
	s.pruneLooks()
	s.restoreLooks().Store(look.ID, look)
	writeJSON(w, consent)
}

// lookAtARestore is the device's steps 1 to 7.
func (s *CoreServer) lookAtARestore(code string) (*restoreLook, *restoreConsent, error) {
	machineURL, exchangeID, err := readRestoreCode(code)
	if err != nil {
		return nil, nil, refusedAs("origin_mismatch", "%v", err)
	}
	nonce := randomB64url()
	offer, err := fetchRestoreOffer(machineURL, exchangeID, nonce)
	if err != nil {
		return nil, nil, err
	}
	if offer.MachineURL != machineURL || offer.ExchangeID != exchangeID {
		return nil, nil, refusedAs("origin_mismatch", "the offer is not the code's machine or exchange")
	}
	offer.nonce = nonce
	look := &restoreLook{ID: randomB64url(), url: machineURL, offer: *offer, created: time.Now()}

	// Steps 1 and the start of 2: the header, the offer's life and its binding.
	header, binding, rerr := judgeTheOffer(*offer, time.Now())
	if rerr != nil {
		return nil, nil, rerr
	}
	m := header.Manifest()
	look.manifest = m

	// The rest of step 2: the machine, before anything about the identity is
	// asked of anybody.
	report, measurementNotChecked, err := checkTheReportFully(offer.Attestation,
		secureenclave.BindReportData(iacrypto.RestoreReportValue(binding, nonce)),
		s.acceptableMeasurement, s.verifySNPChain, s.minimumTCB)
	if err != nil {
		var a *attestationRefusal
		if errors.As(err, &a) {
			return nil, nil, refusedAs(a.code, "%v", a.err)
		}
		return nil, nil, refusedAs("attestation_chain_invalid", "%v", err)
	}

	// Step 3: ownership.
	owner, err := s.ownerIdentityOf(m.IdentityAID)
	if err != nil {
		return nil, nil, err
	}
	look.owner = owner

	// Step 4: the identity's log, from its witnesses.
	start, err := s.whereTheIdentityStarted(m.IdentityAID)
	if err != nil {
		return look, nil, err
	}
	witnessed, err := s.readTheWitnessedLog(m.IdentityAID, start, 1, len(start))
	if err != nil {
		return look, nil, witnessedLogRefusal(err)
	}
	records := append(start, witnessed.beyond...)
	if _, err := header.SignedBy(func(sn string) (backup.KeyLogPlace, bool) { return placeInRecords(records, sn) }); err != nil {
		return look, nil, archiveRefusal(err)
	}
	kelSN, _ := strconv.ParseUint(m.KelSN, 16, 64)
	archived := len(records)
	for i, rec := range records {
		if at, _ := strconv.ParseUint(recordEvent(rec).S, 16, 64); at > kelSN {
			archived = i
			break
		}
	}
	changedAfter := archived < len(records)
	if i, ok := theOwnersChangeBeyond(records[:archived], records[archived:]); ok {
		return look, nil, refusedAs("ownership_changed", "an establishment event at %s names other owners", recordEvent(records[archived+i]).S)
	}
	tip := recordEvent(records[len(records)-1])
	look.witnessed = backup.KeyLogPlace{SN: tip.S, SAID: tip.D}
	look.records = records
	if offer.Purpose == restoreRoleRestore {
		if rr := whatARestoreThatGoesLiveRefuses(records, tip.S, owner.AID); rr != nil {
			return look, nil, rr
		}
	}
	ownerLog, _ := json.Marshal(s.kelToPresent(owner.AID))
	var ownerRecords []map[string]interface{}
	_ = json.Unmarshal(ownerLog, &ownerRecords)
	if err := ownedFromBothLogs(records, ownerRecords, owner.AID); err != nil {
		return look, nil, err
	}

	// Step 6, for a restore that goes live: the identity must not answer at
	// the address this device holds for it. A probe, not a proof: an address
	// a network attacker hides answers nothing either (ADR-029 Amendment 6).
	runningNotChecked := false
	if offer.Purpose == restoreRoleRestore {
		address := s.recordedAddressOf(m.IdentityAID)
		switch {
		case address == "":
			runningNotChecked = true
		case addressProvesTheKey(restoreHTTP, address, m.IdentityAID, records) == nil:
			return look, nil, refusedAs("still_running", "%s proved the identity's key in force", address)
		}
	}

	// Step 7: it can open.
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return look, nil, refusedAs("cannot_open", "this device has no root seed: %v", err)
	}
	if err := keyderivation.CheckScheme(owner.KeyScheme); err != nil {
		clear(root)
		return look, nil, refusedAs("cannot_open", "owner identity %s cannot open it: %v", owner.AID, err)
	}
	// Opened as the words alone would open it: from the bytes in the header,
	// never from the ones this device holds, so an archive the words could not
	// open is not approved. Then the header's bytes must be this owner
	// identity's: a header naming other bytes would be opened by a key this
	// owner never gave the machine.
	key, headerBytes, ok := backup.OwnerSlotOpenedFromItsBytes(m, root, owner.KeyBytes)
	clear(root)
	if !ok {
		return look, nil, refusedAs("cannot_open", "no slot opens with the key of the owner bytes it carries")
	}
	if !bytes.Equal(headerBytes, owner.KeyBytes) {
		clear(key)
		return look, nil, refusedAs("header_names_other_owner_bytes",
			"the slot that opened carries owner bytes other than this owner identity's")
	}
	if !backup.ContentKeyMatches(m, key) {
		clear(key)
		return look, nil, refusedAs("content_key_mismatch", "the opened key does not match the archive's commitment")
	}
	look.contentKey = key

	match, _ := iacrypto.RestoreMatchNumber(binding)
	consent := &restoreConsent{
		LookID: look.ID, Purpose: offer.Purpose, Identifier: m.IdentityAID, ArchiveMadeAt: m.CreatedAt,
		ChangedAfter: changedAfter, MachineURL: look.url, Measurement: report.MeasurementHex(), MatchNumber: match,
		DevelopmentOnly: report.DebugAllowed(),
	}
	consent.MeasurementNotChecked = measurementNotChecked
	if _, has := s.minimumTCB(report.Measurement); !has {
		consent.FirmwareNotChecked = true
	}
	consent.RunningNotChecked = runningNotChecked
	look.measurement, look.development = report.MeasurementHex(), report.DebugAllowed()
	look.runningNotChecked = runningNotChecked
	if newest := s.newestArchiveSeen(m.IdentityAID); newest != "" && newest > m.CreatedAt {
		consent.NewerArchiveSeen = newest
	}
	return look, consent, nil
}

// ownerIdentityOf is the owner identity this device holds for an Identity
// Agent: the one whose log anchors it and that was not given up.
func (s *CoreServer) ownerIdentityOf(m string) (store.MachineOwnerIdentity, error) {
	ids, err := s.DataStore.MachineOwnerIdentities()
	if err != nil {
		return store.MachineOwnerIdentity{}, refusedAs("internal", "%v", err)
	}
	givenUp := false
	for _, id := range ids {
		if id.AnchoredM != m {
			continue
		}
		if id.GivenUpFor != "" {
			givenUp = true
			continue
		}
		return id, nil
	}
	if givenUp {
		return store.MachineOwnerIdentity{}, refusedAs("owner_identity_given_up", "the owner identity this device holds for %s was given up", m)
	}
	return store.MachineOwnerIdentity{}, refusedAs("not_an_owner", "this device holds no owner identity that owns %s", m)
}

// whereTheIdentityStarted is the identity's inception as this device checked
// it when it founded the identity: the starting point that names its
// witnesses.
func (s *CoreServer) whereTheIdentityStarted(m string) ([]map[string]interface{}, error) {
	attempts, err := s.DataStore.FoundingAttempts()
	if err != nil {
		return nil, refusedAs("internal", "%v", err)
	}
	for _, a := range attempts {
		if a.MachineAID == m && len(a.CheckedEvent) > 0 {
			// Kept as the attachment that followed the event: a count of one
			// controller signature, then the signature.
			sig := a.CheckedSignature
			if strings.HasPrefix(sig, "-AAB") {
				sig = sig[len("-AAB"):]
			}
			return []map[string]interface{}{{
				"raw_bytes_b64":  base64.StdEncoding.EncodeToString(a.CheckedEvent),
				"cesr_signature": sig,
			}}, nil
		}
	}
	return nil, refusedAs("not_an_owner", "this device keeps no record of how %s was founded", m)
}

// ownedFromBothLogs is ADR-087 decision 3 on the identity's log and the
// owner identity's.
func ownedFromBothLogs(machine, owner []map[string]interface{}, ownerAID string) error {
	mm, err := drivers.SignedMessagesFromRecords(machine)
	if err != nil {
		return refusedAs("not_owned", "%v", err)
	}
	om, err := drivers.SignedMessagesFromRecords(owner)
	if err != nil {
		return refusedAs("owner_log_invalid", "%v", err)
	}
	if got := ownership.Check(ownership.Log{Messages: mm}, ownership.Log{Messages: om}, ownership.Options{}); !got.Owned() || got.Owner != ownerAID {
		return refusedAs("not_owned", "%s: %s", got.Reason, got.Detail)
	}
	return nil
}

func fetchRestoreOffer(machineURL, exchangeID, nonce string) (*restoreOffer, error) {
	resp, err := restoreHTTP.Get(machineURL + "/api/restore/exchanges/" + exchangeID + "/offer?nonce=" + nonce)
	if err != nil {
		return nil, refusedAs("origin_mismatch", "the machine could not be reached at %s: %v", machineURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxRestoreRequest))
	if resp.StatusCode != http.StatusOK {
		return nil, refusedAs("exchange_unknown", "the machine answered %d: %s", resp.StatusCode, raw)
	}
	var offer restoreOffer
	if err := json.Unmarshal(raw, &offer); err != nil {
		return nil, refusedAs("exchange_unknown", "the offer is unreadable: %v", err)
	}
	return &offer, nil
}

func randomB64url() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- approve and decline ---

func (s *CoreServer) takeLook(id string) *restoreLook {
	s.pruneLooks()
	v, ok := s.restoreLooks().LoadAndDelete(id)
	if !ok {
		return nil
	}
	return v.(*restoreLook)
}

// How long the device holds what it looked at: a content key no longer than
// an offer lives, in memory; and what it approved, on disk, long enough to ask
// what became of it.
const (
	restoreLookLife     = restoreOfferLife
	restoreApprovedLife = restoreCheckWitnessWait + time.Hour
)

// pruneLooks wipes and forgets every look older than its life.
func (s *CoreServer) pruneLooks() {
	now := time.Now()
	s.restoreLooks().Range(func(k, v any) bool {
		look := v.(*restoreLook)
		if now.Sub(look.created) > restoreLookLife {
			clear(look.contentKey)
			s.restoreLooks().Delete(k)
		}
		return true
	})
}

func (s *CoreServer) handleRestoreDeviceApprove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LookID string `json:"look_id"`
		// IdentityStopped is the person saying the identity has stopped
		// running, which a restore needs where the device could not ask
		// (running_not_checked).
		IdentityStopped bool `json:"identity_stopped"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	look := s.takeLook(body.LookID)
	if look == nil {
		writeError(w, http.StatusNotFound, "Nothing to approve", "look at the code again")
		return
	}
	defer clear(look.contentKey)
	if time.Since(look.created) > restoreLookLife {
		writeRestoreRefusal(w, http.StatusGone, refusedAs("offer_expired", "look at the code again"))
		return
	}
	if look.runningNotChecked && !body.IdentityStopped {
		// Kept, with its own copy of the key, so the person can say it and
		// approve the same look; this copy is wiped on return as ever.
		kept := *look
		kept.contentKey = append([]byte(nil), look.contentKey...)
		s.restoreLooks().Store(look.ID, &kept)
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, refusedAs("stop_not_confirmed",
			"this device could not ask whether the identity still runs: say it has stopped to approve"))
		return
	}
	approvalBody, err := s.sealAndSign(look)
	if err != nil {
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, refusedAs(codeOf(err), "%v", err))
		return
	}
	raw, _ := json.Marshal(approvalBody)
	resp, err := restoreHTTP.Post(look.url+"/api/restore/approve", "application/json", bytes.NewReader(raw))
	if err != nil {
		writeError(w, http.StatusBadGateway, "The machine did not answer", err.Error())
		return
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxRestoreRequest))
	// What was approved is kept on disk, public values only, so this device
	// learns the outcome after it restarts too.
	if err := s.DataStore.KeepRestoreApproval(store.RestoreApproval{ExchangeID: look.offer.ExchangeID,
		IdentityAID: look.manifest.IdentityAID, OwnerAID: look.owner.AID, MachineURL: look.url,
		BackupSigningKey: look.offer.BackupSigningKey, ArchiveMadeAt: look.manifest.CreatedAt,
		Measurement: look.measurement, Development: look.development,
		ApprovedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		log.Printf("[restore] what this device approved could not be kept: %v", err)
	}
	if resp.StatusCode/100 == 2 && look.offer.Purpose == restoreRoleRestore {
		// The device follows the restore by itself to the rotation it must
		// sign as the owner, so the person approves once.
		if approved, err := s.DataStore.RestoreApprovalOf(look.offer.ExchangeID); err == nil {
			s.inBackground(func(ctx context.Context) { s.followTheRestoreToItsRotation(ctx, approved) })
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(answer)
}

// sealAndSign seals the content key to the restore key and signs the approval
// as the owner identity, by the key its log puts in force, at index 0.
func (s *CoreServer) sealAndSign(look *restoreLook) (*restoreApprovalBody, error) {
	o, m := look.offer, look.manifest
	restorePub, err := base64.StdEncoding.DecodeString(o.RestorePublicKeyB64)
	if err != nil {
		return nil, refusedAs("sealed_key_mismatch", "the restore key is unreadable")
	}
	aad, err := restoreAAD(o.ExchangeID, o.HeaderDigest, look.owner.AID, o.RestorePublicKeyB64)
	if err != nil {
		return nil, err
	}
	sealed, err := backup.SealContentKey(restorePub, look.contentKey, aad, nil)
	if err != nil {
		return nil, refusedAs("sealed_key_mismatch", "%v", err)
	}
	digest, _ := backup.SealedKeyDigest(sealed)
	report, _ := base64.StdEncoding.DecodeString(o.Attestation)
	parsed, err := secureenclave.ParseSNPReport(report)
	if err != nil {
		return nil, refusedAs("attestation_missing", "%v", err)
	}
	nonce, err := reportNonceOf(o, parsed)
	if err != nil {
		return nil, err
	}
	a := restoreApproval{
		AttestationNonce: nonce, BackupSigningKey: o.BackupSigningKey, CiphertextDigest: m.CiphertextDigestQB64,
		ExchangeID: o.ExchangeID, ExpiresAt: o.ExpiresAt, HeaderDigest: o.HeaderDigest, Identifier: m.IdentityAID,
		KelSAID: m.KelSAID, KelSN: m.KelSN, MachineURL: o.MachineURL, Measurement: parsed.MeasurementHex(),
		OwnerAID: look.owner.AID, RestorePublicKeyB64: o.RestorePublicKeyB64, Role: o.Purpose, SealedKeyDigest: digest,
		WitnessedSAID: look.witnessed.SAID, WitnessedSN: look.witnessed.SN,
	}
	if o.Purpose == restoreRoleRestore {
		// Where the owners name the identity's keys, the approval names
		// this owner's part of the recovery rotation: the machine prepares
		// the rotation from it, and this device signs the rotation itself.
		part, err := s.theOwnersPartOfARestore(look.records, look.owner.AID)
		if err != nil {
			return nil, err
		}
		a.OwnerKey, a.OwnerNextDigest, a.OwnerNextPostQuantumDigest = part.Key, part.NextDigest, part.NextPostQuantumDigest
	}
	text, err := a.text()
	if err != nil {
		return nil, err
	}
	sig, err := s.signIndexedAsOwnerIdentity(look.owner, text)
	if err != nil {
		return nil, err
	}
	body := &restoreApprovalBody{ExchangeID: o.ExchangeID}
	body.Approvals = append(body.Approvals, struct {
		Text         string                   `json:"text"`
		Signatures   []string                 `json:"signatures"`
		OwnerKEL     []map[string]interface{} `json:"owner_kel"`
		SealedKeyB64 string                   `json:"sealed_key_b64"`
	}{Text: string(text), Signatures: []string{sig}, OwnerKEL: s.ownerRecords(look.owner.AID),
		SealedKeyB64: base64.StdEncoding.EncodeToString(sealed)})
	return body, nil
}

// reportNonceOf is the nonce this device's look attested: the one whose report
// data the report carries. The device keeps none apart from the look, so it is
// read back by trying the one it sent, kept in the offer it fetched.
func reportNonceOf(o restoreOffer, report *secureenclave.ParsedReport) (string, error) {
	if o.nonce != "" && bytes.Equal(report.ReportData,
		secureenclave.BindReportData(iacrypto.RestoreReportValue(o.AttestationBinding, o.nonce))) {
		return o.nonce, nil
	}
	return "", refusedAs("attestation_binding_mismatch", "the report does not cover this device's nonce")
}

// signIndexedAsOwnerIdentity signs text as an owner identity this device
// minted, with its key at index 0 of its key state in force.
func (s *CoreServer) signIndexedAsOwnerIdentity(owner store.MachineOwnerIdentity, text []byte) (string, error) {
	seed, err := s.ownerIdentitySigningSeed(owner)
	if err != nil {
		return "", err
	}
	defer clear(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	return keri.EncodeIndexedSignature(ed25519.Sign(priv, text), keri.SamePlace(0))
}

func (s *CoreServer) ownerRecords(aid string) []map[string]interface{} {
	raw, _ := json.Marshal(s.kelToPresent(aid))
	var out []map[string]interface{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *CoreServer) handleRestoreDeviceDecline(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LookID string `json:"look_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	look := s.takeLook(body.LookID)
	if look == nil {
		writeError(w, http.StatusNotFound, "Nothing to decline", "look at the code again")
		return
	}
	clear(look.contentKey)
	if err := s.declineTo(look, "declined"); err != nil {
		writeError(w, http.StatusBadGateway, "The machine did not take the decline", err.Error())
		return
	}
	writeJSON(w, map[string]any{"declined": true})
}

// declineTo tells the machine, signed by the owner identity, why it declined.
func (s *CoreServer) declineTo(look *restoreLook, code string) error {
	text, err := restoreDeclineText(code, look.offer.ExchangeID, look.owner.AID)
	if err != nil {
		return err
	}
	sig, err := s.signIndexedAsOwnerIdentity(look.owner, text)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"text": string(text), "signatures": []string{sig}, "owner_kel": s.ownerRecords(look.owner.AID)})
	resp, err := restoreHTTP.Post(look.url+"/api/restore/decline", "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the machine answered %d", resp.StatusCode)
	}
	return nil
}

// --- the outcome ---

// handleRestoreDeviceOutcome asks the machine what became of an exchange this
// device approved, checks the signed answer against the offer's attested key,
// and records the archive's date once the machine answers passed (or live),
// never before. What was approved is read from this device's store, so the
// question can be asked after it restarts.
func (s *CoreServer) handleRestoreDeviceOutcome(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExchangeID string `json:"exchange_id"`
		// AbandonEarlier is the person's confirmation that a different
		// rotation this device signed from the same establishment event was
		// never finished (signTheRestoresRotation). The answer's
		// refusal_code says when to offer it.
		AbandonEarlier bool `json:"abandon_earlier"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	_ = s.DataStore.ForgetRestoreApprovals("", time.Now().Add(-restoreApprovedLife))
	approved, err := s.DataStore.RestoreApprovalOf(body.ExchangeID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Not approved here", "this device approved no such exchange")
		return
	}
	state, code, err := askWhatBecameOfIt(approved)
	if err != nil {
		writeError(w, http.StatusBadGateway, "No signed answer", err.Error())
		return
	}
	if state == restoreStateAwaitingOwners {
		// The machine holds the recovery rotation for this owner's
		// signature: sign it, and answer that the restore carries on.
		c, err := s.takePartInTheRestoresRotation(approved, body.AbandonEarlier)
		if err == nil && c != nil {
			// The owners' ceremony this owner opened makes the rotation: the
			// restore waits for it, and each owner is handed their
			// invitation.
			writeJSON(w, map[string]any{"state": restoreStateAwaitingOwners, "code": "",
				"ceremony_id": c.ID, "invitations": theInvitationsOf(c)})
			return
		}
		if err != nil {
			out := map[string]any{"state": restoreStateAwaitingOwners, "code": "", "waiting": err.Error()}
			var another *anotherRotationSigned
			if errors.As(err, &another) {
				out["refusal_code"] = refusedAsAnotherRotationSigned
			}
			writeJSON(w, out)
			return
		}
		writeJSON(w, map[string]any{"state": restoreStateRestoring, "code": ""})
		return
	}
	if state == restoreStateLive {
		// Believed only once the new address proves the identity's key in
		// force (ADR-087 decision 5); then this device's record of where the
		// identity runs moves there.
		if err := s.theRestoredIdentityAnswersThere(approved); err != nil {
			writeJSON(w, map[string]any{"state": restoreStateRestoring, "code": "", "waiting": err.Error()})
			return
		}
	}
	if state == restoreStatePassed || state == restoreStateLive {
		s.recordArchiveSeen(approved.IdentityAID, approved.ArchiveMadeAt)
	}
	if state == restoreStatePassed || state == restoreStateLive || state == restoreStateRefused || state == restoreStateExpired {
		_ = s.DataStore.ForgetRestoreApprovals(body.ExchangeID, time.Time{})
	}
	writeJSON(w, map[string]any{"state": state, "code": code})
}

func askWhatBecameOfIt(approved *store.RestoreApproval) (state, code string, err error) {
	fields, err := theMachinesSignedAnswer(approved, "", restoreRoleStatus)
	if err != nil {
		return "", "", err
	}
	return fields["state"], fields["code"], nil
}

// The creation time of the newest archive of each Identity Agent this device
// has seen restore or pass a check (for "you have seen a newer backup").

const archivesSeenFile = "archives_seen.json"

var archivesSeenMu sync.Mutex

func (s *CoreServer) newestArchiveSeen(m string) string {
	archivesSeenMu.Lock()
	defer archivesSeenMu.Unlock()
	seen := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(s.DataDir, archivesSeenFile)); err == nil {
		_ = json.Unmarshal(raw, &seen)
	}
	return seen[m]
}

func (s *CoreServer) recordArchiveSeen(m, createdAt string) {
	archivesSeenMu.Lock()
	defer archivesSeenMu.Unlock()
	path := filepath.Join(s.DataDir, archivesSeenFile)
	seen := map[string]string{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &seen)
	}
	if createdAt > seen[m] {
		seen[m] = createdAt
		raw, _ := json.Marshal(seen)
		_ = os.WriteFile(path, raw, 0o600)
	}
}

// minimumTCB is the firmware level this device accepts beside a measurement.
// It travels in the signed measurement list beside each measurement
// (contracts/recovery/recovery-exchange.md); a list that names none answers
// false, which a production device refuses and a development build allows.
func (s *CoreServer) minimumTCB(measurement []byte) (secureenclave.ReportedTCB, bool) {
	floor, ok := s.MinimumTCB[hex.EncodeToString(measurement)]
	return floor, ok
}

// judgeTheOffer is the device's checks of an offer that need no network: the
// header is the one its digest names, in its one form and eligible; the offer
// is still alive and expires no more than 15 minutes ahead; and its binding is
// the one its fields give.
func judgeTheOffer(offer restoreOffer, now time.Time) (*backup.SignedHeader, string, *restoreRefusal) {
	header, err := base64.StdEncoding.DecodeString(offer.HeaderB64)
	if err != nil {
		return nil, "", refusedAs("header_not_canonical", "the header is unreadable")
	}
	if d, _ := backup.HeaderDigest(header); d != offer.HeaderDigest {
		return nil, "", refusedAs("header_not_canonical", "the header is not the one its digest names")
	}
	signedHeader, err := backup.ReadSignedHeader(header)
	if err != nil {
		return nil, "", archiveRefusal(err)
	}
	if err := backup.CheckEligible(signedHeader.Manifest()); err != nil {
		if errors.Is(err, backup.ErrNotEligibleForApproval) {
			return nil, "", refusedAs("archive_not_eligible", "%v", err)
		}
		return nil, "", refusedAs("archive_needs_more_than_an_owner", "%v", err)
	}
	expires, err := time.Parse(time.RFC3339, offer.ExpiresAt)
	if err != nil || now.After(expires) || expires.Sub(now) > restoreOfferLife {
		return nil, "", refusedAs("offer_expired", "the offer expires at %s", offer.ExpiresAt)
	}
	binding, err := iacrypto.RestoreBinding(offer.ExchangeID, offer.Purpose, offer.MachineURL,
		offer.RestorePublicKeyB64, offer.BackupSigningKey, offer.HeaderDigest, offer.ExpiresAt)
	if err != nil || binding != offer.AttestationBinding {
		return nil, "", refusedAs("attestation_binding_mismatch", "the offer's binding is not the one its fields give")
	}
	return signedHeader, binding, nil
}

// recordedAddressOf is where this device last knew an Identity Agent to run.
func (s *CoreServer) recordedAddressOf(m string) string {
	agents, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		return ""
	}
	for _, a := range agents {
		if a.AID == m {
			return a.URL
		}
	}
	return ""
}

// addressProvesTheKey asks address, through client, to prove it holds aid's key
// in force, as records (aid's verified log) put it.
func addressProvesTheKey(client *http.Client, address, aid string, records []map[string]interface{}) error {
	var events []map[string]interface{}
	key := ""
	for _, rec := range records {
		raw, err := drivers.DecodeRawBytes(fmt.Sprint(rec["raw_bytes_b64"]))
		if err != nil {
			return err
		}
		var ev map[string]interface{}
		if err := json.Unmarshal(raw, &ev); err != nil {
			return err
		}
		events = append(events, ev)
		if e := recordEvent(rec); e.T == "icp" || e.T == "rot" || e.T == "dip" || e.T == "drt" {
			key = drivers.SigningKeyOfRaw(raw)
		}
	}
	if key == "" {
		return fmt.Errorf("the log of %s names no one key that signs for it, so no address can prove it holds it", aid)
	}
	p, err := askForAKeyProof(client, address, aid)
	if err != nil {
		return err
	}
	return p.check(events, key, time.Now())
}

// aKeyProof is what an address answered when this device asked it to prove it
// holds aid's keys, with the question it answers.
type aKeyProof struct {
	aid, origin, challenge string
	answer                 didcomm.KeyProof
}

// errNoKeyProofGiven is an address that answered the question with something
// other than a proof, as an Identity Agent from before the question does.
var errNoKeyProofGiven = errors.New("no proof was given")

// askForAKeyProof asks address to prove it holds aid's keys in force (ADR-062,
// decision 5): two valid logs can be served by anybody, so the party answering
// there signs a challenge this device chose. Nothing is proved until check.
func askForAKeyProof(client *http.Client, address, aid string) (*aKeyProof, error) {
	origin, err := endpointrecord.OriginOf(address)
	if err != nil {
		return nil, err
	}
	p := &aKeyProof{aid: aid, origin: origin, challenge: randomB64url()}
	q := url.Values{"aid": {aid}, "origin": {origin}, "challenge": {p.challenge}}
	resp, err := client.Get(address + "/api/identity/proof?" + q.Encode())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("%w: the address answered %d: %s", errNoKeyProofGiven, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if err := boundedread.Decode(resp.Body, boundedread.Document, &p.answer); err != nil {
		return nil, err
	}
	return p, nil
}

// check is nil where the answer proves, at now, the key aid's verified log
// events ends with.
func (p *aKeyProof) check(events []map[string]interface{}, key string, now time.Time) error {
	return didcomm.CheckKeyProof(&p.answer, p.aid, p.origin, p.challenge, events, key, now)
}

// theRestoredIdentityAnswersThere checks the restored identity's new address
// proves its key in force, read again from its witnesses, and moves this
// device's record of it there.
func (s *CoreServer) theRestoredIdentityAnswersThere(approved *store.RestoreApproval) error {
	m := approved.IdentityAID
	start, err := s.whereTheIdentityStarted(m)
	if err != nil {
		return err
	}
	witnessed, err := s.readTheWitnessedLog(m, start, 1, len(start))
	if err != nil {
		return err
	}
	records := append(start, witnessed.beyond...)
	if err := addressProvesTheKey(restoreHTTP, approved.MachineURL, m, records); err != nil {
		return fmt.Errorf("the new address does not yet prove the identity's key: %w", err)
	}
	// Sealed is that the hardware proved itself, as at an adoption: its report
	// was checked before anything was released, and it does not allow
	// debugging. A development attestation is not recorded as sealed.
	kind := ""
	if x, ok, _ := s.DataStore.MachineOwnerIdentity(approved.OwnerAID); ok {
		kind = x.Kind
	}
	return s.DataStore.MoveAdoptedAgent(store.AdoptedAgent{AID: m, URL: approved.MachineURL, Kind: kind,
		Measurement: approved.Measurement, Sealed: !approved.Development, OwnerAID: approved.OwnerAID})
}
