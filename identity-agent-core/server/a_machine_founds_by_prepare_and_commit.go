package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/devicekind"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/buildmode"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/login"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A machine founds its Identity Agent by an exchange: offer, prepare, commit
// (ADR-087 decisions 6 and 7 and Amendment 1, ADR-038 Amendment 2, ADR-034
// Amendment 1).
//
// The machine never founds an identity that is not yet anchored. At begin it
// offers the keys it will found with, derived through a founding salt it
// keeps with the exchange. At prepare it checks the claim, fixes its
// witnesses, builds and signs its inception naming the owner identity, adds
// nothing to any log, and keeps the exchange before it answers. The owner's
// device checks those exact bytes, anchors them in the owner identity's own
// key log, and presents that log at commit. The machine commits the bytes it
// prepared only when that log anchors them.
//
// A prepared founding that is never committed expires 24 hours after it was
// prepared, and the machine then erases its salt and its prepared event, so
// nobody holding only the root seed can sign as that event. Anybody may ask
// what became of an exchange; the answer is signed with the backup signing
// key of the offer, so a device gives up on "expired" only when the machine
// said so.
//
// Each of these routes answers before any owner exists. Each is checked by
// what it carries: prepare by the claim's signatures, commit by the owner's
// anchor, cancel by the claimer's signature or by being made at the
// computer's own screen. The status route still answers after founding; it
// tells only whether the machine is being founded and the identifier its
// published key log carries.

// foundingLifetime is how long a prepared founding lasts.
const foundingLifetime = 24 * time.Hour

// foundingMu is held by every step that reads and changes the exchange, so
// one step at a time sees it.
var foundingMu sync.Mutex

// pairingBeginResponse is the machine's offer.
type pairingBeginResponse struct {
	// ExchangeID names the exchange this offer begins. Prepare, commit and
	// cancel carry it, and the claimer signs it.
	ExchangeID string `json:"exchange_id"`
	// PairwiseAID is the identity the machine published for discovery,
	// echoed so a device can confirm it is founding the machine it resolved.
	PairwiseAID string `json:"pairwise_aid"`
	// PublicKey is the key the founding names first and is signed with: the
	// machine's own key, the public half. The machine offers no next key: a
	// founding's next keys are its owner's (ADR-087 Amendment 6).
	PublicKey string `json:"public_key"`
	// Attestation is this machine's hardware vouching for the keys above and
	// the backup signing key, bound as iacrypto.PairingOfferBinding writes
	// them. Empty where the machine is not sealed hardware.
	Attestation string `json:"attestation,omitempty"`
	// BackupSigningKey is the key this machine signs its backups and its
	// answers about an exchange with, standard base64 of 32 bytes.
	BackupSigningKey string `json:"backup_signing_key,omitempty"`
	// Challenge is the nonce the claimer signs, fresh per exchange.
	Challenge string `json:"challenge"`
}

// preparedFoundingResponse is the machine's answer to prepare.
type preparedFoundingResponse struct {
	ExchangeID string `json:"exchange_id"`
	// Identifier is M, the digest of the prepared inception.
	Identifier string `json:"identifier"`
	// Prepared is the inception's exact bytes followed by the machine's
	// attached signature, as a key log carries it: what the owner's device
	// checks in full (ownership.CheckPreparedFounding).
	Prepared string `json:"prepared"`
	// ExpiresAt is when the prepared founding expires, UTC, RFC 3339, to the
	// second.
	ExpiresAt string `json:"expires_at"`
}

// expectedAtPrepare is the claim the machine admitted, as it keeps it.
type expectedAtPrepare struct {
	ClaimToken string `json:"claim_token"`
	OwnerAID   string `json:"owner_aid"`
	// FromScreen is a computer that showed a pairing code on its own screen,
	// where the person at that screen may cancel a prepared founding.
	FromScreen bool `json:"from_screen,omitempty"`
	// Origin is the origin whoever set the machine up said it serves it at,
	// held with the claim and kept when the founding commits.
	Origin string `json:"origin,omitempty"`
}

// snpReportForOffer is where a machine's own attestation comes from, behind a
// seam so a machine without sealed hardware can stand in for one during
// tests. It substitutes the source of the report, never the requirement.
var snpReportForOffer = secureenclave.GetSNPReport

// foundingKeyOf is the machine's founding key an exchange's path gives. The
// machine makes no next key: it never commits to one of its own (ADR-087
// Amendment 6, rule 9).
func foundingKeyOf(root []byte, path backup.OwnKeyPath) (string, error) {
	seed, err := path.SigningSeed(root, 0)
	if err != nil {
		return "", err
	}
	defer clear(seed)
	return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)), nil
}

// handlePairingBegin offers the keys this machine will found with, and begins
// an exchange. Asked again, it returns the same offer, after a restart too.
func (s *CoreServer) handlePairingBegin(w http.ResponseWriter, r *http.Request) {
	// A machine offers the keys it would be founded with. A person's device
	// is never offered to be owned, and neither is a front end.
	if s.refuseUnlessThisIs(w, devicekind.Machine, "offering this Identity Agent to be owned") {
		return
	}
	if s.refuseAFoundingWhileRestoring(w) {
		return
	}
	if err := s.refuseIfAlreadyPaired(w); err != nil {
		return
	}
	// Before an index is allocated. The root seed is read, never made here: a
	// machine that waits to be owned made its own when it first started.
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	// No backup's collection runs while an exchange, and its salt, are made.
	backup.FoundingGate.Lock()
	defer backup.FoundingGate.Unlock()
	foundingMu.Lock()
	defer foundingMu.Unlock()
	s.endAnExpiredExchange()
	if live, err := s.DataStore.LiveFoundingExchange(); err == nil {
		writeKeptOffer(w, live)
		return
	} else if !errors.Is(err, store.ErrNoSuchExchange) {
		writeError(w, http.StatusInternalServerError, "Could not read the exchange", err.Error())
		return
	}

	rootSeed, err := storedRootSeed(s.DataDir)
	if err != nil {
		if refuseIfRootSeedRefused(w, err) {
			return
		}
		writeError(w, http.StatusServiceUnavailable, "No key material", err.Error())
		return
	}
	// Allocated once, from the pool kept apart from every other, and never
	// again: an exchange that ends keeps that its index was used.
	idx, err := s.DataStore.AllocateNextRelationshipIndex("delegated-identity")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not allocate a key index", err.Error())
		return
	}
	// The salt is what makes this founding's keys its own whatever the index:
	// a draw, recorded like every draw a key is made from, so two foundings
	// never share one (ADR-089 Amendment 1).
	salt, err := s.drawBytes(drawPurposeFoundingSalt, backup.FoundingSaltSize, true)
	if err != nil {
		if refuseIfADrawIsRefused(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Could not make a founding salt", err.Error())
		return
	}
	id, err := newPairingChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not name the exchange", err.Error())
		return
	}
	challenge, err := newPairingChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create a challenge", err.Error())
		return
	}
	key, err := foundingKeyOf(rootSeed, backup.OwnKeyPath{Index: idx, Salt: salt})
	// Held only while the keys are derived; Go cannot promise no copy was
	// made by the runtime, so this clears the one this code holds.
	clear(rootSeed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not derive the founding key", err.Error())
		return
	}
	offer := &pairingBeginResponse{ExchangeID: id, PublicKey: key, Challenge: challenge}
	backupPub, err := secureenclave.BackupSigningPublicKey(s.DataDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError,
			"This machine cannot say what it signs its backups with", err.Error())
		return
	}
	offer.BackupSigningKey = base64.StdEncoding.EncodeToString(backupPub)
	// The hardware vouches for exactly these keys, so the owner's device can
	// establish that the offer came from a sealed machine before it anchors
	// anything over it. Silence means no such hardware, which the device
	// judges.
	offer.Attestation = attestTheseKeys(offer.PublicKey, offer.BackupSigningKey)
	pairingOnce.Lock()
	if pairingOnce.offer != nil {
		offer.PairwiseAID = pairingOnce.offer.AID
	}
	pairingOnce.Unlock()
	raw, _ := json.Marshal(offer)
	kept, _, err := s.DataStore.OfferFoundingExchange(store.FoundingExchange{
		ID: id, DerivationIndex: idx, Salt: salt, Challenge: challenge, Offer: string(raw),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not keep the exchange", err.Error())
		return
	}
	writeKeptOffer(w, kept)
}

func writeKeptOffer(w http.ResponseWriter, e *store.FoundingExchange) {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(e.Offer), &offer); err != nil {
		writeError(w, http.StatusInternalServerError, "The kept offer cannot be read", err.Error())
		return
	}
	writeJSON(w, offer)
}

// maxPrepareBody bounds a request to prepare: two key logs a sign-in may
// carry, keys and a few addresses.
const maxPrepareBody = 256 << 10

// handlePairingPrepare checks a request to prepare a founding, in the order
// ADR-038 Amendment 2 numbers the checks, and answers with the prepared
// inception, having added nothing to any log.
func (s *CoreServer) handlePairingPrepare(w http.ResponseWriter, r *http.Request) {
	if s.refuseAFoundingWhileRestoring(w) {
		return
	}
	// 0. This machine may found where it runs, with its root seed protected,
	// and has not founded already.
	if err := s.refuseIfAlreadyPaired(w); err != nil {
		return
	}
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	if s.refuseIfAnOwnerIsSealed(w) {
		return
	}
	if s.refuseWhileReplacing(w) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPrepareBody+1))
	if err != nil || len(raw) > maxPrepareBody {
		writeError(w, http.StatusRequestEntityTooLarge, "Request too large",
			"a request to prepare a founding is at most 256 KiB")
		return
	}
	// Refused, never replaced: the JSON decoder would put U+FFFD in place of
	// bytes that are not UTF-8, and the text built after it would then be one
	// nobody sent.
	if !utf8.Valid(raw) {
		writeError(w, http.StatusBadRequest, "Invalid request", "a request to prepare is valid UTF-8")
		return
	}
	var head map[string]json.RawMessage
	if err := json.Unmarshal(raw, &head); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", "a request to prepare is one JSON object")
		return
	}
	// A prepare repeated after expiry is answered as expired. An expired
	// exchange has made the machine untold, so this is asked before the
	// claim token; it tells nothing the status route does not tell anybody.
	if kept, err := s.DataStore.FoundingExchange(stringIn(head, "exchange_id")); err == nil && kept.State == store.ExchangeExpired {
		writeExpired(w, kept.ID)
		return
	}
	// 1. The claim token, first of the request's contents, so a caller
	// without it learns nothing about the rest of its request.
	expected, expectedOwner, told := expectedAdoption()
	if !told {
		if _, live := localPairingOffer(); live {
			writeError(w, http.StatusConflict, "Nobody has claimed this yet",
				"this computer is showing a code, and whoever scans it says which identity "+
					"may claim it before claiming. Scan it again from the device holding your identity")
			return
		}
		writeError(w, http.StatusConflict, "Not offered for pairing",
			"this computer has not been told who may claim it. If it is in front of you, offer it "+
				"from its own screen; otherwise it is claimed with the code issued when it was set up")
		return
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(stringIn(head, "adoption_code"))) != 1 {
		writeError(w, http.StatusForbidden, "Wrong adoption code",
			"this machine was set up for somebody, and founding it needs the code issued at that time")
		return
	}
	// 2. The claimer is the identity the machine was told to expect.
	if subtle.ConstantTimeCompare([]byte(expectedOwner), []byte(stringIn(head, "owner_aid"))) != 1 {
		writeError(w, http.StatusForbidden, "Wrong owner",
			"this machine was set up to answer to a different identity than the one claiming it")
		return
	}
	// 3. No field outside the table, and no repeated key.
	if err := refuseFieldsNotInTheTable(raw); err != nil {
		writeError(w, http.StatusBadRequest, "This request is not a request to prepare", err.Error())
		return
	}
	var req prepareFoundingRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "This request is not a request to prepare", err.Error())
		return
	}
	// 4. Each backup seal key is well formed.
	for i, k := range req.BackupSealPublicKeysB64 {
		if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != 32 {
			writeError(w, http.StatusBadRequest, "A backup seal key cannot be read",
				fmt.Sprintf("backup_seal_public_keys_b64[%d] is not standard base64 of a 32-byte key", i))
			return
		}
	}

	// 4b. There is a backup seal key: a machine founded without one would write
	// no backup. The owner bytes go one with each key (ADR-089 Amendment 1): without
	// them in each archive's header, the owner's words alone could not open
	// this machine's backups. The owner's word is enough for them: the machine cannot
	// check that they make the key, which needs the owner's root; they are in
	// the text the claimer signs; and wrong bytes harm only that owner's own
	// recovery from the words, never anybody else.
	if refuseWithoutABackupKey(w, req.BackupSealPublicKeysB64, req.BackupSealOwnerBytesB64) {
		return
	}

	// 5. The exchange is the one this machine offered. Read under the lock,
	// which is released before the checks that reach the network, so a caller
	// holding the claim token cannot hold up status, cancel or commit.
	ex, offer, text, done := s.theExchangeToPrepare(w, req)
	if done {
		return
	}

	// 6. The claimer's key log and signature.
	if req.OwnerPublicKey == "" {
		writeError(w, http.StatusBadRequest, "This identity needs its owner's key",
			"owner_public_key is required: it is the key the claimer's log puts in force")
		return
	}
	if err := s.aKeyLogAndSignatureProveControl(req.OwnerAID, req.OwnerPublicKey, req.OwnerKEL,
		req.OwnerSignature, text); err != nil {
		writeError(w, http.StatusForbidden, "This claim does not prove who is making it", err.Error())
		return
	}
	// 7. A founding owner is not the claimer, is proved the same way, and its
	// log anchors nothing yet.
	founderSig := ""
	if fo := req.FoundedOwner; fo != nil {
		if fo.AID == "" || fo.AID == req.OwnerAID {
			writeError(w, http.StatusBadRequest, "The founding owner is not separate",
				"a founding owner is a different identity from the claimer; send none to found with the claimer as owner")
			return
		}
		if fo.PublicKey == "" || fo.Signature == "" || len(fo.KEL) == 0 {
			writeError(w, http.StatusForbidden, "This claim does not prove who would own what is founded",
				"a founding owner carries its key, its key log and its signature")
			return
		}
		ownerText, err := prepareFoundingText(req, offer, foundedOwnerRole)
		if err != nil {
			writeError(w, http.StatusBadRequest, "This request cannot be signed", err.Error())
			return
		}
		if err := s.aKeyLogAndSignatureProveControl(fo.AID, fo.PublicKey, fo.KEL, fo.Signature, ownerText); err != nil {
			writeError(w, http.StatusForbidden, "This claim does not prove who would own what is founded", err.Error())
			return
		}
		founderSig = fo.Signature
	}
	// 7b. The founding owner's key, which the founding lists after the
	// machine's, signed the request itself (ADR-087 Amendment 6, rule 2).
	if err := theFoundingOwnersKey(req, offer); err != nil {
		writeError(w, http.StatusForbidden, "This claim does not carry its owner's key", err.Error())
		return
	}
	owner, _, ownerKEL := req.ownerIdentity()
	if err := aLogThatAnchorsNothing(ownerKEL); err != nil {
		writeError(w, http.StatusForbidden, "This owner identity already owns something",
			owner+" "+err.Error()+"; one owner identity owns one Identity Agent, so mint a fresh one")
		return
	}
	// 8. The identifier inside owner_did is the owner identity.
	if req.OwnerDID != nil && req.OwnerDID.AID != owner {
		writeError(w, http.StatusBadRequest, "The owner's keys name another identity",
			"owner_did names "+req.OwnerDID.AID+", and the owner identity is "+owner)
		return
	}
	// 9. Each history is put to its witnesses.
	if err := s.theWitnessesDoNotRefuse(req.OwnerAID, req.OwnerKEL); err != nil {
		writeError(w, http.StatusForbidden, "This claim does not prove who is making it", err.Error())
		return
	}
	if req.FoundedOwner != nil {
		if err := s.theWitnessesDoNotRefuse(owner, ownerKEL); err != nil {
			writeError(w, http.StatusForbidden, "This claim does not prove who would own what is founded", err.Error())
			return
		}
	}

	// The founding: witnesses fixed, the inception built and signed, nothing
	// added to any log.
	prepared, sig, machine, err := s.buildTheFounding(ex, offer, req, owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not prepare the founding", err.Error())
		return
	}
	foundingMu.Lock()
	defer foundingMu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	expectedJSON, _ := json.Marshal(expectedAtPrepare{ClaimToken: expected, OwnerAID: expectedOwner,
		FromScreen: !s.mustBeCorroborated(), Origin: expectedOrigin()})
	claimerKEL, _ := json.Marshal(req.OwnerKEL)
	founderKEL := []byte("")
	if req.FoundedOwner != nil {
		founderKEL, _ = json.Marshal(req.FoundedOwner.KEL)
	}
	// 10. The exchange is written down, then answered.
	if err := s.DataStore.PrepareFoundingExchange(store.FoundingExchange{
		ID: ex.ID, Expected: string(expectedJSON), Request: raw, SignedText: string(text),
		ClaimerSignature: req.OwnerSignature, FounderSignature: founderSig,
		ClaimerKEL: string(claimerKEL), FounderKEL: string(founderKEL),
		PreparedEvent: prepared, PreparedSignature: sig, MachineAID: machine,
		PreparedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(foundingLifetime).Format(time.RFC3339),
	}); errors.Is(err, store.ErrExchangeMoved) {
		// Another prepare, a cancellation or the expiry got there while the
		// checks ran: what is kept now decides the answer.
		s.answerAPrepareThatFoundTheExchangeMoved(w, ex.ID, req, text)
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not keep the prepared founding", err.Error())
		return
	}
	kept, err := s.DataStore.FoundingExchange(ex.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the prepared founding", err.Error())
		return
	}
	writePrepared(w, kept)
}

// theExchangeToPrepare reads, under the lock, the exchange a request to
// prepare names and the text it is to be signed over. It answers the request
// itself, and reports done, where the exchange is not the one offered, has
// expired, or is already prepared.
func (s *CoreServer) theExchangeToPrepare(w http.ResponseWriter, req prepareFoundingRequest) (
	ex *store.FoundingExchange, offer pairingBeginResponse, text []byte, done bool) {
	foundingMu.Lock()
	defer foundingMu.Unlock()
	s.endAnExpiredExchange()
	ex, err := s.DataStore.LiveFoundingExchange()
	if err != nil || ex.ID != req.ExchangeID {
		if kept, kerr := s.DataStore.FoundingExchange(req.ExchangeID); kerr == nil && kept.State == store.ExchangeExpired {
			writeExpired(w, req.ExchangeID)
			return nil, offer, nil, true
		}
		writeError(w, http.StatusConflict, "Not the exchange this machine offered",
			"a prepare names the exchange the machine offered at begin; ask for the offer again")
		return nil, offer, nil, true
	}
	if err := json.Unmarshal([]byte(ex.Offer), &offer); err != nil {
		writeError(w, http.StatusInternalServerError, "The kept offer cannot be read", err.Error())
		return nil, offer, nil, true
	}
	if text, err = prepareFoundingText(req, offer, prepareFoundingRole); err != nil {
		writeError(w, http.StatusBadRequest, "This request cannot be signed", err.Error())
		return nil, offer, nil, true
	}
	switch ex.State {
	case store.ExchangeOffered:
		return ex, offer, text, false
	case store.ExchangePrepared:
		s.answerARepeatedPrepare(w, ex, req, text)
	default:
		writeError(w, http.StatusConflict, "This exchange is being committed", "nothing more is prepared for it")
	}
	return nil, offer, nil, true
}

// answerARepeatedPrepare answers a prepare of an exchange already prepared:
// the same request, signed text and signatures alike, gets the same prepared
// event; anything else is refused, so a repeat proves what the first did.
func (s *CoreServer) answerARepeatedPrepare(w http.ResponseWriter, ex *store.FoundingExchange,
	req prepareFoundingRequest, text []byte) {
	founderSig := ""
	if req.FoundedOwner != nil {
		founderSig = req.FoundedOwner.Signature
	}
	if string(text) != ex.SignedText || req.OwnerSignature != ex.ClaimerSignature || founderSig != ex.FounderSignature {
		writeError(w, http.StatusConflict, "This exchange is already prepared",
			"the machine prepared this exchange for another signed request, and keeps that one")
		return
	}
	writePrepared(w, ex)
}

// answerAPrepareThatFoundTheExchangeMoved answers a prepare whose exchange
// changed while its checks ran. The caller holds foundingMu.
func (s *CoreServer) answerAPrepareThatFoundTheExchangeMoved(w http.ResponseWriter, id string,
	req prepareFoundingRequest, text []byte) {
	kept, err := s.DataStore.FoundingExchange(id)
	switch {
	case err != nil:
		writeError(w, http.StatusInternalServerError, "Could not read the exchange", err.Error())
	case kept.State == store.ExchangePrepared:
		s.answerARepeatedPrepare(w, kept, req, text)
	case kept.State == store.ExchangeExpired:
		writeExpired(w, id)
	default:
		writeError(w, http.StatusConflict, "This exchange is being committed", "nothing more is prepared for it")
	}
}

func stringIn(head map[string]json.RawMessage, key string) string {
	var v string
	_ = json.Unmarshal(head[key], &v)
	return v
}

// aLogThatAnchorsNothing says why a presented key log already anchors
// something, or nil: no interaction of it carries a seal.
func aLogThatAnchorsNothing(kel []map[string]interface{}) error {
	msgs, err := drivers.SignedMessagesFromRecords(kel)
	if err != nil {
		return fmt.Errorf("has a key log that cannot be read: %w", err)
	}
	for _, m := range msgs {
		ev, err := keri.ParseEvent(m)
		if err != nil {
			return fmt.Errorf("has a key log that cannot be read: %w", err)
		}
		var body struct {
			A []json.RawMessage `json:"a"`
		}
		// The event's own JSON, read up to its end: the signature attached
		// after it is not part of it.
		if err := json.NewDecoder(bytes.NewReader(m)).Decode(&body); err != nil {
			return fmt.Errorf("has a key log that cannot be read: %w", err)
		}
		if ev.Ilk == "ixn" && len(body.A) > 0 {
			return fmt.Errorf("already seals an event at sequence number %d of its log", ev.SN)
		}
	}
	return nil
}

// buildTheFounding fixes the witnesses, builds the inception naming owner,
// and signs it with the founding key, adding nothing to any log. Its keys are
// the machine's, then the founding owner's; the machine's alone meets the
// signing threshold, and the owner's next pair is the only commitment
// (ADR-087 Amendment 6, rule 1).
func (s *CoreServer) buildTheFounding(ex *store.FoundingExchange, offer pairingBeginResponse,
	req prepareFoundingRequest, owner string) (
	prepared []byte, sig, machine string, err error) {
	c, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return nil, "", "", fmt.Errorf("this machine's KERI engine cannot prepare an event without adding it")
	}
	// Witnesses can only be named in the inception, so this is the one
	// moment they are fixed. The identity is its own root and is classified
	// as one, bucketed on the offered key because the identifier does not
	// exist yet.
	var witnesses []string
	toad := 0
	if s.WitnessService != nil {
		if witnesses, toad, err = s.WitnessService.WitnessesForNewIdentity(witness.AidKindRoot, offer.PublicKey); err != nil {
			return nil, "", "", err
		}
	}
	if len(witnesses) == 0 {
		toad = 0
		log.Printf("[pairing] preparing a founding with no witnesses: it can be anchored and never confirmed")
	}
	seal, err := drivers.EventSeal(owner, "0", owner)
	if err != nil {
		return nil, "", "", err
	}
	p, err := c.Prepare(keriengine.PrepareRequest{
		Ilk: "icp", Keys: []string{offer.PublicKey, req.OwnerKey}, Kt: json.RawMessage(ownership.FoundingSigningThreshold),
		Next: []string{req.OwnerNextDigest, req.OwnerNextPostQuantumDigest}, Nt: json.RawMessage(ownership.FoundingNextThreshold),
		Anchors: []json.RawMessage{seal}, Witnesses: witnesses, Toad: &toad,
	})
	if err != nil {
		return nil, "", "", err
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, "", "", err
	}
	seed, err := backup.OwnKeyPath{Index: ex.DerivationIndex, Salt: ex.Salt}.SigningSeed(root, 0)
	clear(root)
	if err != nil {
		return nil, "", "", err
	}
	defer clear(seed)
	if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) != offer.PublicKey {
		return nil, "", "", fmt.Errorf("the kept exchange does not derive the key it offered")
	}
	unindexed, err := login.SignString(string(p.Raw), seed)
	if err != nil {
		return nil, "", "", err
	}
	indexed, err := drivers.IndexedSignatures([]string{unindexed}, 1)
	if err != nil || len(indexed) != 1 {
		return nil, "", "", fmt.Errorf("could not index the founding's signature: %v", err)
	}
	return p.Raw, indexed[0], p.Hint.I, nil
}

// preparedMessage is a kept exchange's event with its signature attached.
func preparedMessage(ex *store.FoundingExchange) ([]byte, error) {
	return drivers.SignedMessage(ex.PreparedEvent, []string{ex.PreparedSignature})
}

func writePrepared(w http.ResponseWriter, ex *store.FoundingExchange) {
	msg, err := preparedMessage(ex)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The kept founding cannot be read", err.Error())
		return
	}
	writeJSON(w, preparedFoundingResponse{
		ExchangeID: ex.ID, Identifier: ex.MachineAID, Prepared: string(msg), ExpiresAt: ex.ExpiresAt,
	})
}

func writeExpired(w http.ResponseWriter, id string) {
	writeJSONStatus(w, http.StatusGone, map[string]string{
		"error": "expired", "state": store.ExchangeExpired, "exchange_id": id,
		"details": "this prepared founding expired or was cancelled, and is never committed; begin a new one",
	})
}

// commitFoundingRequest is the commit: the exchange and the owner identity's
// key log, which anchors the prepared bytes. It needs no further signature.
type commitFoundingRequest struct {
	ExchangeID string                   `json:"exchange_id"`
	OwnerKEL   []map[string]interface{} `json:"owner_kel"`
}

// oldFoundingFields are fields only the founding before prepare and commit
// sent, so a device that sends them is told what to update.
var oldFoundingFields = []string{"adoption_code", "found_as_root", "owner_signature", "dip_event", "owner_aid"}

// handlePairingComplete is the commit. The machine founds only if the owner
// identity's log, as presented, verifies and anchors the bytes it prepared,
// and is the log it verified at prepare or that log extended. It commits
// those exact bytes. Asked again after it succeeded, it answers with the
// founded identity.
func (s *CoreServer) handlePairingComplete(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPrepareBody+1))
	if err != nil || len(raw) > maxPrepareBody {
		writeError(w, http.StatusRequestEntityTooLarge, "Request too large", "a commit is at most 256 KiB")
		return
	}
	var head map[string]json.RawMessage
	if err := json.Unmarshal(raw, &head); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", "a commit is one JSON object")
		return
	}
	for _, f := range oldFoundingFields {
		if _, old := head[f]; old {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{
				"error": "update_needed",
				"details": "this machine founds by prepare, anchor and commit (POST /api/pairing/prepare, " +
					"then this route with exchange_id and owner_kel); the owner's device must be updated to found it",
			})
			return
		}
	}
	var req commitFoundingRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.ExchangeID == "" {
		writeError(w, http.StatusBadRequest, "This is not a commit", "a commit carries exchange_id and owner_kel")
		return
	}

	foundingMu.Lock()
	defer foundingMu.Unlock()
	s.endAnExpiredExchange()
	ex, err := s.DataStore.FoundingExchange(req.ExchangeID)
	if errors.Is(err, store.ErrNoSuchExchange) {
		writeError(w, http.StatusNotFound, "No such exchange", "this machine holds no exchange by that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the exchange", err.Error())
		return
	}
	switch ex.State {
	case store.ExchangeExpired:
		writeExpired(w, ex.ID)
		return
	case store.ExchangeOffered:
		writeError(w, http.StatusConflict, "Nothing prepared", "this exchange has not been prepared")
		return
	case store.ExchangeCommitting:
		if err := s.finishTheCommit(ex); err != nil {
			writeError(w, http.StatusInternalServerError, "The founding stands and could not be finished", err.Error())
			return
		}
		s.writeFounded(w)
		return
	case store.ExchangeCommitted:
		s.writeFounded(w)
		return
	}

	if ex.ID == foundingUnchecked {
		writeError(w, http.StatusServiceUnavailable, "This founding is not checked again yet",
			"the machine restarted and could not yet check the founding it kept; it is not committed until it has, so ask again")
		return
	}
	owner, ownerKEL, err := s.checkTheCommitAnchors(ex, req.OwnerKEL)
	if err != nil {
		writeError(w, http.StatusForbidden, "This owner log does not anchor the prepared founding", err.Error())
		return
	}
	if err := s.commitThePreparedBytes(ex, ownerKEL); errors.Is(err, store.ErrAlreadyHoldsAnIdentity) {
		writeError(w, http.StatusConflict, "This machine already holds another identity", err.Error())
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not commit the founding", err.Error())
		return
	}
	ex, err = s.DataStore.FoundingExchange(ex.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the exchange", err.Error())
		return
	}
	if err := s.finishTheCommit(ex); err != nil {
		writeError(w, http.StatusInternalServerError, "The founding stands and could not be finished", err.Error())
		return
	}
	log.Printf("[pairing] founded %s, owned by %s", ex.MachineAID, owner)
	s.writeFounded(w)
}

// checkTheCommitAnchors checks that the presented owner log anchors the
// prepared bytes (ownership.Check, decisions 1 to 3 short of receipts), that
// it is the owner identity the founding names, and that it carries on from
// the log verified at prepare. It returns the owner and the log as JSON.
func (s *CoreServer) checkTheCommitAnchors(ex *store.FoundingExchange, presented []map[string]interface{}) (string, string, error) {
	var req prepareFoundingRequest
	if err := json.Unmarshal(ex.Request, &req); err != nil {
		return "", "", fmt.Errorf("the kept request cannot be read: %w", err)
	}
	owner, _, _ := req.ownerIdentity()
	keptJSON := ex.ClaimerKEL
	if req.FoundedOwner != nil {
		keptJSON = ex.FounderKEL
	}
	var keptRecords []map[string]interface{}
	if err := json.Unmarshal([]byte(keptJSON), &keptRecords); err != nil {
		return "", "", fmt.Errorf("the owner log verified at prepare cannot be read: %w", err)
	}
	keptMsgs, err := drivers.SignedMessagesFromRecords(keptRecords)
	if err != nil {
		return "", "", err
	}
	msgs, err := drivers.SignedMessagesFromRecords(presented)
	if err != nil {
		return "", "", fmt.Errorf("the owner log cannot be read: %w", err)
	}
	machineMsg, err := preparedMessage(ex)
	if err != nil {
		return "", "", err
	}
	got := ownership.Check(
		ownership.Log{Messages: [][]byte{machineMsg}},
		ownership.Log{Messages: msgs, Kept: [][][]byte{keptMsgs}},
		ownership.Options{})
	if !got.Owned() {
		return "", "", fmt.Errorf("%s: %s", got.Reason, got.Detail)
	}
	if got.Owner != owner || got.Machine != ex.MachineAID || got.Event != ex.MachineAID {
		return "", "", fmt.Errorf("the log anchors %s's founding for %s, and this exchange founds %s for %s",
			got.Machine, got.Owner, ex.MachineAID, owner)
	}
	out, _ := json.Marshal(presented)
	return owner, string(out), nil
}

// commitThePreparedBytes adds the prepared inception to this machine's log,
// kept first with the founded identity's state and the exchange moved to
// committing, in one transaction.
func (s *CoreServer) commitThePreparedBytes(ex *store.FoundingExchange, ownerKEL string) error {
	c, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return fmt.Errorf("this machine's KERI engine cannot commit a prepared event")
	}
	ev, err := keri.ParseEvent(ex.PreparedEvent)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	nextDigest := ""
	if len(ev.NextDigest) > 0 {
		nextDigest = ev.NextDigest[0]
	}
	identity := store.IdentityState{
		AID: ev.Identifier, PublicKey: drivers.SigningKeyOfRaw(ex.PreparedEvent), NextKeyDigest: nextDigest, Created: now, EventCount: 1,
		DerivationIndex: ex.DerivationIndex, KeyGeneration: 0, FoundingSalt: ex.Salt,
	}
	_, err = c.Commit("", ex.PreparedEvent, []string{ex.PreparedSignature}, func(k drivers.KELKeep) error {
		event := store.EventRecord{
			AID: ev.Identifier, SequenceNumber: 0, EventType: "icp", EventJSON: string(ex.PreparedEvent),
			PublicKey: identity.PublicKey, NextKeyDigest: nextDigest, Timestamp: now,
			RawBytesB64: base64.StdEncoding.EncodeToString(ex.PreparedEvent), CesrSignature: k.Signature,
			Signatures: k.Signatures,
		}
		// The founded identity's record is its first: written behind the
		// proof that this machine's root seed makes the founding's key, at
		// the exchange's index and through its salt.
		proof, err := s.proofThisSeedMakes(ev.Identifier, []drivers.SignedEventBytes{
			{RawB64: event.RawBytesB64, Sigs: event.ControllerSignatures()}}, ownKeyPathOf(&identity))
		if err != nil {
			return err
		}
		return s.DataStore.CommitFoundingExchange(ex.ID, event, identity, ownerKEL, proof)
	})
	if err == nil {
		s.anIdentityWasRecorded()
	}
	return err
}

// finishTheCommit does what follows a committed founding, from the kept
// exchange, and then erases the exchange. Each step can be done again, so a
// machine that stopped partway finishes from here after it restarts.
func (s *CoreServer) finishTheCommit(ex *store.FoundingExchange) error {
	var req prepareFoundingRequest
	if err := json.Unmarshal(ex.Request, &req); err != nil {
		return fmt.Errorf("the kept request cannot be read: %w", err)
	}
	owner, ownerKey, _ := req.ownerIdentity()
	// The origin held with the claim this founding admitted, and no other,
	// kept first: so the owner's device can have the machine prove its keys
	// where it reaches it, and so a fault here repeats none of the steps below.
	var expected expectedAtPrepare
	if err := json.Unmarshal([]byte(ex.Expected), &expected); err == nil && expected.Origin != "" {
		if err := s.recordServedOrigin(expected.Origin); err != nil {
			return err
		}
	}
	// The owner the founding names is sealed as the owner authority, the key
	// its log put in force at prepare.
	if sealed, err := s.sealedOwnerAuthority(); errors.Is(err, errNoOwnerSealed) {
		if err := s.SealOwnerAuthority(OwnerAuthority{AID: owner, PublicKey: ownerKey}); err != nil {
			return fmt.Errorf("could not seal the owner: %w", err)
		}
	} else if err != nil {
		return err
	} else if sealed.AID != owner || sealed.PublicKey != ownerKey {
		return fmt.Errorf("this machine already answers to %s", sealed.AID)
	}
	if req.OwnerDID != nil && req.OwnerDID.AID != "" {
		if err := s.rememberPeerFromAdoption(req.OwnerDID, req.OwnerAgentEndpoint); err != nil {
			log.Printf("[pairing] WARNING: founded, but this machine cannot reach its owner privately (%v)", err)
		}
	}
	// The owner log verified at commit is kept and served beside this
	// machine's own, so the proof can be found again (decision 4).
	if err := s.DataStore.KeepFoundingOwnerLog(owner, ex.MachineAID, ex.OwnerKEL); err != nil {
		return err
	}
	s.sendTheFoundingToItsWitnesses(ex)
	clearLocalPairingOffer()
	forgetExpectedClaim()
	// Who this machine seals its backups and its volume's way back in to: last,
	// so that nothing above waits for it. The founding stands whatever happens
	// here. It is not finished until the keys are recorded, and is tried again
	// when the commit is sent again, every minute (resumeFoundingExchange) and
	// when this machine next starts. The volume's way in is tried again at every
	// start (theOwnersKeepAWayIntoTheVolume).
	if len(req.BackupSealPublicKeysB64) > 0 {
		recorded, err := s.recordAnOwnersBackupKeysWhereNoneAre(owner, req.BackupSealPublicKeysB64, req.BackupSealOwnerBytesB64)
		if err != nil {
			// Answered to whoever asks, so without the cause, which names files here.
			log.Printf("[pairing] the owner's backup keys could not be recorded: %v", err)
			return errors.New("the owner's backup keys could not be recorded")
		}
		if recorded {
			if err := s.addVolumeRecovery(req.BackupSealPublicKeysB64, req.BackupSealOwnerBytesB64); err != nil {
				log.Printf("[pairing] WARNING: founded, but this machine's encrypted volume has no owner recovery (%v)", err)
			}
		}
	} else {
		// Only an exchange prepared before a key was required.
		log.Printf("[pairing] WARNING: founded with no backup key, so this machine writes no backup until an owner gives one")
	}
	return s.DataStore.FinishFoundingExchange(ex.ID)
}

// sendTheFoundingToItsWitnesses has the witnessing worker bring the witnesses
// the founded identity names up to date with its log, as it does for every
// identity's own log after an event is added and on every tick: an inception
// they did not take is sent again until they hold it, across restarts
// (ADR-087 decision 12). An identity whose receipts have not arrived yet is
// reported as uncorroborated, not invalid.
func (s *CoreServer) sendTheFoundingToItsWitnesses(*store.FoundingExchange) {
	s.inBackground(func(context.Context) { s.witnessOwnLog() })
}

// writeFounded answers a commit with the founded identity.
func (s *CoreServer) writeFounded(w http.ResponseWriter) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusInternalServerError, "No identity", "the founding is recorded and no identity is")
		return
	}
	out := map[string]interface{}{"ok": true, "root_aid": identity.AID}
	if sealed, err := s.sealedOwnerAuthority(); err == nil {
		out["owner_aid"] = sealed.AID
	}
	if ks, err := s.keySetFor(identity.AID); err == nil {
		if did, err := ks.DID(); err == nil {
			out["agent_did"] = did
		}
	}
	writeJSON(w, out)
}

// handleFoundingOwnerLogs serves the owner logs this machine verified when it
// founded, beside its own key log, so the proof that its owner agreed can be
// found again after the owner's device loses its store (ADR-087 decision 4).
// A copy served here proves anchored and no more; a verifier takes the latest
// state from the witnesses each log names.
func (s *CoreServer) handleFoundingOwnerLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.DataStore.FoundingOwnerLogs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the owner logs", err.Error())
		return
	}
	out := map[string]json.RawMessage{}
	for owner, kel := range logs {
		out[owner] = json.RawMessage(kel)
	}
	writeJSON(w, map[string]interface{}{"owner_logs": out})
}

// handleFoundingStatus answers what became of an exchange, signed with the
// backup signing key of the offer: offered, prepared, committed, expired
// (which a cancellation is too), or unknown. It needs no signature.
func (s *CoreServer) handleFoundingStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	nonce := r.URL.Query().Get("nonce")
	if nonce == "" || len(nonce) > 128 || len(id) > 128 {
		writeError(w, http.StatusBadRequest, "A nonce is needed", "ask with ?nonce= a fresh random value of at most 128 characters")
		return
	}
	foundingMu.Lock()
	s.endAnExpiredExchange()
	state, expiresAt, identifier := "unknown", "", ""
	if ex, err := s.DataStore.FoundingExchange(id); err == nil && ex.Kind == store.ExchangeKindFounding {
		state = ex.State
		switch ex.State {
		case store.ExchangePrepared:
			expiresAt = ex.ExpiresAt
		case store.ExchangeCommitting, store.ExchangeCommitted:
			state = store.ExchangeCommitted
			if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
				identifier = identity.AID
			}
		}
	}
	foundingMu.Unlock()
	text, err := foundingStatusText(id, expiresAt, identifier, nonce, state)
	if err != nil {
		writeError(w, http.StatusBadRequest, "This question cannot be answered", err.Error())
		return
	}
	key, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "This machine cannot sign its answer", err.Error())
		return
	}
	seed := key.Seed()
	sig, err := login.SignString(string(text), seed)
	clear(seed)
	clear(key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "This machine cannot sign its answer", err.Error())
		return
	}
	writeJSON(w, map[string]string{"answer": string(text), "signature": sig})
}

// handleCancelFounding ends a prepared founding on the claimer's signed
// request. Cancel and commit exclude each other: whichever is applied first
// stands.
func (s *CoreServer) handleCancelFounding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExchangeID string `json:"exchange_id"`
		Signature  string `json:"signature"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.ExchangeID == "" || body.Signature == "" {
		writeError(w, http.StatusBadRequest, "This is not a cancellation", "a cancellation carries exchange_id and signature")
		return
	}
	foundingMu.Lock()
	defer foundingMu.Unlock()
	s.endAnExpiredExchange()
	ex, err := s.DataStore.FoundingExchange(body.ExchangeID)
	if errors.Is(err, store.ErrNoSuchExchange) {
		writeError(w, http.StatusNotFound, "No such exchange", "this machine holds no exchange by that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the exchange", err.Error())
		return
	}
	switch ex.State {
	case store.ExchangeExpired:
		writeJSON(w, map[string]string{"state": store.ExchangeExpired, "exchange_id": ex.ID})
		return
	case store.ExchangeCommitting, store.ExchangeCommitted:
		s.writeCommittedRefusal(w, ex.ID)
		return
	case store.ExchangeOffered:
		writeError(w, http.StatusConflict, "Nothing prepared to cancel",
			"this exchange accepted no claimer's key, so nobody's signature can end it")
		return
	}
	var req prepareFoundingRequest
	if err := json.Unmarshal(ex.Request, &req); err != nil {
		writeError(w, http.StatusInternalServerError, "The kept request cannot be read", err.Error())
		return
	}
	text, err := cancelFoundingText(ex.Challenge, ex.ID, req.OwnerAID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "This cancellation cannot be checked", err.Error())
		return
	}
	pub, err := login.DecodeVerkey(req.OwnerPublicKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The claimer's key cannot be read", err.Error())
		return
	}
	if ok, err := login.VerifyString(string(text), body.Signature, pub); err != nil || !ok {
		writeError(w, http.StatusForbidden, "Not the claimer's signature",
			"a prepared founding is cancelled only by the claimer whose key this machine accepted at prepare")
		return
	}
	s.endTheExchange(w, ex.ID, false)
}

func (s *CoreServer) writeCommittedRefusal(w http.ResponseWriter, id string) {
	identifier := ""
	if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
		identifier = identity.AID
	}
	writeJSONStatus(w, http.StatusConflict, map[string]string{
		"error": "committed", "state": store.ExchangeCommitted, "exchange_id": id, "identifier": identifier,
		"details": "this founding was committed, so it is not cancelled",
	})
}

// endTheExchange ends an exchange as expired and answers what it now is.
//
// What the machine was told stays as it was before prepare (ADR-034
// Amendment 2): the same claimer may try again with the same token, and
// nobody else may claim in between. Only a cancellation at a computer's own
// screen (untell) forgets it, so the person there can have another device
// scan the code.
func (s *CoreServer) endTheExchange(w http.ResponseWriter, id string, untell bool) {
	ended, err := s.DataStore.EndFoundingExchange(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not end the exchange", err.Error())
		return
	}
	if ended.State != store.ExchangeExpired {
		s.writeCommittedRefusal(w, id)
		return
	}
	if untell {
		forgetExpectedClaim()
	}
	writeJSON(w, map[string]string{"state": store.ExchangeExpired, "exchange_id": id})
}

// endAnExpiredExchange ends the live exchange where it is prepared and past
// its expiry. The caller holds foundingMu.
func (s *CoreServer) endAnExpiredExchange() {
	ex, err := s.DataStore.LiveFoundingExchange()
	if err != nil || ex.State != store.ExchangePrepared {
		return
	}
	expires, err := time.Parse(time.RFC3339, ex.ExpiresAt)
	if err == nil && time.Now().Before(expires) {
		return
	}
	if _, err := s.DataStore.EndFoundingExchange(ex.ID); err != nil {
		log.Printf("[pairing] could not end the expired exchange: %v", err)
		return
	}
	// What the machine was told is kept (ADR-034 Amendment 2).
	log.Printf("[pairing] a prepared founding expired, and its keys were erased")
}

// resumeFoundingExchange is run at start. It loads a kept prepared exchange
// only if it checks out (ADR-034 Amendment 1 item 4), and otherwise ends it as
// expired; it finishes a commit that stopped partway; and it starts the sweep
// that ends a prepared founding at its expiry.
func (s *CoreServer) resumeFoundingExchange() {
	if s.DataStore == nil {
		return
	}
	foundingMu.Lock()
	s.takeUpTheKeptExchange()
	foundingMu.Unlock()
	s.inBackground(func(ctx context.Context) {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				foundingMu.Lock()
				s.endAnExpiredExchange()
				s.takeUpTheKeptExchange()
				foundingMu.Unlock()
			}
		}
	})
}

// foundingUnchecked names a kept prepared exchange that could not be checked
// again yet: the root seed could not be read, or the engine could not verify
// a key log. It is kept, not committed, and checked again until it checks
// out or fails. Guarded by foundingMu.
var foundingUnchecked string

// takeUpTheKeptExchange loads a kept prepared exchange once it checks out,
// ends one that was checked and failed, keeps one that could not be checked
// yet, and finishes a commit that stopped partway. The caller holds
// foundingMu.
func (s *CoreServer) takeUpTheKeptExchange() {
	ex, err := s.DataStore.LiveFoundingExchange()
	if err != nil {
		foundingUnchecked = ""
		return
	}
	switch ex.State {
	case store.ExchangePrepared:
		if foundingUnchecked != ex.ID && expectedAdoptionHeld() {
			return
		}
		why := s.aKeptExchangeChecksOut(ex)
		switch {
		case errors.Is(why, errCouldNotCheck):
			// A passing fault ends nothing: the owner may already have
			// anchored this founding.
			foundingUnchecked = ex.ID
			log.Printf("[pairing] the kept prepared founding could not be checked yet (%v); it is kept and checked again", why)
		case why != nil:
			foundingUnchecked = ""
			log.Printf("[pairing] the kept prepared founding does not check out (%v), so it is ended as expired", why)
			if _, err := s.DataStore.EndFoundingExchange(ex.ID); err != nil {
				log.Printf("[pairing] could not end it: %v", err)
			}
		default:
			foundingUnchecked = ""
			var expected expectedAtPrepare
			_ = json.Unmarshal([]byte(ex.Expected), &expected)
			// While an exchange is prepared the machine counts as told.
			holdExpectedClaim(expected.ClaimToken, expected.OwnerAID, expected.FromScreen, expected.Origin)
		}
	case store.ExchangeCommitting:
		if err := s.finishTheCommit(ex); err != nil {
			log.Printf("[pairing] the founding stands and could not be finished yet: %v", err)
		}
	}
}

// errCouldNotCheck is a check that could not be made, as against one made
// that failed.
var errCouldNotCheck = errors.New("could not be checked yet")

// aKeptExchangeChecksOut checks a prepared exchange loaded after a restart:
// its signed text is the one its request builds, each signature verifies, its
// index and salt derive the prepared event's key, and its expiry is no later
// than 24 hours after it was prepared and not yet past.
func (s *CoreServer) aKeptExchangeChecksOut(ex *store.FoundingExchange) error {
	var req prepareFoundingRequest
	dec := json.NewDecoder(bytes.NewReader(ex.Request))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("the kept request cannot be read: %w", err)
	}
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(ex.Offer), &offer); err != nil {
		return fmt.Errorf("the kept offer cannot be read: %w", err)
	}
	text, err := prepareFoundingText(req, offer, prepareFoundingRole)
	if err != nil || string(text) != ex.SignedText {
		return fmt.Errorf("the kept signed text is not the one its request builds")
	}
	if err := s.aKeyLogAndSignatureProveControl(req.OwnerAID, req.OwnerPublicKey, req.OwnerKEL,
		ex.ClaimerSignature, text); err != nil {
		return err
	}
	if fo := req.FoundedOwner; fo != nil {
		ownerText, err := prepareFoundingText(req, offer, foundedOwnerRole)
		if err != nil {
			return err
		}
		if err := s.aKeyLogAndSignatureProveControl(fo.AID, fo.PublicKey, fo.KEL, ex.FounderSignature, ownerText); err != nil {
			return err
		}
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return fmt.Errorf("%w: the root seed cannot be read: %v", errCouldNotCheck, err)
	}
	if err := theFoundingOwnersKey(req, offer); err != nil {
		clear(root)
		return err
	}
	key, err := foundingKeyOf(root, backup.OwnKeyPath{Index: ex.DerivationIndex, Salt: ex.Salt})
	clear(root)
	if err != nil {
		return err
	}
	ev, err := keri.ParseEvent(ex.PreparedEvent)
	if err != nil || len(ev.Keys) != 2 || ev.Keys[0] != key || ev.Keys[1] != req.OwnerKey ||
		ev.Identifier != ex.MachineAID {
		return fmt.Errorf("the kept index and salt do not derive the prepared event's key")
	}
	c, err := drivers.ReadControllerSignature(ex.PreparedSignature)
	if err != nil || c.At.Index != 0 {
		return fmt.Errorf("the kept signature cannot be read")
	}
	if err := keri.VerifyUnderKey(key, ex.PreparedEvent, c.Code, c.Raw); err != nil {
		return fmt.Errorf("the kept signature is not the founding key's: %w", err)
	}
	prepared, perr := time.Parse(time.RFC3339, ex.PreparedAt)
	expires, eerr := time.Parse(time.RFC3339, ex.ExpiresAt)
	if perr != nil || eerr != nil || expires.After(prepared.Add(foundingLifetime)) {
		return fmt.Errorf("the kept expiry is not within 24 hours of when it was prepared")
	}
	if !time.Now().Before(expires) {
		return fmt.Errorf("it expired at %s", ex.ExpiresAt)
	}
	return nil
}

// refuseWhileBeingFounded refuses a route that creates, restores or prepares
// an identity of this Identity Agent while a founding exchange is under way:
// the founding's commit would overwrite it, or it the founding. The store
// refuses such a save as well (store.ErrBeingFounded); this answers first,
// before an engine holds anything.
func (s *CoreServer) refuseWhileBeingFounded(w http.ResponseWriter) bool {
	if s.DataStore == nil {
		return false
	}
	if _, err := s.DataStore.LiveFoundingExchange(); err != nil {
		return false
	}
	writeError(w, http.StatusConflict, "This machine is being founded",
		"no other identity is created, prepared or restored here until its founding is committed or ends")
	return true
}

// refuseIfAnOwnerIsSealed refuses to prepare a founding on a machine that
// already answers to an owner sealed some other way: the founding would name
// one owner and the machine answer to another, and its commit could never be
// finished.
func (s *CoreServer) refuseIfAnOwnerIsSealed(w http.ResponseWriter) bool {
	sealed, err := s.sealedOwnerAuthority()
	if errors.Is(err, errNoOwnerSealed) {
		return false
	}
	who := "an owner it cannot read"
	if err == nil {
		who = sealed.AID
	}
	writeError(w, http.StatusConflict, "Already answers to an owner",
		"this machine already answers to "+who+", so it is not founded for another")
	return true
}

// refuseIfAlreadyPaired stops a second founding. The window closes the moment
// a founding commits, and does not reopen.
func (s *CoreServer) refuseIfAlreadyPaired(w http.ResponseWriter) error {
	if s.DataStore == nil {
		writeError(w, http.StatusServiceUnavailable, "No store", "this instance has no data store")
		return fmt.Errorf("no store")
	}
	identity, err := s.DataStore.GetIdentity()
	if err == nil && identity != nil {
		writeError(w, http.StatusConflict, "Already paired",
			"this instance has an identity; pairing is offered only once, before one exists")
		return fmt.Errorf("already paired")
	}
	return nil
}

// attestTheseKeys is this machine's hardware vouching for publicKey and the
// backup signing key beside it, bound as iacrypto.PairingOfferBinding writes
// them, in standard base64: what a founding's offer carries, and what an
// owners' rotation that names a new key for this machine carries for each
// owner's device to check. Empty where the machine is not sealed hardware,
// which the device judges.
func attestTheseKeys(publicKey, backupSigningKey string) string {
	binding, err := iacrypto.PairingOfferBinding(publicKey, backupSigningKey)
	if err != nil {
		return ""
	}
	if report, rerr := snpReportForOffer(binding); rerr == nil && report != nil {
		return base64.StdEncoding.EncodeToString(report.Raw)
	}
	if buildmode.IsDev() {
		// A development build proves itself with a development attestation,
		// which production refuses (its signature is not AMD's, and it carries
		// the debug bit).
		if dev, err := secureenclave.DevAttestationReport(binding); err == nil {
			log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** an offer carries a development attestation; production refuses it")
			return base64.StdEncoding.EncodeToString(dev)
		}
	}
	return ""
}
