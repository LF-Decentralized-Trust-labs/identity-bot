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
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/keriengine"
	"identity-agent-core/login"
	"identity-agent-core/recovery"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// A machine lost or taken, with no backup, is replaced through its owners
// (rule 12). A new machine that waits to be owned offers its key, as it would
// to be founded (POST /api/pairing/begin). An owner asks it to replace the
// organisation (POST /api/pairing/replace). It reads the organisation's log
// from the owner and from the witnesses the log names, and runs the owners'
// ceremony that names its offered key as the machine's: owners who meet the
// threshold in force together accept and sign, any owner who takes no part is
// carried forward, and the machine signs last with the offered key. It then
// records the identity through the founding check: its root seed makes the
// key the newest establishment event lists first (foundingproof.Check).
//
// The owners' rotation goes at the place after the newest establishment
// event, as KERI's recovery rotation does: whatever the old machine signed
// after that event, while lost or taken, is superseded by it, and the
// witnesses keep those interactions only as superseded.
//
// What the old machine's seed made is not recovered: its contacts, its
// assets' keys and its data. The identity, its owners and everything that
// names it are kept.

// aReplacement is what a ceremony that replaces a machine holds beside the
// owners' part: the log it follows, the offer whose key it names, and the
// signatures given so far (no engine here holds the identity to hold them).
type aReplacement struct {
	// Organisation is the identity whose machine is replaced.
	Organisation string `json:"organisation"`
	// Base is the organisation's log as it stands: what the owner presented
	// with what the witnesses hold beyond it, each event verified, as records
	// (raw_bytes_b64 and cesr_signatures). The rotation follows its newest
	// establishment event (followed).
	Base []map[string]interface{} `json:"base"`
	// ExchangeID names the founding exchange whose offered key the rotation
	// lists first, and whose index and salt that key is made at.
	ExchangeID string `json:"exchange_id"`
	// Offer is the offer as this machine made it: its key, its backup signing
	// key and the attestation over both, which each owner's device checks.
	Offer pairingBeginResponse `json:"offer"`
	// Claimer and ClaimerKey are the owner who asked, and their owner
	// identity's key in force: sealed as the owner this machine answers to.
	Claimer    string `json:"claimer"`
	ClaimerKey string `json:"claimer_key"`
	// Challenge, ClaimerKEL and ClaimerSignature are the rest of the owner's
	// request: the exchange's challenge it signed, its key log, and its
	// signature over replacementText. Each owner's device checks them before
	// it signs for this machine's key (theReplacementIsAnOwners).
	Challenge        string                   `json:"challenge,omitempty"`
	ClaimerKEL       []map[string]interface{} `json:"claimer_kel,omitempty"`
	ClaimerSignature string                   `json:"claimer_signature,omitempty"`
	// ExpiresAt is when the owner's request stops counting, as it signed it:
	// within a replacement's own bound (theRequestIsInItsBound). The request
	// also names this ceremony (the ceremony's ID) and the establishment
	// event it follows (the ceremony's From).
	ExpiresAt string `json:"expires_at,omitempty"`
	// The keys the owner's backups of this machine are sealed to, as a
	// founding carries them. ClaimerSignature is over them too.
	BackupSealPublicKeysB64 []string `json:"backup_seal_public_keys_b64,omitempty"`
	BackupSealOwnerBytesB64 []string `json:"backup_seal_owner_bytes_b64,omitempty"`
	// Sigs are the signatures over the rotation that verify, one per key place.
	Sigs []string `json:"sigs,omitempty"`
}

// replaceAMachineRequest is an owner's request that this waiting machine take
// the organisation's machine's place.
type replaceAMachineRequest struct {
	ExchangeID   string `json:"exchange_id"`
	AdoptionCode string `json:"adoption_code"`
	// OwnerAID is the owner identity the organisation's log names, the one
	// this machine was told to expect. OwnerPublicKey, OwnerKEL and
	// OwnerSignature prove it asks: its signature over replacementText.
	OwnerAID       string                   `json:"owner_aid"`
	OwnerPublicKey string                   `json:"owner_public_key"`
	OwnerKEL       []map[string]interface{} `json:"owner_kel"`
	OwnerSignature string                   `json:"owner_signature"`
	// Ceremony is the identifier the owner chose for the owners' ceremony
	// this request starts, From the establishment event of the
	// organisation's log it follows, and ExpiresAt when it stops counting:
	// each is in the text the owner signs, so a request starts one ceremony,
	// from one place in the log, for a bounded time.
	Ceremony  string `json:"ceremony_id"`
	From      string `json:"from"`
	ExpiresAt string `json:"expires_at"`
	// Organisation and Log are the identity and its log as the owner holds
	// it. The machine reads what the witnesses hold beyond it itself.
	Organisation            string                   `json:"organisation"`
	Log                     []map[string]interface{} `json:"log"`
	BackupSealPublicKeysB64 []string                 `json:"backup_seal_public_keys_b64,omitempty"`
	BackupSealOwnerBytesB64 []string                 `json:"backup_seal_owner_bytes_b64,omitempty"`
}

// maxReplaceBody bounds a request to replace a machine: an owner's log and
// the organisation's.
const maxReplaceBody = 2 << 20

// replacementText is what the owner identity signs to ask a waiting machine
// to replace organisation: this exchange, its challenge, the key the machine
// offered, the owners' ceremony the request starts, the establishment event
// of the organisation's log it follows, and when it expires. A signature made
// for one machine asks nothing of another, and one made for one ceremony
// counts in no other, after the log moves, or once it expires.
//
// It names the backup keys the request gives and their owner bytes, as a
// founding's text does (prepareFoundingText), in the one form every founding
// text takes.
func replacementText(r replacementSigned) ([]byte, error) {
	return foundingText(map[string]string{
		"backup_seal_owner_bytes_b64": strings.Join(r.BackupSealOwnerBytesB64, ","),
		"backup_seal_public_keys_b64": strings.Join(r.BackupSealPublicKeysB64, ","),
		"ceremony_id":                 r.Ceremony,
		"challenge":                   r.Challenge,
		"exchange_id":                 r.ExchangeID,
		"expires_at":                  r.ExpiresAt,
		"from":                        r.From,
		"machine_public_key":          r.MachineKey,
		"organisation":                r.Organisation,
		"role":                        replaceMachineRole,
	})
}

// replaceMachineRole is what an owner signs a request for a replacement as.
const replaceMachineRole = "replace_machine"

// replacementSigned is what an owner's request for a replacement names.
type replacementSigned struct {
	ExchangeID, Challenge, Organisation, MachineKey, Ceremony, From, ExpiresAt string
	BackupSealPublicKeysB64, BackupSealOwnerBytesB64                           []string
}

// signedAsAnEarlierVersion is whether signature is key's over the text an
// owner's device signed before replacementText took its present form. It is
// asked only of a request already refused, to tell the person which side to
// update, and never makes one count.
func signedAsAnEarlierVersion(r replacementSigned, key, signature string) bool {
	pub, err := login.DecodeVerkey(key)
	if err != nil {
		return false
	}
	ok, err := login.VerifyString("identity-agent/replace-a-machine/v2\n"+r.ExchangeID+"\n"+r.Challenge+"\n"+
		r.Organisation+"\n"+r.MachineKey+"\n"+r.Ceremony+"\n"+r.From+"\n"+r.ExpiresAt, signature, pub)
	return err == nil && ok
}

// signedWhole is whether the claimer's signature is over this replacement,
// its backup keys included, in ceremony from the establishment event from. One
// held from before this version is not.
func (rp *aReplacement) signedWhole(ceremony, from string) bool {
	text, err := replacementText(replacementSigned{ExchangeID: rp.ExchangeID, Challenge: rp.Challenge,
		Organisation: rp.Organisation, MachineKey: rp.Offer.PublicKey, Ceremony: ceremony, From: from, ExpiresAt: rp.ExpiresAt,
		BackupSealPublicKeysB64: rp.BackupSealPublicKeysB64, BackupSealOwnerBytesB64: rp.BackupSealOwnerBytesB64})
	if err != nil {
		return false
	}
	pub, err := login.DecodeVerkey(rp.ClaimerKey)
	if err != nil {
		return false
	}
	ok, err := login.VerifyString(string(text), rp.ClaimerSignature, pub)
	return err == nil && ok
}

// aCeremonyID is the form of an owners' ceremony's identifier: 16 random
// bytes, as lower-case hex (genInviteToken).
var aCeremonyID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// replacementRequestLifetime is how long an owner's request for a
// replacement counts: as long as the replacement it starts may run
// (aReplacementUnderWay).
const replacementRequestLifetime = foundingLifetime

// theRequestIsInItsBound is why an owner's request for a replacement that
// expires at expiresAt no longer counts, or "": it has passed, or it claims a
// life longer than a replacement's own bound (with a few minutes for clocks
// that differ).
func theRequestIsInItsBound(expiresAt string) string {
	at, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return "the owner's request for the replacement does not say when it expires"
	}
	now := ceremonyNow()
	if !now.Before(at) {
		return "the owner's request for the replacement expired at " + expiresAt
	}
	if at.After(now.Add(replacementRequestLifetime + restoreOpeningClockSkew)) {
		return "the owner's request claims to count for longer than a replacement may run"
	}
	return ""
}

// codeNotThisReplacement refuses an owner's request for a replacement that
// is not for this ceremony, follows another establishment event of the
// organisation's log, or has expired.
const codeNotThisReplacement = "not_this_replacement"

// codeNotTheWholeLog refuses a log the organisation's witnesses contradict.
const codeNotTheWholeLog = "not_the_whole_log"

// A request that does not prove who makes it is refused with this title. A
// machine from before replacementText took its present form gives no code with
// it, which is how an owner's device knows the machine is the one to update
// (theMachineChecksAnEarlierText).
const (
	titleRequestNotProven = "This request does not prove who is making it"
	codeRequestNotProven  = "request_not_proven"
)

func writeCoded(w http.ResponseWriter, status int, title, code, detail string) {
	writeJSONStatus(w, status, map[string]any{"error": title, "code": code, "details": detail})
}

// handleReplaceAMachine starts the owners' ceremony that names this waiting
// machine's offered key as the organisation's machine key.
func (s *CoreServer) handleReplaceAMachine(w http.ResponseWriter, r *http.Request) {
	if s.refuseUnlessThisIs(w, devicekind.Machine, "replacing an organisation's machine") {
		return
	}
	if s.refuseAFoundingWhileRestoring(w) {
		return
	}
	if err := s.refuseIfAlreadyPaired(w); err != nil {
		return
	}
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	if s.refuseIfAnOwnerIsSealed(w) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxReplaceBody+1))
	if err != nil || len(raw) > maxReplaceBody {
		writeError(w, http.StatusRequestEntityTooLarge, "Request too large", "a request to replace a machine is at most 2 MiB")
		return
	}
	// Refused, never replaced, as a founding's prepare does.
	if !utf8.Valid(raw) {
		writeError(w, http.StatusBadRequest, "This is not a request to replace a machine", "a request to replace a machine is valid UTF-8")
		return
	}
	var req replaceAMachineRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "This is not a request to replace a machine", err.Error())
		return
	}
	// The claim token and the claimer, as a founding's prepare checks them:
	// the one told to this machine when it was offered.
	expected, expectedOwner, told := expectedAdoption()
	if !told {
		writeError(w, http.StatusConflict, "Nobody has claimed this yet",
			"this machine has not been told who may claim it; claim it with the code it shows or was set up with")
		return
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(req.AdoptionCode)) != 1 {
		writeError(w, http.StatusForbidden, "Wrong adoption code", "replacing a machine needs the code this machine was offered with")
		return
	}
	if subtle.ConstantTimeCompare([]byte(expectedOwner), []byte(req.OwnerAID)) != 1 {
		writeError(w, http.StatusForbidden, "Wrong owner", "this machine was told to expect a different identity")
		return
	}
	foundingMu.Lock()
	ex, err := s.DataStore.FoundingExchange(req.ExchangeID)
	foundingMu.Unlock()
	if err != nil || ex.State != store.ExchangeOffered {
		writeError(w, http.StatusConflict, "Not the exchange this machine offered",
			"ask this machine for its offer, and name the exchange it answers with")
		return
	}
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(ex.Offer), &offer); err != nil {
		writeError(w, http.StatusInternalServerError, "The kept offer cannot be read", err.Error())
		return
	}
	// THE OWNER ASKING PROVES WHO IT IS: its log, checked with its witnesses,
	// and its signature over this exchange and this machine's key. What that
	// gives it is the right to start the ceremony here; nothing changes until
	// owners who meet the threshold in force have signed.
	signed := replacementSigned{ExchangeID: ex.ID, Challenge: ex.Challenge, Organisation: req.Organisation,
		MachineKey: offer.PublicKey, Ceremony: req.Ceremony, From: req.From, ExpiresAt: req.ExpiresAt,
		BackupSealPublicKeysB64: req.BackupSealPublicKeysB64, BackupSealOwnerBytesB64: req.BackupSealOwnerBytesB64}
	text, err := replacementText(signed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "This is not a request to replace a machine", err.Error())
		return
	}
	if err := s.aKeyLogAndSignatureProveControl(req.OwnerAID, req.OwnerPublicKey, req.OwnerKEL, req.OwnerSignature, text); err != nil {
		if signedAsAnEarlierVersion(signed, req.OwnerPublicKey, req.OwnerSignature) {
			writeCoded(w, http.StatusBadRequest, "The device that asked needs an update", reasonUpdateNeeded,
				"the device that asked for this replacement signs its request as an earlier version does. "+
					"Update the Identity Agent on that device and ask again: this try changed nothing here")
			return
		}
		writeCoded(w, http.StatusForbidden, titleRequestNotProven, codeRequestNotProven, err.Error())
		return
	}
	if err := s.theWitnessesDoNotRefuse(req.OwnerAID, req.OwnerKEL); err != nil {
		writeCoded(w, http.StatusForbidden, titleRequestNotProven, codeRequestNotProven, err.Error())
		return
	}
	if refuseWithoutABackupKey(w, req.BackupSealPublicKeysB64, req.BackupSealOwnerBytesB64) {
		return
	}

	base, why, status, code := s.theWholeLogOf(req.Organisation, req.Log)
	if why != "" {
		writeCoded(w, status, "The organisation's log cannot be taken", code, why)
		return
	}
	_, kel, _, err := theLogOf(base)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The organisation's log cannot be read", err.Error())
		return
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		writeCoded(w, http.StatusConflict, "The owners cannot change this organisation", "", errNotInTheOwnersShape.Error())
		return
	}
	newest := newestEstablishmentOf(kel)
	if !slices.ContainsFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == req.OwnerAID }) {
		writeCoded(w, http.StatusForbidden, "Not an owner", codeNotAnOwner,
			req.OwnerAID+" is not an owner the organisation's log names, so it cannot ask for its machine to be replaced")
		return
	}
	priorNt := rawJSON(newest["nt"])
	threshold, err := theOwnersThresholdInForce(priorNt, len(owners))
	if err != nil {
		writeError(w, http.StatusConflict, "The owners' threshold cannot be read", err.Error())
		return
	}
	from, _ := newest["d"].(string)
	// THE REQUEST IS FOR THIS CEREMONY, FROM THIS PLACE IN THE LOG, AND STILL
	// COUNTS: a request signed for an earlier ceremony, before the log moved,
	// or long ago starts nothing.
	if req.From != from {
		writeCoded(w, http.StatusConflict, "The request follows another place in the organisation's log", codeNotThisReplacement,
			"the owner's request follows the establishment event "+req.From+", and the organisation's log as its witnesses hold it is at "+from)
		return
	}
	if why := theRequestIsInItsBound(req.ExpiresAt); why != "" {
		writeCoded(w, http.StatusConflict, "The request no longer counts", codeNotThisReplacement, why)
		return
	}
	if !aCeremonyID.MatchString(req.Ceremony) {
		writeError(w, http.StatusBadRequest, "The request names no ceremony", "ceremony_id is 32 lower-case hex characters")
		return
	}

	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	current, lerr := s.loadCeremony()
	if lerr == nil && aReplacementUnderWay(current) {
		writeError(w, http.StatusConflict, "A replacement is already under way",
			"this machine is taking "+current.Replacement.Organisation+"'s machine's place; it ends by itself a day after it began")
		return
	}
	if lerr == nil && current != nil && current.ID == req.Ceremony {
		writeCoded(w, http.StatusConflict, "The request was used already", codeNotThisReplacement,
			"the owner's request names a ceremony this machine has already held; ask the owner for a new request")
		return
	}
	c := &OwnerCeremony{
		ID: req.Ceremony, Threshold: threshold, NewMachineKey: true, From: from, PriorNextThreshold: priorNt,
		Status: ceremonyCollecting, StartedAt: time.Now().UTC(),
		Replacement: &aReplacement{Organisation: req.Organisation, Base: base, ExchangeID: ex.ID, Offer: offer,
			Claimer: req.OwnerAID, ClaimerKey: req.OwnerPublicKey,
			Challenge: ex.Challenge, ClaimerKEL: req.OwnerKEL, ClaimerSignature: req.OwnerSignature, ExpiresAt: req.ExpiresAt,
			BackupSealPublicKeysB64: req.BackupSealPublicKeysB64, BackupSealOwnerBytesB64: req.BackupSealOwnerBytesB64},
	}
	for j, o := range owners {
		name := "the owner " + o.AID
		token, url, ierr := s.mintOwnerInvite(r, name, req.Organisation, c.ID)
		if refuseWhileARecoveryIsPutBack(w, ierr) {
			return
		}
		if ierr != nil {
			writeError(w, http.StatusInternalServerError, "Could not mint an invite", ierr.Error())
			return
		}
		c.Invited = append(c.Invited, CeremonyInvitee{Name: name, Token: token, InviteURL: url,
			Existing: true, OwnerAID: o.AID, Place: j, Committed: o.Next})
	}
	if err := s.saveCeremony(c); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record the ceremony", err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{
		"ceremony": c,
		"note": "each owner scans their own code. Nothing changes until owners who meet the organisation's " +
			"threshold have signed, and this machine signs last.",
	})
}

// theWholeLogOf is presented, a log of aid, with what aid's witnesses hold
// beyond it, every event verified: the log a replacement follows. It answers
// why it is refused, with the status and code, or "".
func (s *CoreServer) theWholeLogOf(aid string, presented []map[string]interface{}) ([]map[string]interface{}, string, int, string) {
	verify := func(records []map[string]interface{}) error {
		msgs, err := drivers.SignedMessagesFromRecords(records)
		if err != nil {
			return err
		}
		// key log not taken in: the log of the organisation this machine is to become, brought by its owners.
		_, err = drivers.VerifiedLogOf(aid, msgs)
		return err
	}
	if aid == "" || len(presented) == 0 {
		return nil, "name the organisation and send its log", http.StatusBadRequest, ""
	}
	if err := verify(presented); err != nil {
		return nil, fmt.Sprintf("the organisation's log does not verify: %v", err), http.StatusUnprocessableEntity, ""
	}
	out, err := s.readTheWitnessedLog(aid, presented, witnessThresholdOfRecords(presented), len(presented))
	var waiting *recovery.ErrWaitingForWitnesses
	switch {
	case errors.As(err, &waiting):
		return nil, err.Error(), http.StatusServiceUnavailable, ""
	case err != nil:
		return nil, "the organisation's witnesses do not hold the log presented: " + err.Error(), http.StatusConflict, codeNotTheWholeLog
	case out.noWitnesses:
		// A log that names no witnesses has nobody else to ask, as an owner's
		// device reads one (followsTheOrganisationsLog). One that named
		// witnesses before and names none now is refused there and here.
		log.Printf("[replace] %s names no witnesses; its own verified log is the one the rotation follows", aid)
		return presented, "", 0, ""
	}
	whole := append(slices.Clone(presented), out.beyond...)
	if err := verify(whole); err != nil {
		return nil, fmt.Sprintf("the organisation's witnessed log does not verify: %v", err), http.StatusConflict, codeNotTheWholeLog
	}
	return whole, "", 0, ""
}

// newestEstablishmentOf is the newest establishment event of kel, as fields.
func newestEstablishmentOf(kel []map[string]interface{}) map[string]interface{} {
	for i := len(kel) - 1; i >= 0; i-- {
		switch kel[i]["t"] {
		case "icp", "rot", "dip", "drt":
			return kel[i]
		}
	}
	return map[string]interface{}{}
}

// theOwnersNow is the owners the base's newest establishment event names, and
// its fields.
func (rp *aReplacement) theOwnersNow() ([]drivers.NamedOwner, map[string]interface{}, error) {
	_, kel, _, err := theLogOf(rp.Base)
	if err != nil {
		return nil, nil, err
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		return nil, nil, errNotInTheOwnersShape
	}
	return owners, newestEstablishmentOf(kel), nil
}

// followed is the base up to and including its newest establishment event:
// the log the owners' rotation follows. The rotation goes at the place after
// that event, so any interactions after it, which whoever held the old
// machine may have signed, are superseded by it (KERI's recovery rotation).
// The base stays whole beside it: it is what the witnesses hold, and what an
// owner's device reads and corroborates before it signs.
func (rp *aReplacement) followed() []map[string]interface{} {
	for i := len(rp.Base) - 1; i >= 0; i-- {
		if eventOf(rp.Base[i]).establishment() {
			return rp.Base[:i+1]
		}
	}
	return rp.Base
}

// build is the rotation req describes, following the base's newest
// establishment event (followed): the engine here holds no log of the
// organisation to prepare it from.
func (rp *aReplacement) build(req keriengine.PrepareRequest) ([]byte, error) {
	msgs, err := drivers.SignedMessagesFromRecords(rp.followed())
	if err != nil {
		return nil, err
	}
	// key log not taken in: the log of the organisation this machine is to become (theWholeLogOf).
	verified, err := drivers.VerifiedLogOf(rp.Organisation, msgs)
	if err != nil {
		return nil, err
	}
	tip := verified.State()
	return keri.BuildRotation(keri.RotationInput{
		Prefix: rp.Organisation, Keys: req.Keys, PriorSAID: tip.Digest(), SN: int(tip.SN()) + 1,
		NextDigests: req.Next, Isith: req.Kt, Nsith: req.Nt, PriorWitnesses: tip.Witnesses(), Data: req.Anchors,
	})
}

// hold keeps the signatures among sigs that verify over raw under the key
// they name, beside those held already, and answers the places held. It
// refuses where any of sigs does not verify.
func (rp *aReplacement) hold(raw []byte, sigs []string) ([]int, error) {
	followed := rp.followed()
	raws := make([][]byte, 0, len(followed)+1)
	for _, rec := range followed {
		b64, _ := rec["raw_bytes_b64"].(string)
		r, err := drivers.DecodeRawBytes(b64)
		if err != nil {
			return nil, err
		}
		raws = append(raws, r)
	}
	raws = append(raws, raw)
	given := make([][]string, len(raws))
	given[len(raws)-1] = append(slices.Clone(rp.Sigs), sigs...)
	kept, err := keriengine.VerifiedSignatures(raws, given)
	if err != nil {
		return nil, err
	}
	now := kept[len(raws)-1]
	for _, sig := range sigs {
		c, err := drivers.ReadControllerSignature(sig)
		if err != nil || !slices.Contains(now, c.QB64) {
			return nil, fmt.Errorf("a signature does not verify under the key it names in the rotation waiting")
		}
	}
	rp.Sigs = now
	var places []int
	for _, sig := range now {
		if c, err := drivers.ReadControllerSignature(sig); err == nil {
			places = append(places, c.At.Index)
		}
	}
	return places, nil
}

// everyOwnerWhoAcceptedSigned is whether a signature is held at the place of
// every key an owner who accepted revealed or gave.
func everyOwnerWhoAcceptedSigned(c *OwnerCeremony, ev *keri.Event, held []int) bool {
	signed := map[int]bool{}
	for _, i := range held {
		signed[i] = true
	}
	for _, inv := range c.Invited {
		if !inv.Accepted() {
			continue
		}
		place := slices.Index(ev.Keys, inv.PublicKey)
		if place < 0 || !signed[place] {
			return false
		}
	}
	return true
}

// takeAReplacementSignature is handleCeremonySignature for a replacement:
// the signatures are held with the ceremony, and once every owner who
// accepted has signed this machine signs last and records the identity.
// Callers hold ceremonyMu.
func (s *CoreServer) takeAReplacementSignature(w http.ResponseWriter, c *OwnerCeremony, who *CeremonyInvitee,
	raw []byte, ev *keri.Event, sigs []string) {
	if !aReplacementUnderWay(c) {
		writeError(w, http.StatusGone, "This replacement is over",
			"it began more than a day ago, or before this machine was updated; ask the machine again")
		return
	}
	held, err := c.Replacement.hold(raw, sigs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "That signature does not verify", err.Error())
		return
	}
	if who != nil {
		who.SignedStage = c.Stage
		if !who.Existing {
			who.RotationSigs = sigs
		}
	}
	if err := s.saveCeremony(c); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record the ceremony", err.Error())
		return
	}
	if !everyOwnerWhoAcceptedSigned(c, ev, held) {
		jsonreply.Write(w, http.StatusAccepted, map[string]any{"status": "waiting_for_signatures", "signed": held, "keys": ev.Keys})
		return
	}
	if err := s.theReplacingMachineSignsAndRecords(c, raw, ev); err != nil {
		c.Status, c.Detail = ceremonyFailed, "every owner signed, and this machine could not take the organisation's place: "+err.Error()
		_ = s.saveCeremony(c)
		writeError(w, http.StatusConflict, "The machine could not be replaced", c.Detail)
		return
	}
	if err := s.theCeremonyIsMade(c, ev.SAID); err != nil {
		writeError(w, http.StatusInternalServerError, "The machine was replaced, and the record of it could not be kept", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusCreated, map[string]any{"status": "recorded", "applied": true})
}

// theReplacingMachineSignsAndRecords signs the rotation at the first place
// with the key it offered, checks the log it makes with every signature, and
// records the identity behind the founding check, at the exchange's index
// and salt. The witnesses are then sent the rotation, as after a founding.
func (s *CoreServer) theReplacingMachineSignsAndRecords(c *OwnerCeremony, raw []byte, ev *keri.Event) error {
	rp := c.Replacement
	if own, _ := s.DataStore.GetIdentity(); own != nil {
		return fmt.Errorf("this machine holds an identity already")
	}
	foundingMu.Lock()
	defer foundingMu.Unlock()
	ex, err := s.DataStore.FoundingExchange(rp.ExchangeID)
	if err != nil || ex.State != store.ExchangeOffered {
		return fmt.Errorf("the exchange whose key the rotation names is no longer offered")
	}
	path := backup.OwnKeyPath{Index: ex.DerivationIndex, Salt: ex.Salt}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return err
	}
	seed, err := path.SigningSeed(root, 0)
	clear(root)
	if err != nil {
		return err
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	// Read by place: a replacement lists the new machine's own key first
	// (ADR-087 Amendment 6), and this asks whether that key is this one's.
	if len(ev.Keys) == 0 || iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)) != ev.Keys[0] {
		return fmt.Errorf("the rotation does not list the key this machine offered first")
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), keri.SignaturePlace{Index: 0, CurrentOnly: true})
	if err != nil {
		return err
	}
	// The log recorded here is the one the rotation follows, and the
	// rotation: interactions after the newest establishment event in the
	// base are superseded, and the witnesses take the rotation in their
	// place.
	records := append(slices.Clone(rp.followed()), map[string]interface{}{
		"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signatures": append(slices.Clone(rp.Sigs), sig)})
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return err
	}
	// key log not taken in: the log of the organisation this machine is to become (theWholeLogOf).
	if _, err := drivers.VerifiedLogOf(rp.Organisation, msgs); err != nil {
		return fmt.Errorf("the owners' signatures do not make the rotation: %w", err)
	}
	raws := make([][]byte, 0, len(records))
	given := make([][]string, 0, len(records))
	for _, rec := range records {
		b64, _ := rec["raw_bytes_b64"].(string)
		r, err := drivers.DecodeRawBytes(b64)
		if err != nil {
			return err
		}
		raws, given = append(raws, r), append(given, drivers.RecordSignatures(rec))
	}
	kept, err := keriengine.VerifiedSignatures(raws, given)
	if err != nil {
		return err
	}
	events := make([]store.EventRecord, 0, len(raws))
	signed := make([]drivers.SignedEventBytes, 0, len(raws))
	for i, r := range raws {
		rec, err := eventRecordOf(rp.Organisation, i, r, kept[i])
		if err != nil {
			return err
		}
		events = append(events, rec)
		signed = append(signed, drivers.SignedEventBytes{RawB64: rec.RawBytesB64, Sigs: rec.ControllerSignatures()})
	}
	// THE IDENTITY'S FIRST RECORD HERE, behind the founding check: this
	// machine's root seed makes, at the exchange's index and through its
	// salt, the key the newest establishment event lists first, beside its
	// owners' keys, with no next key of its own.
	proof, err := s.proofThisSeedMakes(rp.Organisation, signed, path)
	if err != nil {
		return err
	}
	identity := store.IdentityState{AID: rp.Organisation, PublicKey: drivers.SigningKeyOfRaw(raw), NextKeyDigest: firstOr(ev.NextDigest),
		Created: time.Now().UTC().Format(time.RFC3339), EventCount: len(events),
		DerivationIndex: ex.DerivationIndex, KeyGeneration: 0, FoundingSalt: ex.Salt}
	// The exchange ends first: no identity is recorded here while one is
	// live, and its offer is spent on this replacement. If the record then
	// fails, nothing was published, and the owners start again with a fresh
	// offer.
	if _, err := s.DataStore.EndFoundingExchange(ex.ID); err != nil {
		return fmt.Errorf("the exchange could not be ended: %w", err)
	}
	if err := s.DataStore.SaveRestoredIdentity(events, identity, proof); err != nil {
		return err
	}
	s.anIdentityWasRecorded()
	if err := s.reloadIdentityIntoDriver(); err != nil {
		log.Printf("[replace] %s recorded, and the engine could not load it yet: %v", rp.Organisation, err)
	}
	// The owner who asked is the one this machine answers to, as the
	// founding owner is at a founding.
	//
	// ONLY THE CLAIMER IS SEALED. The other owners signed the rotation, and
	// the log names each of them, so this machine obeys every one of them as
	// it reads them from the log (rule 7); what they do not get here is a
	// sealed record of their own.
	//
	// The claimer's backup keys, which their signature on the request covers
	// (replacementText), are recorded here with the identity. The keys the
	// other owners gave when they accepted join them as soon as the ceremony
	// is recorded as made (theBackupsFollowTheOwners, in
	// takeAReplacementSignature).
	if err := s.SealOwnerAuthority(OwnerAuthority{AID: rp.Claimer, PublicKey: rp.ClaimerKey}); err != nil {
		log.Printf("[replace] WARNING: %s recorded, and the owner could not be sealed: %v", rp.Organisation, err)
	}
	if len(rp.BackupSealPublicKeysB64) > 0 {
		if err := s.recordAnOwnersBackupKeys(rp.Claimer, rp.BackupSealPublicKeysB64, rp.BackupSealOwnerBytesB64); err != nil {
			log.Printf("[replace] WARNING: the recovery keys were refused (%v): this machine cannot back up until they are set", err)
		}
		if err := s.addVolumeRecovery(rp.BackupSealPublicKeysB64, rp.BackupSealOwnerBytesB64); err != nil {
			log.Printf("[replace] WARNING: this machine's encrypted volume has no owner recovery (%v)", err)
		}
	}
	clearLocalPairingOffer()
	forgetExpectedClaim()
	log.Printf("[replace] this machine is now %s's, named by its owners' rotation %s", rp.Organisation, ev.SAID)
	s.inBackground(func(context.Context) { s.witnessOwnLog() })
	return nil
}

// theLogBeingReplaced is the log a replacement under way here follows, for
// an owner's device to read where the organisation is served from: the old
// machine is gone, and this one serves the organisation once it is its own.
func (s *CoreServer) theLogBeingReplaced(aid string) ([]map[string]interface{}, bool) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, err := s.loadCeremony()
	if err != nil || !aReplacementUnderWay(c) || c.Replacement.Organisation != aid {
		return nil, false
	}
	return c.Replacement.Base, true
}

// refuseWhileReplacing refuses a founding while this machine is replacing an
// organisation's: it offers one key, for one of the two.
func (s *CoreServer) refuseWhileReplacing(w http.ResponseWriter) bool {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, err := s.loadCeremony()
	if err != nil || !aReplacementUnderWay(c) {
		return false
	}
	writeError(w, http.StatusConflict, "This machine is replacing an organisation's machine",
		"it is taking "+c.Replacement.Organisation+"'s machine's place; abandon that first")
	return true
}

// replacementTerms tells an owner's device, in a replacement, which
// organisation and which offer the rotation names: what the device checks
// the machine key against before it signs. Nil in every other ceremony.
func replacementTerms(c *OwnerCeremony) any {
	if c.Replacement == nil {
		return nil
	}
	rp := c.Replacement
	return map[string]any{"organisation": rp.Organisation, "offer": rp.Offer,
		// The owner's signed request, which each owner's device checks
		// names the key the rotation lists for the machine.
		"exchange_id": rp.ExchangeID, "challenge": rp.Challenge, "claimer": rp.Claimer,
		"claimer_key": rp.ClaimerKey, "owner_kel": rp.ClaimerKEL, "owner_signature": rp.ClaimerSignature,
		"expires_at": rp.ExpiresAt, "backup_seal_public_keys_b64": rp.BackupSealPublicKeysB64,
		"backup_seal_owner_bytes_b64": rp.BackupSealOwnerBytesB64}
}

// aReplacementUnderWay is whether c is a replacement still collecting or
// signing, and younger than a prepared founding may be (foundingLifetime). A
// waiting machine has no owner to abandon one, so an older one is over: it
// no longer stops a founding, and another replacement may start. So is one
// begun under an earlier version's text (signedWhole).
func aReplacementUnderWay(c *OwnerCeremony) bool {
	return c != nil && c.Replacement != nil && (c.Status == ceremonyCollecting || c.Status == ceremonySigning) &&
		ceremonyNow().Sub(c.StartedAt) < foundingLifetime && c.Replacement.signedWhole(c.ID, c.From)
}
