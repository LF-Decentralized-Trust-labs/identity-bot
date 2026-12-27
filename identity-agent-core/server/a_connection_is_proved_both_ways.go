package server

// Connecting a computer proves each side to the other (ADR-041 Amendment 3).
//
// A computer asks to act for an identity by leaving its signed offer at the identity's address, and the
// owner's device fetches it there. The address is reached over a network neither of them controls, so
// what it serves is not believed because it was served. The one path from the computer to the owner's
// device that no network touches is the camera, so the code carries what each needs to check the other:
//
//	https://{agent}/i/{token}#1.{secret}.{key digest}
//
// The part after # is never sent to the address.
//
//   - The key digest names the computer. The owner's device refuses an offer made with any other key. It
//     is no secret: it holds though somebody has seen the whole screen.
//   - The secret, 128 random bits made for this one code, keys a check over the whole request, the
//     unsigned display strings included, and locks the owner's note.
//   - The note goes to the computer with the owner's grant. It names the identity, the latest entry of
//     its key log that the owner's device holds, the computer and the grade. The computer takes the
//     identity from the note and from nowhere else.
//
// The secret lives in the memory of the computer's own core for as long as its code, is never logged or
// stored, and is not sent anywhere.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"identity-agent-core/drivers"
)

const (
	codePartVersion      = "1"
	codeSecretBytes      = 16
	codeKeyDigestBytes   = 16
	codeKeyDigestDomain  = "identity-agent-controller-key-v1\n"
	requestDigestDomain  = "identity-agent-controller-request-v1"
	requestCheckInfo     = "identity-agent-controller-request-check-v1"
	approvalNoteInfo     = "identity-agent-controller-approval-note-v1"
	approvalNoteMaxChars = 4096
)

var (
	errCodeNamesNoComputer = errors.New("this code does not say which computer shows it; " +
		"update the software on that computer and ask it for a new code")
	errAddressIsTooOld = errors.New("the Identity Agent this computer asks is too old to connect a computer safely; " +
		"update it, and ask the computer for a new code")
	errNotTheComputerScanned = errors.New("this request is not from the computer you scanned, so nothing was approved")
	errNoteTooLong           = errors.New("the note for the computer is too long")
	errNoNote                = errors.New("this approval does not say which computer was scanned; " +
		"update the Identity Agent on the device that approves, and scan a new code")
	errAnotherIdentity = errors.New("this approval is for another identity, so nothing was approved here")
	errNoteDoesNotOpen = errors.New("this approval was not made for the code this computer shows")
)

// codePart is what a computer's code carries after the #.
type codePart struct {
	secret    []byte
	keyDigest []byte
}

func (c codePart) String() string {
	return strings.Join([]string{codePartVersion,
		base64.RawURLEncoding.EncodeToString(c.secret),
		base64.RawURLEncoding.EncodeToString(c.keyDigest)}, ".")
}

// newCodePart makes the part of a new code for the computer with this identifier.
func newCodePart(aid string) (codePart, error) {
	secret := make([]byte, codeSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return codePart{}, err
	}
	return codePart{secret: secret, keyDigest: digestOfAComputersKey(aid)}, nil
}

// parseCodePart reads the part after the # of a scanned code.
func parseCodePart(v string) (codePart, error) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 || parts[0] != codePartVersion {
		return codePart{}, errCodeNamesNoComputer
	}
	strict := base64.RawURLEncoding.Strict()
	secret, err := strict.DecodeString(parts[1])
	if err != nil || len(secret) != codeSecretBytes {
		return codePart{}, errCodeNamesNoComputer
	}
	digest, err := strict.DecodeString(parts[2])
	if err != nil || len(digest) != codeKeyDigestBytes {
		return codePart{}, errCodeNamesNoComputer
	}
	return codePart{secret: secret, keyDigest: digest}, nil
}

// digestOfAComputersKey is taken over the identifier, which is the key and what kind of key it is.
func digestOfAComputersKey(aid string) []byte {
	sum := sha256.Sum256([]byte(codeKeyDigestDomain + aid))
	return sum[:codeKeyDigestBytes]
}

// digestOfARequest is over everything a computer says in its request. Each field is preceded by its
// length, so no two requests give the same bytes.
func digestOfARequest(o ControllerOffer, label, orgName string) []byte {
	h := sha256.New()
	for _, f := range []string{requestDigestDomain, o.AID, o.PublicKey, o.ProtectedBy, o.AgentOrigin,
		o.Timestamp, o.Signature, label, orgName} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return h.Sum(nil)
}

// keyFromTheSecret derives one of the two keys a code's secret gives, bound to the request.
func keyFromTheSecret(secret, requestDigest []byte, info string) ([]byte, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, requestDigest, []byte(info)), key); err != nil {
		return nil, err
	}
	return key, nil
}

// checkOfARequest is the check value a computer leaves beside its request.
func checkOfARequest(secret, requestDigest []byte) (string, error) {
	key, err := keyFromTheSecret(secret, requestDigest, requestCheckInfo)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(requestDigest)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// isFromTheComputerScanned refuses a request that the computer whose code was scanned did not make.
func (c codePart) isFromTheComputerScanned(a controllerRequestAsk) error {
	if subtle.ConstantTimeCompare(c.keyDigest, digestOfAComputersKey(a.AID)) != 1 {
		return errNotTheComputerScanned
	}
	// The key is the scanned computer's. An Identity Agent from before the check value drops it, and would
	// drop the note too.
	if a.Check == "" {
		return errAddressIsTooOld
	}
	want, err := checkOfARequest(c.secret, digestOfARequest(a.ControllerOffer, a.Label, a.OrgName))
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(want), []byte(a.Check)) {
		return errNotTheComputerScanned
	}
	return nil
}

// keyLogEntry is one entry of an identity's key log: its sequence number in hex, and its identifier.
type keyLogEntry struct {
	S string `json:"s"`
	D string `json:"d"`
}

// approvalNote is what the owner's device tells the computer it approved. A reader ignores a field it
// does not know, so a later version may say more.
type approvalNote struct {
	AgentAID      string          `json:"agent_aid"`
	Entry         keyLogEntry     `json:"entry"`
	ControllerAID string          `json:"controller_aid"`
	Grade         ControllerGrade `json:"grade"`
}

// lockNote locks a note for the computer that made the request.
func lockNote(secret, requestDigest []byte, n approvalNote) (string, error) {
	// Random, because an owner who approves twice locks two notes with the one key.
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return lockNoteWith(nonce, secret, requestDigest, n)
}

func lockNoteWith(nonce, secret, requestDigest []byte, n approvalNote) (string, error) {
	key, err := keyFromTheSecret(secret, requestDigest, approvalNoteInfo)
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, requestDigest)), nil
}

func openNote(secret, requestDigest []byte, locked string) (approvalNote, error) {
	key, err := keyFromTheSecret(secret, requestDigest, approvalNoteInfo)
	if err != nil {
		return approvalNote{}, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return approvalNote{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(locked)
	if err != nil || len(raw) < aead.NonceSize() {
		return approvalNote{}, errNoteDoesNotOpen
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], requestDigest)
	if err != nil {
		return approvalNote{}, errNoteDoesNotOpen
	}
	var n approvalNote
	if err := json.Unmarshal(plain, &n); err != nil {
		return approvalNote{}, errNoteDoesNotOpen
	}
	return n, nil
}

// --- the computer's side ----------------------------------------------------

// codeOnScreen is the code this computer shows now. There is one: a new code ends the one before.
type codeOnScreen struct {
	part          codePart
	requestDigest []byte
	aid           string
	agentOrigin   string
	until         time.Time
}

// codeOnScreenLasts is longer than the offer, so an approval given in its last seconds is still read.
const codeOnScreenLasts = controllerOfferWindow + time.Minute

// rememberTheCode makes the part after the # and the check value for a request this computer is about to
// leave, and keeps what it needs to read the answer.
func (s *CoreServer) rememberTheCode(o ControllerOffer, label, orgName string, now time.Time) (part, check string, err error) {
	c, err := newCodePart(o.AID)
	if err != nil {
		return "", "", err
	}
	digest := digestOfARequest(o, label, orgName)
	check, err = checkOfARequest(c.secret, digest)
	if err != nil {
		return "", "", err
	}
	s.codeOnScreenMu.Lock()
	defer s.codeOnScreenMu.Unlock()
	s.codeOnScreen = &codeOnScreen{part: c, requestDigest: digest, aid: o.AID,
		agentOrigin: o.AgentOrigin, until: now.Add(codeOnScreenLasts)}
	return c.String(), check, nil
}

// theCodeOnScreen is the code whose answer is waited for, or nil.
func (s *CoreServer) theCodeOnScreen(now time.Time) *codeOnScreen {
	s.codeOnScreenMu.Lock()
	defer s.codeOnScreenMu.Unlock()
	if s.codeOnScreen != nil && !now.Before(s.codeOnScreen.until) {
		s.codeOnScreen = nil
	}
	return s.codeOnScreen
}

// forgetTheCode ends a code once its approval has been read, unless a newer one took its place.
func (s *CoreServer) forgetTheCode(c *codeOnScreen) {
	s.codeOnScreenMu.Lock()
	defer s.codeOnScreenMu.Unlock()
	if s.codeOnScreen == c {
		s.codeOnScreen = nil
	}
}

// approvalRead is what this computer's core makes of a note.
type approvalRead struct {
	// Opened is false for a note made for another code, which is what a computer approved before finds
	// until its owner answers the new one. It is then still waiting.
	Opened bool `json:"opened"`
	// Verified is that the identity the note names is really at the address. Only then is there an AID.
	Verified  bool            `json:"verified"`
	AgentAID  string          `json:"agent_aid,omitempty"`
	PublicKey string          `json:"public_key,omitempty"`
	Grade     ControllerGrade `json:"grade,omitempty"`
	Why       string          `json:"why,omitempty"`
}

// handleReadAnApproval opens the owner's note with the secret of the code this computer shows, and
// checks that the identity it names is the one at the address. One question, so that no caller can take
// the identity from the note's bearer or skip the check.
//
//	POST /api/controller/read-approval  {note}
func (s *CoreServer) handleReadAnApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*approvalNoteMaxChars)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "the approval could not be read", err.Error())
		return
	}
	c := s.theCodeOnScreen(time.Now())
	if c == nil {
		writeError(w, http.StatusConflict, "this computer shows no code",
			"ask for a new code, and scan that")
		return
	}
	n, err := openNote(c.part.secret, c.requestDigest, strings.TrimSpace(req.Note))
	if err != nil {
		writeJSON(w, approvalRead{Why: err.Error()})
		return
	}
	if n.ControllerAID != c.aid || n.AgentAID == "" || n.Entry.S == "" || n.Entry.D == "" {
		writeJSON(w, approvalRead{Opened: true, Why: "the approval does not say all it must"})
		return
	}
	if s.KeriDriver == nil {
		writeError(w, http.StatusNotImplemented,
			"this computer has no key engine, so it cannot check who is at that address", "")
		return
	}
	at := strings.TrimRight(c.agentOrigin, "/")
	found := s.verifyAnIdentityElsewhere(n.AgentAID, at+"/oobi/"+n.AgentAID, &n.Entry)
	if !found.Verified {
		writeJSON(w, approvalRead{Opened: true, Why: found.Why})
		return
	}
	s.forgetTheCode(c)
	writeJSON(w, approvalRead{Opened: true, Verified: true, AgentAID: found.AID,
		PublicKey: found.PublicKey, Grade: n.Grade})
}

// logHoldsTheEntry is whether a key log, already checked, has this entry where it says.
func logHoldsTheEntry(aid string, records []map[string]interface{}, want keyLogEntry) error {
	// The first entry is what the identifier is derived from, so a log that checked out for it holds it.
	if want.D == aid && sameSequence(want.S, "0") {
		return nil
	}
	for _, rec := range records {
		e, err := entryOf(rec)
		if err != nil {
			return err
		}
		if e.D == want.D && sameSequence(e.S, want.S) {
			return nil
		}
	}
	return fmt.Errorf("the key history at that address does not hold the entry the owner's device knows")
}

// --- the owner's side -------------------------------------------------------

// theIdentityAt is the identity of the owner's own at an address: the one kept on this device, or a
// machine this device founded. Nothing the address says is used.
func (s *CoreServer) theIdentityAt(r *http.Request, origin string) (string, error) {
	if s.DataStore == nil {
		return "", errors.New("this device keeps no identities")
	}
	owned, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		return "", fmt.Errorf("which Identity Agents this device owns could not be read: %w", err)
	}
	for _, a := range owned {
		if sameOrigin(a.URL, origin) && a.SignsAsAID != "" {
			return a.SignsAsAID, nil
		}
	}
	if sameOrigin(s.getPublicURL(r), origin) {
		if id, err := s.DataStore.GetIdentity(); err == nil && id != nil && id.AID != "" {
			return id.AID, nil
		}
	}
	return "", errors.New("that computer asks to act for an Identity Agent this device does not hold the keys for, " +
		"so nothing was approved")
}

// noteFor locks the note for a request this device's owner approved.
func (s *CoreServer) noteFor(r *http.Request, c codePart, a controllerRequestAsk, grade ControllerGrade) (note, agentAID string, err error) {
	agentAID, err = s.theIdentityAt(r, a.AgentOrigin)
	if err != nil {
		return "", "", err
	}
	entry, err := s.latestEntryHeldOf(agentAID)
	if err != nil {
		return "", "", err
	}
	note, err = lockNote(c.secret, digestOfARequest(a.ControllerOffer, a.Label, a.OrgName),
		approvalNote{AgentAID: agentAID, Entry: entry, ControllerAID: a.AID, Grade: grade})
	return note, agentAID, err
}

// latestEntryHeldOf is the latest entry of an identity's key log that this device holds itself. The
// address is not asked: what it would say now is what the computer has to be protected from. A device
// that holds no log of the identity knows its first entry, which the identifier is.
func (s *CoreServer) latestEntryHeldOf(aid string) (keyLogEntry, error) {
	first := keyLogEntry{S: "0", D: aid}
	records := s.kelToPresent(aid)
	if len(records) == 0 {
		held, err := s.DataStore.GetContactKEL(aid)
		if err != nil || held == nil || !held.KelVerified || len(held.KEL) == 0 {
			return first, nil
		}
		records = held.KEL
	}
	return entryOf(records[len(records)-1])
}

// entryOf reads a key log record's own sequence number and identifier from its event.
func entryOf(rec map[string]interface{}) (keyLogEntry, error) {
	msgs, err := drivers.SignedMessagesFromRecords([]map[string]interface{}{rec})
	if err != nil || len(msgs) != 1 {
		return keyLogEntry{}, fmt.Errorf("an entry of the key history could not be read")
	}
	var e keyLogEntry
	if err := json.NewDecoder(strings.NewReader(string(msgs[0]))).Decode(&e); err != nil || e.S == "" || e.D == "" {
		return keyLogEntry{}, fmt.Errorf("an entry of the key history could not be read")
	}
	return e, nil
}

func sameSequence(a, b string) bool {
	return strings.TrimLeft(strings.ToLower(a), "0") == strings.TrimLeft(strings.ToLower(b), "0")
}

// --- the identity's side ----------------------------------------------------

// onlyRenews refuses a grant without the owner's note, unless it leaves a computer what it has now, and
// gives back the grant to write.
//
// An owner's device that sends no note did not check which computer it scanned, so its owner may have
// been shown another. That matters wherever the grant gives a computer something it doesn't have: one
// never granted or removed, one whose time is over or whose grant can't be shown to stand (one from
// before grants included), a borrowed one that would be kept, and one that would speak for another person. Whether a request waits here says nothing
// of it: somebody who answers for this address may keep their own request away from here. The grant is
// signed by the owner, note included, so none can be added on the way. The note itself cannot be read
// here.
//
// Asked under the lock the grant is written under, so a computer removed meanwhile counts as removed.
func (s *CoreServer) onlyRenews(before ControllerGrant, had bool, g ControllerGrant, now time.Time) (ControllerGrant, error) {
	if live, _ := before.Live(now); !had || !live {
		return g, errNoNote
	}
	if g.Grade == GradeEnrolled && before.Grade != GradeEnrolled {
		return g, errNoNote
	}
	if err := s.thisMachinesGrantStands(before); err != nil {
		return g, fmt.Errorf("%w (%v)", errNoNote, err)
	}
	switch {
	case before.Signer == "":
		// It speaks for nobody yet. The only signer is settled for it at its first message anyway.
		if g.Signer != "" && g.Signer != s.onlyActiveSigner() {
			return g, errNoNote
		}
	case g.Signer != "" && g.Signer != before.Signer, !s.isActiveSigner(before.Signer):
		return g, errNoNote
	default:
		g.Signer = before.Signer
	}
	// The computer may not have read the note it was given. One that says another grade is of no use.
	if g.Grade == before.Grade {
		g.ApprovalNote = before.ApprovalNote
	}
	return g, nil
}

// theGrantIsForThisIdentity refuses a grant whose owner approved another identity.
//
// One owner can hold several identities whose Identity Agents one relay tells apart by path, and the
// relay decides which of them a request reaches. The note says which was meant and cannot be read here,
// so the grant says it too, in the clear and under the owner's signature.
func (s *CoreServer) theGrantIsForThisIdentity(said, note string) error {
	if said == "" && note == "" || s.DataStore == nil {
		return nil
	}
	me, err := s.DataStore.GetIdentity()
	if err != nil {
		return fmt.Errorf("which identity this is could not be read: %w", err)
	}
	if me == nil || me.AID == "" {
		return nil
	}
	if said != me.AID {
		return errAnotherIdentity
	}
	return nil
}
