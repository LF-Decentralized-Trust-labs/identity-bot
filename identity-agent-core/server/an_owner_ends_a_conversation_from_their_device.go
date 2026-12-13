package server

// The Identity Agent's half of "an owner the key log names closes or
// limits a conversation from their own device" (ADR-077, amendment of
// 2026-12-13): it makes Ask action 9, takes the owner's signed statement at its
// callback, checks it as it checks any person's statement of that kind, and
// gives it, once, to whoever started the Ask and holds its collector secret.
// ask_sign_conversation_control.go is the owner's device's half.
//
// The statement is the authority. What is checked here is that it is the one
// asked, field for field but its time, signed within the clock skew by the key
// this Identity Agent obeys for that owner, for these words, and never used
// before. The entry it becomes is made by whoever keeps the conversation, from
// the statement handed back, exactly as for one carried on the close or
// limit route.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/agentmessage"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/login"
	"identity-agent-core/trail"
)

// ActionSignConversationControl is Ask action 9, sign_conversation_control.
const ActionSignConversationControl = 9

// ownerControlAskWindow is how long an Ask of action 9 stays open: at most the
// 10 minutes the amendment allows.
const ownerControlAskWindow = 10 * time.Minute

// maxOwnerControlAsks bounds how many wait at once.
const maxOwnerControlAsks = 32

// maxPartiesLine is the most the asker's one-line description may hold.
const maxPartiesLine = 300

// ownerControlAsk is one Ask of action 9, kept in memory only: an Identity
// Agent that restarts forgets it, and the owner is asked again.
type ownerControlAsk struct {
	askBytes  []byte
	nonce     string
	asked     agentmessage.PersonStatement // every field but Time
	words     []byte
	expires   time.Time
	collector [32]byte

	fetched, declined, done, released bool
	lastRefusal                       string
	result                            OwnerControl
}

// OwnerControl is the owner's signed statement, checked: what the keeper of
// the conversation makes its entry from.
type OwnerControl struct {
	// Proof is the statement as signed, with its key and signature.
	Proof agentmessage.PersonProof
	// Statement is Proof as the JSON a person's statement travels in, and Salt
	// and Words what its fingerprint is of.
	Statement []byte
	Salt      []byte
	Words     []byte
	// Person is the owner, of standing owner.
	Person coretypes.Signer
}

// AsProof is the proof the entry keeps, in the shape a person's statement is
// kept in on the route (thePersonAsking): the statement and its salt, by the
// key that signed it. The words are not in it, as they are not there.
func (c OwnerControl) AsProof() *coretypes.ControllerProof {
	return &coretypes.ControllerProof{Controller: c.Proof.Statement.Signer, PublicKey: c.Proof.Verkey,
		PersonStatement: c.Statement, PersonSalt: c.Salt}
}

// OwnerControlAsk is what starting one gives: the pointer the owner opens
// (shown as a code to scan, or a link), the session that names it, and the
// secret that alone collects the answer.
type OwnerControlAsk struct {
	Pointer, Session, Collector string
	Expires                     time.Time
}

// OwnerControlAskResult is how one stands. State is pending, scanned,
// declined, expired or verified. Control is given once, with verified, to the
// holder of the collector secret.
type OwnerControlAskResult struct {
	State       string
	Control     *OwnerControl
	Withheld    bool
	LastRefusal string
}

// StartOwnerControlAsk makes an Ask of action 9: the owner named by owner is
// asked to sign a person's statement of kind (close or limit) over
// conversation, with words (empty but for a limit, where they are the new
// limit). parties is the asker's own one-line description, shown as its word.
//
// The caller has checked that whoever asked for this is the owner or a front
// end the owner authorised (decision 7): this function is reached only from
// code in this process.
func (s *CoreServer) StartOwnerControlAsk(owner, conversation, kind, words, parties, publicURL string) (OwnerControlAsk, error) {
	switch kind {
	case agentmessage.PersonKindClose:
		if words != "" {
			return OwnerControlAsk{}, fmt.Errorf("a %s carries no words", kind)
		}
	case agentmessage.PersonKindLimit:
		if _, err := agentmessage.ParseTurnLimit([]byte(words)); err != nil {
			return OwnerControlAsk{}, err
		}
	default:
		return OwnerControlAsk{}, errors.New("an owner is asked here to close a conversation or limit it; a close is not taken back")
	}
	if conversation == "" || strings.ContainsAny(conversation, "\r\n") {
		return OwnerControlAsk{}, errors.New("name the conversation")
	}
	if len(parties) > maxPartiesLine || strings.ContainsAny(parties, "\r\n") || shownAudience(orNone(parties)) != nil {
		return OwnerControlAsk{}, errors.New("the description of the conversation cannot be shown as it is")
	}
	if publicURL == "" {
		return OwnerControlAsk{}, errors.New("this Identity Agent has no public address for the owner's device to answer at")
	}
	agent := s.thisIdentityAgentsIdentifier()
	if agent == "" {
		return OwnerControlAsk{}, errors.New("this Identity Agent has no identity yet")
	}
	raw, ok := s.namedOwnersKey(owner)
	if !ok {
		return OwnerControlAsk{}, errors.New("that is not an owner this Identity Agent's key log names, with a key it can check")
	}
	nonceB, sessB, secB, idB := make([]byte, 32), make([]byte, 16), make([]byte, 32), make([]byte, 12)
	for _, b := range [][]byte{nonceB, sessB, secB, idB} {
		if _, err := rand.Read(b); err != nil {
			return OwnerControlAsk{}, err
		}
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceB)
	asked := agentmessage.PersonStatement{
		Agent: agent, Conversation: conversation, MessageID: "m_" + base64.RawURLEncoding.EncodeToString(idB),
		Kind: kind, From: owner, Signer: iacrypto.NonTransferableAIDQB64(raw), Nonce: nonce,
		FingerprintVersion: agentmessage.FingerprintV1,
	}
	// Signed with this Identity Agent's own key in force, the key its log at
	// agent_oobi names, so the owner's device knows the Ask is that Identity
	// Agent's and not a copy re-signed by whoever served it.
	seed, err := s.identitySigningSeed()
	if err != nil {
		return OwnerControlAsk{}, fmt.Errorf("this Identity Agent cannot sign the request: %w", err)
	}
	defer clear(seed)
	agentOOBI := fmt.Sprintf("%s/public/oobi/%s", publicURL, agent)
	now := time.Now().UTC()
	token := hex.EncodeToString(sessB)
	ask := map[string]interface{}{
		"v": "ASK1", "t": ActionSignConversationControl,
		"agent": agent, "agent_oobi": agentOOBI,
		"statement": asked, "parties": parties, "signer_oobi": agentOOBI,
		"nonce": nonce, "dt": now.Format(time.RFC3339), "expiry": now.Add(ownerControlAskWindow).Format(time.RFC3339),
		"session_token": token,
	}
	// No salt: the owner's device makes it fresh, as the signer of a person's
	// statement does, and returns it with the signature.
	if kind == agentmessage.PersonKindLimit {
		ask["words"] = words
	}
	unsigned, err := json.Marshal(ask)
	if err != nil {
		return OwnerControlAsk{}, err
	}
	sig, err := login.SignAsk(unsigned, seed)
	if err != nil {
		return OwnerControlAsk{}, err
	}
	signed, err := injectSig(unsigned, sig)
	if err != nil {
		return OwnerControlAsk{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(secB)
	rec := &ownerControlAsk{askBytes: signed, nonce: nonce, asked: asked, words: []byte(words),
		expires: now.Add(ownerControlAskWindow), collector: sha256.Sum256([]byte(secret))}
	s.ownerControlMu.Lock()
	defer s.ownerControlMu.Unlock()
	if s.ownerControlAsks == nil {
		s.ownerControlAsks = map[string]*ownerControlAsk{}
	}
	// An Ask is forgotten a window after it expired, answered or not: an
	// answer nobody collected by then is not waited for (and its statement,
	// already spent, is not handed over).
	for k, a := range s.ownerControlAsks {
		if now.After(a.expires.Add(ownerControlAskWindow)) {
			delete(s.ownerControlAsks, k)
		}
	}
	if len(s.ownerControlAsks) >= maxOwnerControlAsks {
		return OwnerControlAsk{}, errors.New("too many requests are waiting for the owner")
	}
	s.ownerControlAsks[token] = rec
	return OwnerControlAsk{Pointer: fmt.Sprintf("%s/i/%s", publicURL, token), Session: token, Collector: secret, Expires: rec.expires}, nil
}

// startOwnerControlAskFor is StartOwnerControlAsk for a request (decision 7):
// only the owner, or a controller the owner granted, may have the owner asked,
// and the owner asked is always the one this Identity Agent answers to.
func (s *CoreServer) startOwnerControlAskFor(r *http.Request, owner, conversation, kind, words, parties string) (OwnerControlAsk, error) {
	if !s.isOwnerOrItsController(r) {
		return OwnerControlAsk{}, errors.New("only the owner, or a front end the owner authorised, may ask the owner to sign this")
	}
	// Which owner, where the log names more than one; the one owner otherwise.
	// namedOwnersKey refuses anybody the log does not name.
	if owner == "" {
		named, ok := s.theOwner()
		if !ok {
			return OwnerControlAsk{}, errors.New("name the owner to ask: this Identity Agent names more than one, or none apart from itself")
		}
		owner = named
	}
	publicURL := ""
	if s.EndpointService != nil {
		publicURL = s.EndpointService.CurrentURL()
	}
	if publicURL == "" {
		publicURL = s.getPublicURL(r)
	}
	return s.StartOwnerControlAsk(owner, conversation, kind, words, parties, strings.TrimRight(publicURL, "/"))
}

// orNone is what shownAudience is given for an empty description, which is
// allowed: nothing is shown.
func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ownerControlAskBytes is the Ask served at /i/{token}, and notes that a device
// has fetched it.
func (s *CoreServer) ownerControlAskBytes(token string) ([]byte, bool) {
	s.ownerControlMu.Lock()
	defer s.ownerControlMu.Unlock()
	a, ok := s.ownerControlAsks[token]
	if !ok {
		return nil, false
	}
	a.fetched = true
	return a.askBytes, true
}

// OwnerControlAskResultFor says how an Ask of action 9 stands. A wrong or
// missing secret reads as no such Ask, so a guess learns nothing; the checked
// statement is released once, to the holder of the secret.
func (s *CoreServer) OwnerControlAskResultFor(session, collector string) (OwnerControlAskResult, error) {
	s.ownerControlMu.Lock()
	defer s.ownerControlMu.Unlock()
	a, ok := s.ownerControlAsks[session]
	sum := sha256.Sum256([]byte(collector))
	if !ok || collector == "" || subtle.ConstantTimeCompare(sum[:], a.collector[:]) != 1 {
		return OwnerControlAskResult{}, errors.New("no such request")
	}
	out := OwnerControlAskResult{State: "pending", LastRefusal: a.lastRefusal}
	switch {
	case a.done && a.released:
		out.State, out.Withheld = "verified", true
	case a.done:
		a.released = true
		c := a.result
		out.State, out.Control = "verified", &c
	case time.Now().After(a.expires):
		out.State = "expired"
	case a.declined:
		out.State = "declined"
	case a.fetched:
		out.State = "scanned"
	}
	return out, nil
}

// ownerControlAnswer is what the owner's device posts: the statement as it
// signed it, the key and the signature; or a decline.
type ownerControlAnswer struct {
	Nonce     string                        `json:"nonce"`
	Declined  bool                          `json:"declined"`
	Statement *agentmessage.PersonStatement `json:"statement"`
	Verkey    string                        `json:"verkey"`
	Signature string                        `json:"signature"`
	Salt      string                        `json:"salt"`
}

// handleOwnerControlCallback takes the owner's device's answer. One that does
// not hold leaves the Ask open, as a refused sign-in does: anyone who saw the
// code can post here, and must not end the owner's wait by doing so.
func (s *CoreServer) handleOwnerControlCallback(w http.ResponseWriter, r *http.Request) {
	body, err := boundedread.All(r.Body, boundedread.Document)
	if err != nil {
		http.Error(w, "bad json", boundedread.Status(err))
		return
	}
	var in ownerControlAnswer
	if err := json.Unmarshal(body, &in); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	token := r.URL.Query().Get("session")
	s.ownerControlMu.Lock()
	a, ok := s.ownerControlAsks[token]
	switch {
	case !ok:
		s.ownerControlMu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	case a.done:
		s.ownerControlMu.Unlock()
		http.Error(w, "this request has already been answered", http.StatusConflict)
		return
	case time.Now().After(a.expires):
		s.ownerControlMu.Unlock()
		http.Error(w, "this request is no longer open", http.StatusGone)
		return
	}
	nonce, asked, words := a.nonce, a.asked, a.words
	s.ownerControlMu.Unlock()

	if subtle.ConstantTimeCompare([]byte(in.Nonce), []byte(nonce)) != 1 {
		http.Error(w, "this answer is not to this request", http.StatusUnauthorized)
		return
	}
	if in.Declined {
		s.ownerControlMu.Lock()
		a.declined = true
		s.ownerControlMu.Unlock()
		jsonreply.Write(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	proof, salt, err := s.checkOwnerControlAnswer(asked, words, in)
	if err != nil {
		s.ownerControlMu.Lock()
		a.lastRefusal = err.Error()
		s.ownerControlMu.Unlock()
		log.Printf("[owner-control] an answer was not accepted: %v", err)
		http.Error(w, "not accepted", http.StatusUnauthorized)
		return
	}
	js, err := json.Marshal(proof)
	if err != nil {
		http.Error(w, "not accepted", http.StatusInternalServerError)
		return
	}
	s.ownerControlMu.Lock()
	defer s.ownerControlMu.Unlock()
	if a.done {
		http.Error(w, "this request has already been answered", http.StatusConflict)
		return
	}
	a.done, a.declined = true, false
	a.result = OwnerControl{Proof: proof, Statement: js, Salt: salt, Words: words,
		Person: coretypes.Signer{AID: asked.From, Standing: "owner", Name: "The owner"}}
	jsonreply.Write(w, http.StatusOK, map[string]bool{"ok": true})
}

// checkOwnerControlAnswer says why an answer is not the owner's statement of
// what was asked (decision 6), and spends the statement when it is. It gives
// back the salt the owner's device made.
func (s *CoreServer) checkOwnerControlAnswer(asked agentmessage.PersonStatement, words []byte, in ownerControlAnswer) (agentmessage.PersonProof, []byte, error) {
	no := func(err error) (agentmessage.PersonProof, []byte, error) { return agentmessage.PersonProof{}, nil, err }
	if in.Statement == nil || in.Verkey == "" || in.Signature == "" {
		return no(errors.New("the answer carries no signed statement"))
	}
	salt, err := base64.RawURLEncoding.Strict().DecodeString(in.Salt)
	if err != nil || len(salt) == 0 {
		return no(errors.New("the answer carries no salt for its fingerprint"))
	}
	st := *in.Statement
	signedAt, fp := st.Time, st.Fingerprint
	st.Time, st.Fingerprint = "", ""
	if st != asked {
		return no(errors.New("the statement is not the one asked"))
	}
	st.Time, st.Fingerprint = signedAt, fp
	if err := trail.CheckAuthor(trail.Write{Statement: st, Verkey: in.Verkey, Signature: in.Signature},
		s.thisIdentityAgentsIdentifier(), namedOwnerRoster{s: s}); err != nil {
		return no(fmt.Errorf("the statement does not hold: %w", err))
	}
	if err := trail.CheckFresh(st, time.Now()); err != nil {
		return no(fmt.Errorf("the statement does not hold: %w", err))
	}
	if err := agentmessage.CheckFingerprint(st.FingerprintVersion, salt, words, st.Fingerprint, false); err != nil {
		return no(fmt.Errorf("the statement is for other words: %w", err))
	}
	if used, err := s.rememberPersonStatement(in.Signature, time.Now().UTC()); err != nil {
		return no(err)
	} else if used {
		return no(errors.New("this statement was already used"))
	}
	return agentmessage.PersonProof{Statement: st, Verkey: in.Verkey, Signature: in.Signature}, salt, nil
}

func (s *CoreServer) mountOwnerControlRoutes(r chi.Router) {
	r.Post("/api/conversation-control/callback", s.handleOwnerControlCallback)
}
