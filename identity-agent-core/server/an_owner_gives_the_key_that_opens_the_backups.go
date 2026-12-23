package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/login"
	"identity-agent-core/volume"
)

// AN OWNER GIVES THE KEY THAT OPENS THE BACKUPS, WITH NO CEREMONY
// (ADR-029 Amendment 17; the format is contracts/owner-backup-key/).
//
// An owner who took part in no ownership ceremony since the machine began to
// record every owner's key has none on it, and cannot open its backups. This
// Identity Agent shows a code, an Ask of action 11. The owner's device scans
// it, makes the key pair this organisation's backups are sealed to for that
// owner, and sends the public half in a statement signed with the owner key
// the organisation's key log lists for them. What opens the backups stays on
// the device.
//
// WHO MAY. The statement is checked against this Identity Agent's own key log
// and nothing else: the log says which key is which owner's, by order
// (drivers.OwnersWithKeys). It changes the signer's own entry and no other.
//
// NOBODY APPROVES IT ON THIS SIDE. The key is public, gives this machine no
// power over its owner and nobody else anything, and the log decides whose it
// is, so there is nothing for a person at the screen to judge.
//
// THE RECEIPT is this Identity Agent's signature over the statement's digest.
// The statement names the Ask, whose nonce is new each time, so a receipt from
// before a restore or a restart is never one for the statement just sent.
//
// This file is the organisation's half; the owner's device's is
// ask_give_backup_key.go.

// ActionGiveBackupKey is Ask action 11, give_backup_key.
const ActionGiveBackupKey = 11

const (
	// backupKeyStatementRole names what an owner signs.
	backupKeyStatementRole = "an_owner_gives_the_key_that_opens_the_backups"
	// backupKeyReceiptRole names what the organisation's Identity Agent signs.
	backupKeyReceiptRole = "the_key_an_owner_gave_is_recorded"
)

// aBackupKeyStatement is what an owner signs to give their backup key: the
// one-form text of these fields, signed with their owner key.
type aBackupKeyStatement struct {
	// Organisation is the identifier of the Identity Agent the key is for.
	Organisation string
	// PriorSAID and PriorSN are its newest establishment event: the one that
	// lists the key this is signed with.
	PriorSAID string
	PriorSN   uint64
	// OwnerAID is the owner identity the log names.
	OwnerAID string
	// PublicKeyB64 is the X25519 public key backups are sealed to for this
	// owner, and OwnerBytesB64 the bytes of the owner identity it belongs to.
	PublicKeyB64  string
	OwnerBytesB64 string
	// Ask is the digest of the exact bytes of the Ask this answers.
	Ask string
}

// text is the statement as signed.
func (b aBackupKeyStatement) text() ([]byte, error) {
	return oneform.Text(map[string]string{
		"role":                        backupKeyStatementRole,
		"organisation":                b.Organisation,
		"prior_said":                  b.PriorSAID,
		"prior_sn":                    strconv.FormatUint(b.PriorSN, 16),
		"owner_aid":                   b.OwnerAID,
		"backup_seal_public_key_b64":  b.PublicKeyB64,
		"backup_seal_owner_bytes_b64": b.OwnerBytesB64,
		"ask":                         b.Ask,
	})
}

// readTheBackupKeyStatement is the statement text is, refused where it is not
// one: another role, a field missing, added or empty, or not in the one form.
func readTheBackupKeyStatement(text string) (aBackupKeyStatement, error) {
	var f map[string]string
	if err := json.Unmarshal([]byte(text), &f); err != nil || f["role"] != backupKeyStatementRole {
		return aBackupKeyStatement{}, errors.New("it is not a statement giving an owner's backup key")
	}
	sn, err := strconv.ParseUint(f["prior_sn"], 16, 64)
	if err != nil {
		return aBackupKeyStatement{}, errors.New("its prior_sn is not a sequence number")
	}
	b := aBackupKeyStatement{Organisation: f["organisation"], PriorSAID: f["prior_said"], PriorSN: sn, OwnerAID: f["owner_aid"],
		PublicKeyB64: f["backup_seal_public_key_b64"], OwnerBytesB64: f["backup_seal_owner_bytes_b64"], Ask: f["ask"]}
	again, err := b.text()
	if err != nil || string(again) != text {
		return aBackupKeyStatement{}, errors.New("it is not written in the one form, with exactly its fields")
	}
	for _, digest := range []string{b.Organisation, b.PriorSAID, b.OwnerAID, b.Ask} {
		if !isABlake3Digest(digest) {
			return aBackupKeyStatement{}, errors.New("it leaves out the organisation, the place, the owner identity or the request it answers")
		}
	}
	if err := backup.CheckOwnersSealKeys([]string{b.PublicKeyB64}, []string{b.OwnerBytesB64}); err != nil {
		return aBackupKeyStatement{}, err
	}
	return b, nil
}

// backupKeyReceiptText is what the organisation's Identity Agent signs once
// the key in statement, exactly as signed, is recorded.
func backupKeyReceiptText(organisation, statement string) ([]byte, error) {
	return oneform.Text(map[string]string{
		"role":         backupKeyReceiptRole,
		"organisation": organisation,
		"statement":    iacrypto.Blake3QB64Must([]byte(statement)),
	})
}

// aBackupKeyGiven is what an owner's device posts, and aBackupKeyReceipt what
// it is answered.
type aBackupKeyGiven struct {
	Statement string `json:"statement"`
	Signature string `json:"signature"`
}

type aBackupKeyReceipt struct {
	Receipt   string `json:"receipt"`
	Signature string `json:"signature"`
}

// The codes a statement is refused with. A device tells by them that this
// Identity Agent has the route (theBackupKeyWasRefused).
const (
	backupKeyRefusedMalformed    = "not_a_backup_key_statement"
	backupKeyRefusedAskNotOpen   = "ask_not_open"
	backupKeyRefusedAskAnswered  = "ask_already_answered"
	backupKeyRefusedOtherOrg     = "other_organisation"
	backupKeyRefusedLogDiffers   = "key_log_differs"
	backupKeyRefusedNotAnOwner   = "not_an_owner"
	backupKeyRefusedBadSignature = "bad_signature"
	backupKeyRefusedKey          = "key_refused"
	backupKeyRefusedNotRecorded  = "not_recorded"
)

// aBackupKeyRefusal is why a statement was not taken.
type aBackupKeyRefusal struct {
	status    int
	code, why string
}

func (e *aBackupKeyRefusal) Error() string { return e.why }

func backupKeyRefused(status int, code, format string, args ...any) error {
	return &aBackupKeyRefusal{status: status, code: code, why: fmt.Sprintf(format, args...)}
}

// backupKeyAskWindow is how long an Ask of action 11 waits for an owner, and
// maxBackupKeyAsks how many this Identity Agent keeps.
const (
	backupKeyAskWindow = 10 * time.Minute
	maxBackupKeyAsks   = 32
)

// aBackupKeyAsk is one Ask of action 11.
type aBackupKeyAsk struct {
	token, digest string
	askBytes      []byte
	expires       time.Time
	// answered is the one statement this Ask took, with its owner and the
	// receipt given for it; empty while it waits.
	answered string
	owner    string
	receipt  aBackupKeyReceipt
}

// theBackupKeyAsks are the Asks of action 11 made since this process started.
// They are kept in memory on purpose: a statement that names an Ask from
// before a restart, or from the machine an archive came from, is not taken.
type theBackupKeyAsks struct {
	mu   sync.Mutex
	asks []*aBackupKeyAsk // oldest first
}

type backupKeyAsksKey struct{}

func (s *CoreServer) backupKeyAsks() *theBackupKeyAsks {
	v, _ := s.addonStates.m.LoadOrStore(backupKeyAsksKey{}, &theBackupKeyAsks{})
	return v.(*theBackupKeyAsks)
}

// find is the Ask that is says yes to, or nil.
func (q *theBackupKeyAsks) find(is func(*aBackupKeyAsk) bool) *aBackupKeyAsk {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.IndexFunc(q.asks, is); i >= 0 {
		found := *q.asks[i]
		return &found
	}
	return nil
}

// keep adds a, and forgets those that ended a window ago and, where there are
// too many, the oldest.
func (q *theBackupKeyAsks) keep(a *aBackupKeyAsk, now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.asks = append(slices.DeleteFunc(q.asks, func(a *aBackupKeyAsk) bool {
		return now.After(a.expires.Add(backupKeyAskWindow))
	}), a)
	if over := len(q.asks) - maxBackupKeyAsks; over > 0 {
		q.asks = slices.Delete(q.asks, 0, over)
	}
}

// took records the one answer the Ask digest took.
func (q *theBackupKeyAsks) took(digest, statement, owner string, receipt aBackupKeyReceipt) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, a := range q.asks {
		if a.digest == digest {
			a.answered, a.owner, a.receipt = statement, owner, receipt
		}
	}
}

// aBackupKeyAskPayload is an Ask of action 11 as it travels. Its exact bytes,
// signature included, are what the statement's ask is the digest of.
type aBackupKeyAskPayload struct {
	V            string `json:"v"`
	T            int    `json:"t"`
	Agent        string `json:"agent"`
	AgentOOBI    string `json:"agent_oobi"`
	SignerOOBI   string `json:"signer_oobi"`
	Nonce        string `json:"nonce"`
	Dt           string `json:"dt"`
	Expiry       string `json:"expiry"`
	SessionToken string `json:"session_token"`
	Sig          string `json:"sig,omitempty"`
}

// handleAskForABackupKey is POST /api/owner-backup-keys/asks: the owner, or a
// controller the owner authorised, has a code shown for an owner to scan. Any
// owner may answer it: the statement says which one did.
func (s *CoreServer) handleAskForABackupKey(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		denyAuthorization(w, "only the owner, or a controller the owner authorised, may have an owner asked for their backup key")
		return
	}
	agent := s.thisIdentityAgentsIdentifier()
	if agent == "" {
		jsonError(w, "this Identity Agent has no identity yet", http.StatusConflict)
		return
	}
	kel, _, err := s.theKeyLogKeptHere(agent)
	if err != nil {
		jsonError(w, "this Identity Agent's key log cannot be read: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if owners, err := drivers.OwnersWithKeys(kel); err != nil || len(owners) == 0 {
		jsonError(w, "this Identity Agent's key log names no owner with a key, so there is nobody to ask", http.StatusConflict)
		return
	}
	publicURL := s.whereAnOwnersDeviceAnswers(r)
	if publicURL == "" {
		jsonError(w, "this Identity Agent has no public address for the owner's device to answer at", http.StatusConflict)
		return
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		jsonError(w, "this Identity Agent cannot sign the request: "+err.Error(), statusForUnreadable(err, http.StatusServiceUnavailable))
		return
	}
	defer clear(seed)
	nonce, session := make([]byte, 32), make([]byte, 16)
	for _, b := range [][]byte{nonce, session} {
		if _, err := rand.Read(b); err != nil {
			jsonError(w, "no randomness", http.StatusInternalServerError)
			return
		}
	}
	now := time.Now().UTC()
	oobi := publicURL + "/public/oobi/" + agent
	a := &aBackupKeyAsk{token: hex.EncodeToString(session), expires: now.Add(backupKeyAskWindow)}
	unsigned, err := json.Marshal(aBackupKeyAskPayload{V: "ASK1", T: ActionGiveBackupKey, Agent: agent, AgentOOBI: oobi, SignerOOBI: oobi,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), Dt: now.Format(time.RFC3339),
		Expiry: a.expires.Format(time.RFC3339), SessionToken: a.token})
	if err == nil {
		a.askBytes, err = signAsk(unsigned, seed)
	}
	if err != nil {
		jsonError(w, "this Identity Agent cannot sign the request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	a.digest = askDigest(a.askBytes)
	s.backupKeyAsks().keep(a, now)
	jsonreply.Write(w, http.StatusCreated, map[string]string{"pointer": publicURL + "/i/" + a.token, "session": a.token,
		"expires": a.expires.Format(time.RFC3339), "state": "waiting"})
}

// handleBackupKeyAskStatus is GET /api/owner-backup-keys/asks/{session}: how
// an Ask stands (waiting, recorded or expired), and whose key it brought.
func (s *CoreServer) handleBackupKeyAskStatus(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		denyAuthorization(w, "only the owner, or a controller the owner authorised, may read how this stands")
		return
	}
	session := chi.URLParam(r, "session")
	a := s.backupKeyAsks().find(func(a *aBackupKeyAsk) bool { return a.token == session })
	if a == nil {
		jsonError(w, "no such request", http.StatusNotFound)
		return
	}
	out := map[string]string{"session": a.token, "expires": a.expires.UTC().Format(time.RFC3339), "state": "waiting"}
	switch {
	case a.answered != "":
		out["state"], out["owner_aid"] = "recorded", a.owner
	case time.Now().After(a.expires):
		out["state"] = "expired"
	}
	jsonreply.Write(w, http.StatusOK, out)
}

// backupKeyAskBytes is the Ask of action 11 served at /i/{token}.
func (s *CoreServer) backupKeyAskBytes(token string) ([]byte, bool) {
	if a := s.backupKeyAsks().find(func(a *aBackupKeyAsk) bool { return a.token == token }); a != nil {
		return a.askBytes, true
	}
	return nil, false
}

// handleBackupKeyGiven is POST /api/owner-backup-keys: an owner's device
// gives the key. Open to anybody, because the statement carries its own proof.
func (s *CoreServer) handleBackupKeyGiven(w http.ResponseWriter, r *http.Request) {
	raw, err := boundedread.All(r.Body, boundedread.Document)
	if err != nil {
		http.Error(w, "the statement is too large or unreadable", boundedread.Status(err))
		return
	}
	var in aBackupKeyGiven
	if err := json.Unmarshal(raw, &in); err != nil {
		jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": "send {statement, signature}", "code": backupKeyRefusedMalformed})
		return
	}
	receipt, err := s.takeAnOwnersBackupKey(in)
	var refused *aBackupKeyRefusal
	switch {
	case errors.As(err, &refused):
		jsonreply.Write(w, refused.status, map[string]string{"error": refused.why, "code": refused.code})
	case err != nil:
		log.Printf("[backup] an owner's backup key could not be recorded: %v", err)
		jsonreply.Write(w, http.StatusServiceUnavailable,
			map[string]string{"error": "the key could not be recorded; try again", "code": backupKeyRefusedNotRecorded})
	default:
		jsonreply.Write(w, http.StatusOK, receipt)
	}
}

// takeAnOwnersBackupKey checks the statement in, records the key it gives as
// its signer's, and answers the receipt. Everything about whether it may is
// decided here, in this order: the Ask, the organisation, the place in the key
// log, the signature, the key.
func (s *CoreServer) takeAnOwnersBackupKey(in aBackupKeyGiven) (aBackupKeyReceipt, error) {
	none := aBackupKeyReceipt{}
	st, err := readTheBackupKeyStatement(in.Statement)
	if err != nil {
		return none, backupKeyRefused(http.StatusBadRequest, backupKeyRefusedMalformed, "the statement is refused: %v", err)
	}
	// Before the lock an ownership ceremony takes: whoever has seen no Ask
	// holds nothing up.
	if err := s.theBackupKeyAskIsOpen(st.Ask); err != nil {
		return none, err
	}

	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	// The key log and the keys recorded are read once what the last ceremony
	// changed is recorded.
	c, err := s.loadCeremony()
	if err != nil {
		return none, fmt.Errorf("the last ownership ceremony cannot be read: %w", err)
	}
	if c == nil {
		c = &OwnerCeremony{}
	} else if err := s.finishWhatACeremonyLeft(c); err != nil {
		return none, err
	} else if c.Status == ceremonyApplied && c.Restore == nil && !c.backupsFollowed {
		// Its keys would be recorded over the one given here.
		return none, errors.New("the keys given at the last ownership ceremony could not be recorded")
	}
	agent := s.thisIdentityAgentsIdentifier()
	if agent == "" || st.Organisation != agent {
		return none, backupKeyRefused(http.StatusConflict, backupKeyRefusedOtherOrg, "the statement is for another Identity Agent than this one")
	}
	kel, newest, err := s.theKeyLogKeptHere(agent)
	if err != nil {
		return none, err
	}
	if st.PriorSAID != newest.SAID || st.PriorSN != newest.SN {
		return none, backupKeyRefused(http.StatusConflict, backupKeyRefusedLogDiffers,
			"this Identity Agent's newest key event is not the one the statement names; try again")
	}
	named, err := drivers.OwnersWithKeys(kel)
	if err != nil {
		return none, err
	}
	i := slices.IndexFunc(named, func(o drivers.NamedOwner) bool { return o.AID == st.OwnerAID })
	if i < 0 {
		return none, backupKeyRefused(http.StatusForbidden, backupKeyRefusedNotAnOwner, "the statement's owner identity is not an owner of this Identity Agent")
	}
	// The key at that owner's own place in the list, so no owner speaks for
	// another.
	pub, err := login.DecodeVerkey(named[i].Key)
	if err != nil {
		return none, fmt.Errorf("the key the log lists for %s cannot be read: %w", st.OwnerAID, err)
	}
	if ok, err := login.VerifyString(in.Statement, in.Signature, pub); err != nil || !ok {
		return none, backupKeyRefused(http.StatusForbidden, backupKeyRefusedBadSignature, "the statement is not signed with the key this Identity Agent's log lists for that owner")
	}

	recorded, err := s.theOwnersBackupKeys()
	if err != nil {
		return none, err
	}
	given := anOwnersBackupKey{OwnerAID: st.OwnerAID, PublicKeyB64: st.PublicKeyB64, OwnerBytesB64: st.OwnerBytesB64}
	// Asked again under the lock: one Ask takes one statement. The same one
	// sent again, by a device whose answer was lost, has the same receipt,
	// for as long as what the receipt says is still so.
	ask := s.backupKeyAsks().find(func(a *aBackupKeyAsk) bool { return a.digest == st.Ask })
	if ask == nil {
		return none, theBackupKeyAskIsNotOpen()
	}
	if ask.answered != "" {
		if ask.answered == in.Statement && slices.Contains(recorded, given) {
			return ask.receipt, nil
		}
		return none, backupKeyRefused(http.StatusConflict, backupKeyRefusedAskAnswered, "this code has already been used; scan a new one")
	}

	why, err := s.aBackupKeyIsAnothers(c, &given)
	if err != nil {
		return none, err
	}
	if why != "" {
		return none, backupKeyRefused(http.StatusConflict, backupKeyRefusedKey, "%s", why)
	}
	if len(recorded) == 1 && recorded[0].OwnerAID == given.OwnerAID && recorded[0].PublicKeyB64 != given.PublicKeyB64 {
		// One device makes one key for one owner identity. So a single key
		// taken to be this owner's because nothing says whose it is
		// (theOwnersBackupKeys) is somebody else's, and is not dropped.
		if recorded, err = s.theBackupKeysAsWritten(); err != nil {
			return none, err
		}
	}
	owners := make([]string, len(named))
	for i, o := range named {
		owners[i] = o.AID
	}
	keys := roomForEveryOwner(theKeysOfOwnersNow(withTheKeyOf(recorded, given), owners))
	if len(keys) > volume.MostOwnerKeys {
		return none, backupKeyRefused(http.StatusConflict, backupKeyRefusedKey, "this Identity Agent seals to at most %d owners' keys", volume.MostOwnerKeys)
	}
	// Signed before anything is written: an Identity Agent that cannot answer
	// changes nothing.
	receipt, err := s.signTheBackupKeyReceipt(agent, in.Statement)
	if err != nil {
		return none, err
	}
	// A ceremony this owner has already accepted holds the key they gave
	// then, and would put it back when its rotation is made.
	if at := slices.IndexFunc(c.backupKeys, func(k anOwnersBackupKey) bool { return k.OwnerAID == given.OwnerAID }); at >= 0 && c.backupKeys[at] != given {
		c.backupKeys[at] = given
		if err := s.saveCeremony(c); err != nil {
			return none, err
		}
	}
	if err := s.sealTheBackupsTo(keys, recorded); err != nil {
		return none, err
	}
	s.backupKeyAsks().took(st.Ask, in.Statement, st.OwnerAID, receipt)
	return receipt, nil
}

func theBackupKeyAskIsNotOpen() error {
	return backupKeyRefused(http.StatusGone, backupKeyRefusedAskNotOpen, "this code is no longer open; scan a new one")
}

// theBackupKeyAskIsOpen refuses where this process made no Ask of that digest,
// or it has expired.
func (s *CoreServer) theBackupKeyAskIsOpen(digest string) error {
	a := s.backupKeyAsks().find(func(a *aBackupKeyAsk) bool { return a.digest == digest })
	if a == nil || time.Now().After(a.expires) {
		return theBackupKeyAskIsNotOpen()
	}
	return nil
}

// signTheBackupKeyReceipt is the receipt for statement, signed with this
// Identity Agent's own key in force.
func (s *CoreServer) signTheBackupKeyReceipt(agent, statement string) (aBackupKeyReceipt, error) {
	seed, err := s.identitySigningSeed()
	if err != nil {
		return aBackupKeyReceipt{}, fmt.Errorf("this Identity Agent cannot sign a receipt: %w", err)
	}
	defer clear(seed)
	text, err := backupKeyReceiptText(agent, statement)
	if err != nil {
		return aBackupKeyReceipt{}, err
	}
	sig, err := login.SignString(string(text), seed)
	if err != nil {
		return aBackupKeyReceipt{}, err
	}
	return aBackupKeyReceipt{Receipt: string(text), Signature: sig}, nil
}

// withTheKeyOf is recorded with given in place of every key its owner gave
// before, and in place of the same key where whose it is was not known.
func withTheKeyOf(recorded []anOwnersBackupKey, given anOwnersBackupKey) []anOwnersBackupKey {
	theirs := func(k anOwnersBackupKey) bool {
		return k.OwnerAID == given.OwnerAID || k.PublicKeyB64 == given.PublicKeyB64
	}
	at := slices.IndexFunc(recorded, theirs)
	if at < 0 {
		return append(slices.Clone(recorded), given)
	}
	keys := slices.Clone(recorded)
	keys[at] = given
	return append(keys[:at+1:at+1], slices.DeleteFunc(slices.Clone(keys[at+1:]), theirs)...)
}

// mountBackupKeyRoutes mounts the routes an owner gives their backup key by.
// The one the owner's device posts to is open, and checks what it is sent.
func (s *CoreServer) mountBackupKeyRoutes(r chi.Router) {
	r.Post("/api/owner-backup-keys/asks", s.handleAskForABackupKey)
	r.Get("/api/owner-backup-keys/asks/{session}", s.handleBackupKeyAskStatus)
	r.Post("/api/owner-backup-keys", s.handleBackupKeyGiven)
}
