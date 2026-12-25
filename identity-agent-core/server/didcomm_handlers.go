package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/didcomm"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"

	"github.com/go-chi/chi/v5"
)

// DIDComm wiring — the encrypted, mutually-authenticated IA-to-IA transport.
//
// This IA holds a hybrid DIDComm keyset per local AID (didcomm_keys.json), a registry
// of peer DIDs + endpoints it has exchanged with (didcomm_peers.json), and keeps
// received messages as notifications in its store. Establishing a relationship = both sides
// register each other's DID. Then either can authcrypt to the other's pairwise AID.
//
// Public surface: POST /didcomm (inbound envelopes) and GET /api/didcomm/did (this
// IA's public keys for an AID). Owner surface: register peers, send, read the inbox.
// Private keys live in a 0600 file in the data dir (vault-encryption is a follow-up).

var didcommMu sync.Mutex

type peerRecord struct {
	AID      string      `json:"aid"`
	DID      didcomm.DID `json:"did"`
	Endpoint string      `json:"endpoint"` // e.g. https://host/didcomm
	AddedAt  time.Time   `json:"added_at"`
	// AddedByOwner is that the owner gave these keys at this computer (POST
	// /api/didcomm/peers), which is agreeing to hear from a peer that is no
	// contact. An owner elsewhere gives only their own, and is heard for as long
	// as they are an owner.
	AddedByOwner bool `json:"added_by_owner,omitempty"`
	// Removed is that the owner removed this contact, and that these keys stay
	// only because it is, or may be, one of our own (forgetPeer).
	Removed bool `json:"removed,omitempty"`
}

type inboxEntry struct {
	ReceivedAt string          `json:"received_at"`
	FromAID    string          `json:"from_aid"`
	ToAID      string          `json:"to_aid"`
	Type       string          `json:"type"`
	MessageID  string          `json:"message_id"`
	Body       json.RawMessage `json:"body"`
	Mode       string          `json:"mode"`
	Verified   bool            `json:"verified"` // hybrid signature + both KA halves passed
}

// mountDIDCommRoutes serves the owner's side of DIDComm under /api: this
// Identity Agent's DID, its peers, sending, and the inbox.
func (s *CoreServer) mountDIDCommRoutes(r chi.Router) {
	r.Get("/didcomm/did", s.handleGetDIDCommDID)
	r.Post("/didcomm/peers", s.handleRegisterDIDCommPeer)
	r.Get("/didcomm/peers", s.handleListDIDCommPeers)
	r.Post("/didcomm/send", s.handleSendDIDCommMessage)
	r.Get("/didcomm/inbox", s.handleGetDIDCommInbox)
}

func (s *CoreServer) didcommKeysPath() string  { return filepath.Join(s.DataDir, "didcomm_keys.json") }
func (s *CoreServer) didcommPeersPath() string { return filepath.Join(s.DataDir, "didcomm_peers.json") }

// loadDIDCommKeys reads every DIDComm keyset this Identity Agent holds.
//
// A missing file means no keys have been made yet, and is an empty set. A file
// that is there and cannot be read or parsed is an error wrapping
// coretypes.ErrKeysUnavailable, and never an empty set: every caller here that
// finds no keyset for an identifier makes one and saves the whole set, so a
// damaged file read as empty was replaced with fresh keys, and every contact
// and AI agent that knew the old ones could no longer reach this identity,
// with nothing to say why. The file is left exactly as it is, so it can be
// restored.
func (s *CoreServer) loadDIDCommKeys() (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	found, err := readKeptRecord(s.didcommKeysPath(), "the messaging key file", didcommKeysMeanwhile,
		coretypes.ErrKeysUnavailable, &m)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]json.RawMessage{}, nil
	}
	if m == nil {
		// "null" is never written here: an empty set is written as {}.
		return nil, fmt.Errorf("%w: the messaging key file holds no key set; restore it from a backup",
			coretypes.ErrKeysUnavailable)
	}
	return m, nil
}

// didcommKeysMeanwhile is what cannot work while the messaging key file
// cannot be read.
const didcommKeysMeanwhile = "this Identity Agent cannot send, receive or open private messages, " +
	"and making new keys instead would cut it off from every contact and AI agent that knows the old ones"

func (s *CoreServer) saveDIDCommKeys(m map[string]json.RawMessage) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.didcommKeysPath(), b, 0600)
}

// keySetFor returns the DIDComm keyset for aid, minting + persisting one on first use.
func (s *CoreServer) keySetFor(aid string) (*didcomm.KeySet, error) {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	keys, err := s.loadDIDCommKeys()
	if err != nil {
		return nil, err
	}
	if blob, ok := keys[aid]; ok {
		return didcomm.UnmarshalKeySet(blob)
	}
	ks, err := didcomm.GenerateKeySet(aid)
	if err != nil {
		return nil, err
	}
	blob, err := ks.Marshal()
	if err != nil {
		return nil, err
	}
	keys[aid] = blob
	if err := s.saveDIDCommKeys(keys); err != nil {
		return nil, err
	}
	return ks, nil
}

// storeKeySetFor files an already-minted keyset under aid.
//
// Separate from keySetFor because the order is reversed at inception: the keys
// have to exist before the identifier does, since the identifier is derived
// from an event that commits to them. Refuses to overwrite, because the only
// way to reach that case is a second identity claiming an identifier that
// already has keys, and silently replacing them would strand every message
// anyone had already encrypted to the first set.
func (s *CoreServer) storeKeySetFor(aid string, ks *didcomm.KeySet) error {
	if aid == "" {
		return fmt.Errorf("a keyset must be filed under an identifier")
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	keys, err := s.loadDIDCommKeys()
	if err != nil {
		return err
	}
	if _, exists := keys[aid]; exists {
		return fmt.Errorf("%s already has messaging keys, which will not be replaced", aid)
	}
	ks.AID = aid
	blob, err := ks.Marshal()
	if err != nil {
		return err
	}
	keys[aid] = blob
	return s.saveDIDCommKeys(keys)
}

// hasKeySet reports whether a keyset already exists for aid (no minting). The
// error is the key file being unreadable, and then nothing is known either way.
// previousKeySetLabel is where an identity's messaging keyset is kept once a
// later one replaces it (ADR-061 section 8): until counterparties have read
// the replacement, they still encrypt to the earlier keys, and messages they
// send are opened with it, for [previousKeySetGrace].
func previousKeySetLabel(aid string) string { return "previous-messaging:" + aid }

// previousKeySetSinceLabel records when aid's previous keyset was replaced.
func previousKeySetSinceLabel(aid string) string { return "previous-messaging-since:" + aid }

// pendingReplacementLabel holds the one replacement keyset an identity may
// have handed over and not yet anchored: a later hand-over takes its place,
// so an abandoned replacement leaves no key material behind it.
func pendingReplacementLabel(aid string) string { return "replacement-messaging:" + aid }

// previousKeySetGrace is how long a replaced keyset still opens messages:
// long enough for counterparties to read the replacement from the
// identity's witnessed log, and no longer, since after a move to a new phrase
// the earlier keys are ones the old phrase's holder can derive.
const previousKeySetGrace = 30 * 24 * time.Hour

// isInternalKeySetLabel reports whether kid names a keyset this Identity
// Agent keeps aside rather than an identity: never a message's recipient.
func isInternalKeySetLabel(kid string) bool {
	for _, p := range []string{"pending-messaging:", "previous-messaging:",
		"previous-messaging-since:", "replacement-messaging:"} {
		if strings.HasPrefix(kid, p) {
			return true
		}
	}
	return false
}

// hasRecipientKeySet reports whether a message may be addressed to kid here:
// an identity whose keyset this Identity Agent holds.
func (s *CoreServer) hasRecipientKeySet(kid string) (bool, error) {
	if isInternalKeySetLabel(kid) {
		return false, nil
	}
	return s.hasKeySet(kid)
}

// putKeySet files ks under label, in place of whatever was there.
func (s *CoreServer) putKeySet(label string, ks *didcomm.KeySet) error {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	keys, err := s.loadDIDCommKeys()
	if err != nil {
		return err
	}
	blob, err := ks.Marshal()
	if err != nil {
		return err
	}
	keys[label] = blob
	return s.saveDIDCommKeys(keys)
}

// openWithRecipientKeys opens a message to kid with current, and where that
// fails, with the keyset a replacement took out of use, while it is kept.
func (s *CoreServer) openWithRecipientKeys(kid string, current *didcomm.KeySet,
	open func(*didcomm.KeySet) error) error {
	err := open(current)
	if err == nil {
		return nil
	}
	if prev := s.previousKeySetFor(kid); prev != nil {
		if open(prev) == nil {
			return nil
		}
	}
	return err
}

// replaceKeySetFor files ks as aid's messaging keyset, keeping the one it
// replaces as aid's previous keyset.
func (s *CoreServer) replaceKeySetFor(aid string, ks *didcomm.KeySet) error {
	if aid == "" {
		return fmt.Errorf("a keyset must be filed under an identifier")
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	keys, err := s.loadDIDCommKeys()
	if err != nil {
		return err
	}
	if old, ok := keys[aid]; ok {
		keys[previousKeySetLabel(aid)] = old
		since, _ := json.Marshal(time.Now().UTC().Format(time.RFC3339))
		keys[previousKeySetSinceLabel(aid)] = since
	}
	ks.AID = aid
	blob, err := ks.Marshal()
	if err != nil {
		return err
	}
	keys[aid] = blob
	return s.saveDIDCommKeys(keys)
}

// previousKeySetFor is the messaging keyset a later one replaced for aid, or
// nil where none was replaced or its grace has passed, when it is forgotten.
func (s *CoreServer) previousKeySetFor(aid string) *didcomm.KeySet {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	if names, err := s.keySetNames(); err != nil || !names[previousKeySetLabel(aid)] {
		return nil
	}
	keys, err := s.loadDIDCommKeys()
	if err != nil {
		return nil
	}
	blob, ok := keys[previousKeySetLabel(aid)]
	if !ok {
		return nil
	}
	var since string
	_ = json.Unmarshal(keys[previousKeySetSinceLabel(aid)], &since)
	if t, err := time.Parse(time.RFC3339, since); err != nil || time.Since(t) > previousKeySetGrace {
		delete(keys, previousKeySetLabel(aid))
		delete(keys, previousKeySetSinceLabel(aid))
		_ = s.saveDIDCommKeys(keys)
		return nil
	}
	ks, err := didcomm.UnmarshalKeySet(blob)
	if err != nil {
		return nil
	}
	return ks
}

func (s *CoreServer) hasKeySet(aid string) (bool, error) {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	names, err := s.keySetNames()
	if err != nil {
		return false, err
	}
	return names[aid], nil
}

// loadPeers reads the peers this Identity Agent has exchanged keys with. A
// missing file is no peers; a file that is there and cannot be read is an
// error, and nothing may be saved over it (readKeptRecord). Callers hold
// didcommMu. A caller that changes the list and saves it reads it here; one that
// only looks asks peersNow.
func (s *CoreServer) loadPeers() (map[string]peerRecord, error) {
	var m map[string]peerRecord
	found, err := readKeptRecord(s.didcommPeersPath(), "the DIDComm peers file",
		"this Identity Agent cannot reach or hear from the peers it holds keys for", errRecordUnreadable, &m)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]peerRecord{}, nil
	}
	if m == nil {
		return nil, fmt.Errorf("%w: the DIDComm peers file holds no peers list; restore it from a backup",
			errRecordUnreadable)
	}
	return m, nil
}

// peerFor is the peer recorded under aid, and whether there is one.
func (s *CoreServer) peerFor(aid string) (peerRecord, bool, error) {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers, err := s.peersNow()
	if err != nil {
		return peerRecord{}, false, err
	}
	p, ok := peers[aid]
	return p, ok, nil
}

func (s *CoreServer) savePeers(m map[string]peerRecord) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.didcommPeersPath(), b, 0600)
}

// --- replay: in-process seen-ID cache (id -> expiry) ---

// maxEnvelopeLifetime bounds how far ahead a sender may declare its envelope
// valid.
//
// Freshness was entirely the sender's to decide: the receiver parsed
// expires_time and checked only that it had not passed. A peer could declare an
// envelope valid until 2099, and two things followed. Its id had to be
// remembered until then, so the replay cache could be filled with entries that
// never evict; and because that cache is per-process, the envelope became
// replayable in full after any restart, for as long as the sender chose.
//
// An hour is far more than the ten minutes our own sender uses, so it constrains
// nobody honest.
const maxEnvelopeLifetime = time.Hour

// maxSeenEntries caps the replay cache, and maxSeenFromOne what one sender may
// have in it, so that one cannot fill it for the others.
//
// The sweep below walks every entry on every call, so an unbounded map is not
// merely memory: cost per message grows with the number of entries a peer has
// planted, and the agent degrades in a way that does not recover until it
// restarts — which is also the event that empties the cache and makes
// everything in it replayable again.
const (
	maxSeenEntries = 50000
	maxSeenFromOne = maxSeenEntries / 5
)

// seenMessages is one server's replay cache: the messages it has taken, until
// each lapses. It belongs to the CoreServer, so two servers (or two tests)
// never share what has been seen. The zero value is ready to use.
type seenMessages struct {
	mu sync.Mutex
	m  map[seenKey]seenEntry
}

// seenKey is a digest of a message's sender and id: one size whatever the id
// is, and one sender's ids are never another's.
type seenKey [sha256.Size]byte

type seenEntry struct {
	from  string
	until time.Time
}

// take remembers message id of from until it lapses, or says why it is not
// taken: it was taken before, or from has as many remembered as one sender may.
func (c *seenMessages) take(from, id string, until time.Time) *messageRefusal {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[seenKey]seenEntry{}
	}
	now, theirs := time.Now(), 0
	for k, e := range c.m {
		if now.After(e.until) {
			delete(c.m, k)
		} else if e.from == from {
			theirs++
		}
	}
	key := seenKey(sha256.Sum256([]byte(from + "\x00" + id)))
	if _, ok := c.m[key]; ok {
		return &messageRefusal{http.StatusConflict, "replay_detected", "this request has already been carried out"}
	}
	// Refused rather than taken unremembered, so that a message of theirs is
	// taken once.
	if theirs >= maxSeenFromOne {
		return &messageRefusal{http.StatusTooManyRequests, "too_many_messages",
			"too many requests from this sender; try again shortly"}
	}
	// Full after the sweep means live entries alone have filled it. Refusing to
	// record is the safe direction: the message is still delivered, and the
	// worst case is that a duplicate of it is accepted later. Evicting a live
	// entry instead would make a chosen message replayable on demand, which is
	// the attack this cache exists to stop.
	if len(c.m) < maxSeenEntries {
		c.m[key] = seenEntry{from: from, until: until}
	}
	return nil
}

// ensureLocalPeer registers one of this IA's own provisioned agents as a DIDComm peer
// (minting its keyset + pointing at the loopback /didcomm), so intra-org agent-to-agent
// messaging needs no manual peer exchange. Errors if aid is not a local ai_agent.
func (s *CoreServer) ensureLocalPeer(aid string) (peerRecord, error) {
	ref, err := s.lookupAgentAssetByAID(aid)
	if err != nil {
		return peerRecord{}, fmt.Errorf("cannot tell whether %s is a local agent: %w", aid, err)
	}
	if ref == nil {
		return peerRecord{}, fmt.Errorf("%s is not a local provisioned agent", aid)
	}
	ks, err := s.keySetFor(aid)
	if err != nil {
		return peerRecord{}, err
	}
	did, err := ks.DID()
	if err != nil {
		return peerRecord{}, err
	}
	rec := peerRecord{
		AID: aid, DID: *did,
		Endpoint: canonicalPeerEndpoint(fmt.Sprintf("http://127.0.0.1:%d", s.Port)),
		AddedAt:  time.Now().UTC(),
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers, err := s.loadPeers()
	if err != nil {
		return peerRecord{}, err
	}
	peers[aid] = rec
	return rec, s.savePeers(peers)
}

// handleListDIDCommPeers lists the registered DIDComm peers (the owner and its controllers).
func (s *CoreServer) handleListDIDCommPeers(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		jsonError(w, "peers are owner only", http.StatusForbidden)
		return
	}
	didcommMu.Lock()
	m, err := s.peersNow()
	didcommMu.Unlock()
	if err != nil {
		jsonError(w, "this Identity Agent cannot read its peers right now", http.StatusServiceUnavailable)
		return
	}
	out := make([]map[string]any, 0, len(m))
	for _, p := range m {
		out = append(out, map[string]any{"aid": p.AID, "endpoint": p.Endpoint, "added_at": p.AddedAt})
	}
	jsonResponse(w, map[string]any{"peers": out})
}

// handleGetDIDCommDID returns this IA's public DID for an AID. Public (public keys);
// mints the keyset lazily when the local owner asks (so the owner can hand the DID to a
// peer), but never mints for an anonymous caller.
func (s *CoreServer) handleGetDIDCommDID(w http.ResponseWriter, r *http.Request) {
	aid := r.URL.Query().Get("aid")
	if aid == "" {
		jsonError(w, "aid is required", http.StatusBadRequest)
		return
	}
	has, err := s.hasKeySet(aid)
	if err != nil {
		// Not err itself: this is answered to anybody, and the error names
		// where this Identity Agent keeps its data.
		jsonError(w, "this Identity Agent cannot read its messaging keys right now", http.StatusServiceUnavailable)
		return
	}
	if !has && !s.isOwner(r) {
		// A stranger cannot make this agent generate keys for an arbitrary
		// identifier — that is unbounded work on demand. But refusing outright
		// broke the case this endpoint exists for: an agent that has never sent
		// a DIDComm message has no keyset, so nobody could ever encrypt the
		// FIRST message to it. Every newly created agent is in that state, and
		// the first message is exactly the one that has to get through.
		//
		// So one exception, bounded to one keyset: our OWN identity. It is going
		// to exist the moment we send anything, there is exactly one of it, and
		// generating it cannot be repeated for a second identifier.
		if identity, err := s.DataStore.GetIdentity(); err != nil || identity == nil || identity.AID != aid {
			jsonError(w, "no didcomm identity for that aid", http.StatusNotFound)
			return
		}
	}
	ks, err := s.keySetFor(aid)
	if err != nil {
		// Answered to anybody: the detail goes to the log, not the reply.
		log.Printf("[didcomm] the keys of %s could not be had: %v", aid, err)
		jsonError(w, "this Identity Agent cannot give its messaging keys right now",
			statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	did, err := ks.DID()
	if err != nil {
		jsonError(w, "did error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	s.vouchForKeys(did)
	jsonResponse(w, did)
}

// vouchForKeys signs did with this identity's own signing key, so the keys are
// tied to the identifier by its key log rather than by the connection they
// arrived over. Where this agent does not hold that key (it lives on another
// device) did is left unsigned, and the receiving side decides what an
// unvouched-for set is worth. Refusing would take an agent off the air for a
// reason its counterparties cannot see.
func (s *CoreServer) vouchForKeys(did *didcomm.DID) {
	seed, serr := s.identitySigningSeed()
	if serr != nil {
		return
	}
	if sig, kerr := login.SignString(string(did.SigningInput()), seed); kerr == nil {
		did.KelSig = sig
	} else {
		log.Printf("[didcomm] could not vouch for this agent's keys: %v", kerr)
	}
}

// handleRegisterDIDCommPeer records a peer's DID + endpoint (owner only) — the
// relationship-establishment step. After both sides register each other, authcrypt
// works in both directions.
func (s *CoreServer) handleRegisterDIDCommPeer(w http.ResponseWriter, r *http.Request) {
	// An owner's signature is spent at the gate, so it is not asked for again.
	from, elsewhere := s.theOwnerElsewhereThatAsks(r)
	if !elsewhere && !s.isOwner(r) {
		jsonError(w, "peer registration is owner only", http.StatusForbidden)
		return
	}
	var req struct {
		DID      didcomm.DID `json:"did"`
		Endpoint string      `json:"endpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.DID.AID == "" {
		jsonError(w, "did (with aid) is required", http.StatusBadRequest)
		return
	}
	// A sealed request is believed to be from whoever these records name, so
	// an owner asking from elsewhere gives only their own keys.
	if elsewhere && req.DID.AID != from {
		jsonError(w, "an owner may give only their own messaging keys", http.StatusForbidden)
		return
	}
	didcommMu.Lock()
	peers, err := s.loadPeers()
	if err == nil {
		// An owner asking from elsewhere gives an address only where none is
		// known: what made them ask may be somebody on the way.
		if known := peers[req.DID.AID].Endpoint; known != "" && (elsewhere || req.Endpoint == "") {
			req.Endpoint = known
		}
		peers[req.DID.AID] = peerRecord{AID: req.DID.AID, DID: req.DID, Endpoint: canonicalPeerEndpoint(req.Endpoint),
			AddedAt: time.Now().UTC(), AddedByOwner: !elsewhere || peers[req.DID.AID].AddedByOwner}
		err = s.savePeers(peers)
	}
	didcommMu.Unlock()
	if err != nil {
		jsonError(w, "failed to persist peer", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	jsonResponse(w, map[string]any{"registered": req.DID.AID, "endpoint": req.Endpoint})
}

// theOwnerElsewhereThatAsks is the owner identity a request the gate admitted
// as the owner's was proved to come from, where it did not come from this
// computer: the one whose key signed it, or whose keys sealed it. A request
// proved in any other way names nobody, so it matches no identifier.
func (s *CoreServer) theOwnerElsewhereThatAsks(r *http.Request) (string, bool) {
	how, _ := r.Context().Value(theGateAdmittedTheOwnerKey{}).(string)
	switch how {
	case "", ownerAtThisComputer:
		return "", false
	case ownerSealed:
		return r.Header.Get(headerSealedFrom), true
	case ownerSigned:
		// The signature was checked under the key of the owner named here.
		if aid := strings.TrimSpace(r.Header.Get(headerOwnerAID)); aid != "" {
			return aid, true
		}
		// None is named only where there is one owner.
		if owner, err := s.ownerAuthority(); err == nil && owner != nil {
			return owner.AID, true
		}
	}
	return "", true
}

// handleSendDIDCommMessage packs an authcrypt envelope from a local AID to a registered
// peer and delivers it over direct HTTPS to the peer's endpoint (the owner and its controllers).
func (s *CoreServer) handleSendDIDCommMessage(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		jsonError(w, "sending is owner only", http.StatusForbidden)
		return
	}
	var req struct {
		FromAID string          `json:"from_aid"`
		ToAID   string          `json:"to_aid"`
		Type    string          `json:"type"`
		Body    json.RawMessage `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.FromAID == "" || req.ToAID == "" {
		jsonError(w, "from_aid, to_aid, type are required", http.StatusBadRequest)
		return
	}
	if !didcomm.KnownType(req.Type) {
		jsonError(w, "unknown_message_type", http.StatusBadRequest)
		return
	}
	// These types are made only by their own code paths. A sealed request is
	// served by the agent it reaches as its sender's own request, so one built
	// here would be POST /api/sealed/send by another door — and that is
	// owner-only (controllerOwnerOnly).
	if hasItsOwnDoor(req.Type) {
		jsonError(w, req.Type+" is not sent from here", http.StatusBadRequest)
		return
	}
	if _, fromAController := TheControllerThatAsked(r); fromAController {
		if why := s.whyAControllerMayNotSendAs(req.FromAID); why != "" {
			denyAuthorizationBecause(w, reasonOwnerOnly, "this machine may act for you, but "+why)
			return
		}
	}
	msgID, status, err := s.SendDIDCommMessage(req.FromAID, req.ToAID, req.Type, req.Body)
	if err != nil {
		jsonError(w, err.Error(), statusForUnreadable(err, http.StatusBadGateway))
		return
	}
	jsonResponse(w, map[string]any{
		"delivered":   status == http.StatusAccepted || status == http.StatusOK,
		"message_id":  msgID,
		"peer_status": status,
	})
}

// whyAControllerMayNotSendAs says why a controller may not send a message as
// aid, or "" when it may. Speaking as the identity itself, or as an identity
// that owns a machine, is the owner speaking (ADR-050); a controller sends as
// the identities that act for the owner, such as its AI agents.
func (s *CoreServer) whyAControllerMayNotSendAs(aid string) string {
	if s.DataStore == nil {
		return "who this would be sent as cannot be checked"
	}
	if id, err := s.DataStore.GetIdentity(); err != nil {
		return "who this would be sent as cannot be checked"
	} else if id != nil && id.AID == aid {
		return "a message from the identity itself is the owner speaking, so it is sent from the device holding its key"
	}
	if _, owns, err := s.DataStore.MachineOwnerIdentity(aid); err != nil {
		return "who this would be sent as cannot be checked"
	} else if owns {
		return "a message from the identity that owns a machine is the owner speaking to it, so it is sent from the device holding the key"
	}
	return ""
}

// handleDIDCommInbound is the PUBLIC inbound endpoint (POST {PUBLIC_URL}/didcomm). It
// resolves the recipient keyset by kid, the sender DID by skid (must be a registered
// peer), unpacks + verifies, applies replay protection, and stores the message.
func (s *CoreServer) handleDIDCommInbound(w http.ResponseWriter, r *http.Request) {
	raw, err := boundedread.All(r.Body, boundedread.Document)
	if err != nil {
		jsonError(w, "read error", boundedread.Status(err))
		return
	}
	var env didcomm.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		jsonError(w, "bad envelope", http.StatusBadRequest)
		return
	}
	skid := env.Protected.Skid
	if skid == "" {
		jsonError(w, "missing skid (anoncrypt not supported in v0)", http.StatusBadRequest)
		return
	}
	// Resolve the sender DID from the peer registry. If the sender is one of THIS IA's
	// own provisioned agents (intra-org A2A), auto-resolve it — its DID is ours.
	peer, known, err := s.peerFor(skid)
	if err != nil {
		jsonError(w, "this Identity Agent cannot read its peers right now", http.StatusServiceUnavailable)
		return
	}
	// The owner's word for them is asked first. Where there is none they may
	// still be one of our own, which is asked once the envelope has opened.
	// So is a fault in reading the contacts, which keeps no owner out.
	agreed, unread := false, error(nil)
	cannotBeTold := func(err error) {
		log.Printf("[didcomm] whether %s may write here cannot be told: %v", skid, err)
		jsonError(w, "this Identity Agent cannot take messages right now", http.StatusServiceUnavailable)
	}
	if known {
		agreed, unread = s.agreedToHear(peer, skid)
	}
	if !known {
		// The peers file is the ONLY authority on this path, and registering a
		// peer is an owner action.
		//
		// This used to fall through to ensureLocalPeer, which registers one of
		// our own provisioned agents on demand. On the owner's send path that is
		// convenience; here it was a stranger's. Pairwise AIDs are published in
		// OOBI URLs, so anyone who read one could make an unauthenticated POST
		// mint a post-quantum keyset and write two files — before a single byte
		// was authenticated. The envelope would still fail to decrypt, so it was
		// never a way in; it was a way to make this agent do expensive work on
		// demand, and it contradicted the rule the neighbouring handler states
		// plainly: never mint for an anonymous caller.
		//
		// A local agent that needs to reach us is registered when the owner
		// first sends to it, which is the same ceremony as any other peer.
		//
		// One exception, and it is not a weakening: a sender the owner has
		// ALREADY ACCEPTED as a contact. The relationship exists and the address
		// is on file; only the messaging keyset was never fetched, which is why
		// a first message from somebody you know was refused. Resolving that
		// finishes a step the owner authorised rather than trusting the caller.
		// A stranger still gets nothing, and nothing is fetched on their say-so.
		resolved, rerr := s.resolveKnownContactAsPeer(skid)
		if rerr != nil {
			log.Printf("[identity-agent-core] could not reach an accepted contact's agent: %v", rerr)
		}
		if !resolved {
			// A stranger who brought their own proof.
			//
			// Not a weakening of the rule above: nothing is fetched, nothing is
			// minted, and nothing is stored. The sender presents its key
			// history, this agent checks that the history digests to the
			// identifier being claimed and takes the messaging keys out of it,
			// and the ONLY thing that can then happen is a request appearing in
			// front of the owner. Proving your name is not being agreed to.
			if handled := s.tryFirstContact(w, r, skid, &env); handled {
				return
			}
			jsonError(w, "sender is not a registered peer", http.StatusForbidden)
			return
		}
		peer, known, err = s.peerFor(skid)
		if err != nil {
			jsonError(w, "this Identity Agent cannot read its peers right now", http.StatusServiceUnavailable)
			return
		}
		if !known {
			jsonError(w, "sender is not a registered peer", http.StatusForbidden)
			return
		}
		agreed = true // an accepted contact
	}
	// Resolve the recipient keyset from kid.
	if len(env.Recipients) == 0 {
		jsonError(w, "no recipient", http.StatusBadRequest)
		return
	}
	kid := env.Recipients[0].Header.Kid
	has, err := s.hasRecipientKeySet(kid)
	if err != nil {
		jsonError(w, "recipient keys unavailable", http.StatusServiceUnavailable)
		return
	}
	if !has {
		jsonError(w, "unknown_recipient_aid", http.StatusNotFound)
		return
	}
	rcpt, err := s.keySetFor(kid)
	if err != nil {
		jsonError(w, "recipient keyset error", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	var jwm *didcomm.JWM
	var signed []byte
	err = s.openWithRecipientKeys(kid, rcpt, func(ks *didcomm.KeySet) (e error) {
		jwm, signed, e = didcomm.UnpackAuthcryptKeeping(ks, &peer.DID, &env)
		return e
	})
	if err != nil {
		if unread != nil {
			cannotBeTold(unread)
			return
		}
		// Not opened with the keys held: somebody the owner has not agreed to
		// hear may still ask to connect with proof of their own, as a stranger.
		if !agreed && s.tryFirstContact(w, r, skid, &env) {
			return
		}
		jsonError(w, err.Error(), http.StatusUnauthorized) // signature_invalid / key_agreement_failed / body_hash_mismatch
		return
	}
	if !agreed {
		heard, err := s.hearsOnceProven(peer, skid)
		if err != nil {
			cannotBeTold(err)
			return
		}
		if !heard {
			if !s.tryFirstContact(w, r, skid, &env) {
				jsonError(w, "sender is not a registered peer", http.StatusForbidden)
			}
			return
		}
	}
	// Replay + freshness (R-1, R-2 / E-6, E-7).
	// From here the sender is proven, so a refusal is worth recording: it is
	// something a known party sent. Failures before this point are not, or
	// anyone could fill the log by posting garbage. Each message's refusal is
	// recorded once: a captured envelope replayed over and over is one fact,
	// and recording every copy would let whoever holds it fill the log.
	// Recorded within each sender's quota (s.refusals.toRecord), apart from the
	// replay cache.
	refuse := func(no *messageRefusal) {
		why, id := no.code, jwm.ID
		if !usableMessageID(id) {
			id = "" // never kept, here either
		}
		record, suppressedUntil := s.refusals.toRecord(skid, id, time.Now())
		switch {
		case record:
			s.recordTraffic(skid, id, "", "didcomm.message.received", "denied", jwm.Type+" to "+kid+": "+why, nil)
		case !suppressedUntil.IsZero():
			s.recordTraffic(skid, "", "", "didcomm.refusals.suppressed", "denied",
				fmt.Sprintf("%s has had %d messages refused within %s; its further refusals are not recorded until %s",
					skid, refusalQuota, refusalWindow, suppressedUntil.UTC().Format(time.RFC3339)), nil)
		}
		jsonError(w, why, no.status)
	}
	until, no := whyNotTaken(jwm, takenAtTheInbox, skid, kid)
	if no == nil {
		no = s.seen.take(skid, jwm.ID, until)
	}
	if no != nil {
		refuse(no)
		return
	}
	// Store the received message.
	//
	// One table, not two. This used to append to didcomm_inbox.json, a flat file
	// with the same fields as a notification — from, to, type, body, verified —
	// but no id, no read state and no pruning. Both were inboxes; keeping them
	// separate meant the next person had to learn which held what.
	//
	// skid and kid are the AUTHENTICATED header values, not anything read out of
	// the message. A sender that could name itself could name somebody else.
	//
	// A message between AI agents that two Identity Agents hold is the
	// exception: its words are kept by whatever keeps those AI agents'
	// conversations, under the owner's rule for that contact, and nowhere else
	// (ADR-068, ADR-085). Copying it here would keep a second plaintext of an ask the rule refused, for every
	// controller to read, with no limit on how many a contact could send.
	if jwm.Type == didcomm.TypeAgentPeerMessage {
		s.recordTraffic(skid, jwm.ID, "", "didcomm.message.received", "ok", jwm.Type+" to "+kid, nil)
		s.routeInboundDIDComm(kid, skid, jwm)
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]any{"status": "accepted", "message_id": jwm.ID, "type": jwm.Type})
		return
	}
	proof := s.proofOfReceipt(skid, &peer.DID, signed)
	s.storeInboundAsNotification(skid, kid, jwm, true, proof)
	// The log row commits to the proof just kept, so it cannot be swapped later.
	var about []byte
	if proof != nil {
		about = receiptBinding(jwm.ID, *proof)
	}
	s.recordTraffic(skid, jwm.ID, s.trafficConversation(skid, jwm.Body), "didcomm.message.received", "ok",
		jwm.Type+" to "+kid, about)
	// The handler layer routes on type; the AI-agent handler picks up agent-* messages.
	s.routeInboundDIDComm(kid, skid, jwm)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{"status": "accepted", "message_id": jwm.ID, "type": jwm.Type})
}

// handleGetDIDCommInbox returns received messages (the owner and its controllers).
func (s *CoreServer) handleGetDIDCommInbox(w http.ResponseWriter, r *http.Request) {
	// The owner, or a machine the owner authorised, which signed this request with
	// the key it was granted and reads the inbox on the owner's behalf.
	if !s.isOwnerOrItsController(r) {
		jsonError(w, "inbox is owner only", http.StatusForbidden)
		return
	}
	// Reads the notification table now, and renders the same shape it always
	// did. The messages this returns are the same messages; only where they are
	// kept has changed, and a client that has not been updated should not have
	// to care.
	stored, err := s.DataStore.GetNotifications("", 0)
	if err != nil {
		jsonError(w, "failed to read inbox", http.StatusInternalServerError)
		return
	}
	list := []inboxEntry{}
	for _, n := range stored {
		list = append(list, inboxEntry{
			ReceivedAt: n.ReceivedAt,
			FromAID:    n.FromAID,
			ToAID:      n.ToAID,
			Type:       n.Kind,
			MessageID:  n.ID,
			Body:       json.RawMessage(n.Payload),
			Mode:       "authcrypt",
			Verified:   n.Verified,
		})
	}
	// Already newest first from the store.
	jsonResponse(w, map[string]any{"messages": list})
}

func newMessageID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "msg-" + hex.EncodeToString(b)
}

// InboundDIDCommHandler is invoked for each decrypted, verified inbound message (after
// it is stored in the inbox). An overlay registers one via OnInboundDIDComm to add
// behavior — e.g. answering an agent-message with the recipient agent's brain. The core
// itself only delivers + stores; it does not interpret message bodies.
type InboundDIDCommHandler func(toAID, fromAID, msgType string, body json.RawMessage, jwmID string)

// OnInboundDIDComm registers the overlay's inbound-message handler (server layer, at
// startup). Nil leaves delivery-only behavior.
func (s *CoreServer) OnInboundDIDComm(h InboundDIDCommHandler) { s.inboundDIDComm = h }

// routeInboundDIDComm hands a decrypted, verified message to the registered overlay
// handler (if any). The core stores every message in the inbox regardless; it does not
// interpret bodies or auto-respond — that is the overlay's job.
func (s *CoreServer) routeInboundDIDComm(toAID, fromAID string, jwm *didcomm.JWM) {
	// An action registered for this type performs it. The envelope has already
	// established who sent it, that it is fresh, and that it has not been seen
	// before, so what arrives here is authenticated in a way a plaintext POST to
	// a REST endpoint never was.
	if s.dispatchInbound(InboundMessage{
		ToAID: toAID, FromAID: fromAID, Type: jwm.Type, Body: jwm.Body, MessageID: jwm.ID,
	}) {
		return
	}

	// Nothing registered: the behaviour that existed before. An overlay may add
	// its own handling, and otherwise the message is already stored and this
	// says so.
	if s.inboundDIDComm != nil {
		s.inBackground(func(context.Context) { s.inboundDIDComm(toAID, fromAID, jwm.Type, jwm.Body, jwm.ID) })
		return
	}
	log.Printf("[didcomm] received %s %s for %s (stored in inbox)", jwm.Type, jwm.ID, toAID)
}
