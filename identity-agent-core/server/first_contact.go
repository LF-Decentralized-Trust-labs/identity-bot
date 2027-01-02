package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/witness"
	"log"
	"net/http"
	"sync"
	"time"

	"identity-agent-core/buildmode"
	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ratewindow"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// Meeting somebody who has never written to you before.
//
// An envelope from an unknown sender cannot be opened: opening it needs that
// sender's keys, and the only record of whose keys are whose is the peer list,
// which a stranger is by definition not in. So a first message was refused, and
// the only way two agents could ever meet was a separate plaintext endpoint
// where an introduction arrived unencrypted and was believed.
//
// The obvious repair is to look the stranger up — take an address from the
// message and fetch their keys. That hands an unauthenticated caller the power
// to make this agent fetch a URL of their choosing, which is a worse thing to
// own than the problem it solves.
//
// It is also unnecessary, because everything needed is self-certifying. An
// identifier IS the digest of its own inception event, and since that event now
// commits to the messaging keys, a sender can simply CARRY the proof: here is
// my key history, check that it digests to the identifier I am claiming, and
// take my keys out of it. Nothing is fetched, so there is nothing to point
// anywhere, and a forged history fails on arithmetic rather than on trust.
//
// What this establishes is identity, not welcome. A stranger who proves who
// they are gets a request placed in front of the owner and nothing else: no
// peer registered, no keys minted, no message stored, no reply. Proving your
// name has never been the same as being agreed to.

// firstContactMaxKEL bounds the key history a stranger may present.
//
// An inception carrying post-quantum keys is a few kilobytes; anything far
// larger is either not a key history or is an attempt to make this agent do
// expensive work. Bounded before it is parsed, not after.
const firstContactMaxKEL = 64 * 1024

// firstContactWindow and firstContactBurst bound how often strangers are
// entertained at all.
//
// Verifying a presented history costs real work — a driver call and signature
// checks — and it happens before anybody has been agreed to. Without a bound,
// the cheapest possible request buys the most expensive possible response.
const (
	firstContactWindow = time.Minute
	firstContactBurst  = 5
)

// What is kept of requests to connect until the owner answers them. The one
// that has waited longest makes room for a new one, and whoever sent it may ask
// again.
const (
	maxWaitingRequests   = 100
	maxRequestNameLen    = 200  // bytes; a longer name is cut
	maxRequestAddressLen = 2048 // bytes; a longer address is not kept
)

// introductionLimiter is one server's count of recent introductions. The zero
// value is ready to use.
type introductionLimiter struct {
	once sync.Once
	w    *ratewindow.Window
}

// allow reports whether another stranger may be verified now.
//
// Deliberately global rather than per-sender: a sender identity is free to
// invent, so counting per-sender would count nothing. The owner sees a queue of
// requests either way, and a queue is the point at which flooding becomes
// visible to a person.
func (l *introductionLimiter) allow(now time.Time) bool {
	l.once.Do(func() { l.w = ratewindow.New(firstContactBurst, firstContactWindow, 0, nil) })
	return l.w.AllowAt("", now)
}

// identifyStranger turns a presented key history into keys that provably belong
// to the identifier the sender claims.
//
// The claim is checked in this order deliberately: the history must be sound and
// signed before anything is read out of it, and the identifier it derives must
// be the one the envelope named before those keys are used to open anything.
func (s *CoreServer) identifyStranger(claimedAID string, kel []map[string]interface{}) (*didcomm.DID, string, error) {
	if s.KeriDriver == nil {
		return nil, "", fmt.Errorf("this agent cannot check a key history, so it cannot meet anybody new")
	}
	if len(kel) == 0 {
		return nil, "", fmt.Errorf("no key history was presented")
	}

	// key log not taken in: read to open the one envelope it came with; it is checked before it is kept (tryFirstContact).
	val, err := s.KeriDriver.ValidateKEL(claimedAID, kel)
	if err != nil {
		return nil, "", fmt.Errorf("the presented key history could not be checked: %w", err)
	}
	if !val.KelVerified {
		reason := "it does not check out"
		if len(val.ValidationErrors) > 0 {
			reason = val.ValidationErrors[0]
		}
		return nil, "", fmt.Errorf("the presented key history is not sound: %s", reason)
	}

	// The identifier has to be derived from the history presented, not merely
	// mentioned by it. ValidateKEL binds the two — an inception whose digest is
	// not the identifier is refused — so reaching here means the claim holds.
	//
	// And it is read from the bytes the verdict covered, not from event_json or
	// the parsed fields beside them: those are text the stranger wrote, and a
	// stranger can present somebody else's genuine bytes beside an event naming
	// their own keys.
	fromBytes, ok := drivers.RecordsFromVerifiedBytes(kel)
	if !ok {
		return nil, "", fmt.Errorf("the presented key history does not carry the bytes it would be checked by")
	}
	icp, err := keySetEventOf(fromBytes)
	if err != nil {
		return nil, "", err
	}
	x, kem, err := iacrypto.AnchoredAgreementKeys(icp)
	if err != nil {
		return nil, "", fmt.Errorf("%s does not commit to any messaging keys, so there is nothing "+
			"here that ties it to the message it sent: %w", claimedAID, err)
	}
	ed, dsa, err := iacrypto.AnchoredSigningKeys(icp)
	if err != nil {
		return nil, "", fmt.Errorf("%s does not commit to the keys that sign for it: %w", claimedAID, err)
	}

	did, err := didcomm.DIDFromRawKeys(claimedAID, ed, dsa, x, kem)
	// The key it signs with now, which is what a signature from it is checked
	// against later.
	return did, val.CurrentPublicKey, err
}

// tryFirstContact handles an envelope from a sender this agent does not know.
//
// Returns true when it has answered the request. The result is never delivery:
// at most, a request appears in the owner's list. Nothing here registers a peer,
// mints a keyset, stores a message, or replies to the sender with anything they
// could learn from.
func (s *CoreServer) tryFirstContact(w http.ResponseWriter, r *http.Request,
	claimedAID string, env *didcomm.Envelope) bool {

	if len(env.SenderKEL) == 0 {
		// Nothing presented, so there is nothing to check. Left to the caller's
		// existing refusal, which says the sender is not a peer.
		return false
	}
	// Bounded before it is parsed. The envelope as a whole is already capped,
	// but a key history is the expensive part to check and deserves its own
	// limit rather than inheriting one meant for a message.
	if raw, merr := json.Marshal(env.SenderKEL); merr != nil || len(raw) > firstContactMaxKEL {
		jsonError(w, "the key history presented is too large to consider", http.StatusRequestEntityTooLarge)
		return true
	}
	if !s.introductions.allow(time.Now()) {
		jsonError(w, "too many introductions just now; try again shortly", http.StatusTooManyRequests)
		return true
	}

	did, _, err := s.identifyStranger(claimedAID, env.SenderKEL)
	if err != nil {
		log.Printf("[first-contact] refused an introduction from %s: %v", claimedAID, err)
		jsonError(w, "the key history presented does not establish who you are", http.StatusForbidden)
		return true
	}

	// Only now, with keys that provably belong to the identifier, is the
	// envelope opened — and only to learn whether this is a request to connect.
	if len(env.Recipients) == 0 {
		jsonError(w, "no recipient", http.StatusBadRequest)
		return true
	}
	kid := env.Recipients[0].Header.Kid
	has, err := s.hasRecipientKeySet(kid)
	if err != nil {
		jsonError(w, "recipient keys unavailable", http.StatusServiceUnavailable)
		return true
	}
	if !has {
		jsonError(w, "unknown_recipient_aid", http.StatusNotFound)
		return true
	}
	rcpt, err := s.keySetFor(kid)
	if err != nil {
		jsonError(w, "recipient keyset error", statusForUnreadable(err, http.StatusInternalServerError))
		return true
	}
	var jwm *didcomm.JWM
	err = s.openWithRecipientKeys(kid, rcpt, func(ks *didcomm.KeySet) (e error) {
		jwm, e = didcomm.UnpackAuthcrypt(ks, did, env)
		return e
	})
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnauthorized)
		return true
	}
	if jwm.Type != didcomm.TypeContactRequest {
		// A stranger may ask to connect. They may not deliver anything else,
		// however well they have proved who they are — being identifiable is not
		// being known, and this agent has agreed to nothing yet.
		jsonError(w, "a first message may only be a request to connect", http.StatusForbidden)
		return true
	}
	until, no := whyNotTaken(jwm, isAContactRequest, claimedAID, kid)
	if no == nil {
		no = s.seen.take(claimedAID, jwm.ID, until)
	}
	if no != nil {
		jsonError(w, no.code, no.status)
		return true
	}

	// A development-realm Identity Agent and a production-realm one must not form
	// a relationship across the two. On this transport the realm rides the
	// connect-request body — authenticated by the envelope that carried it, the
	// same self-reported tag the OOBI handshake uses — and an absent realm is read
	// as production, so a peer from before the tag is unaffected. Refused here,
	// before any key history is kept or any request reaches the owner's list.
	var connectBody struct {
		Realm string `json:"realm"`
	}
	_ = json.Unmarshal(jwm.Body, &connectBody)
	if peerRealmRefused(buildmode.Mode(), connectBody.Realm) {
		log.Printf("[first-contact] refused an introduction from %s: %s",
			claimedAID, crossRealmMessage(claimedAID, connectBody.Realm))
		jsonError(w, crossRealmMessage(claimedAID, connectBody.Realm), http.StatusConflict)
		return true
	}

	// Keep the history that was checked, so approving this request does not
	// have to go and ask for it again — and so the keys the owner ends up
	// agreeing to are the ones that were actually verified here, rather than
	// whatever a later fetch happens to return.
	//
	// It is asked about here (checkKeyLog), and not when it was read above: only
	// a stranger who has proved who they are and asks to connect makes this agent
	// ask its watchers anything.
	checked, err := s.checkKeyLog(r.Context(), shownKeyLog{
		AID: claimedAID, Records: env.SenderKEL, Source: watcher.SourceUnasked,
	})
	if err != nil {
		log.Printf("[first-contact] refused an introduction from %s: %v", claimedAID, err)
		jsonError(w, "the key history offered is not accepted here", http.StatusConflict)
		return true
	}
	if !checked.verified {
		log.Printf("[first-contact] refused an introduction from %s: %s", claimedAID, checked.whyNotVerified())
		jsonError(w, "the key history presented does not establish who you are", http.StatusForbidden)
		return true
	}
	if err := s.keepCheckedKeyLog(checked); err != nil {
		log.Printf("[first-contact] could not keep the key history for %s: %v", claimedAID, err)
		if errors.Is(err, store.ErrLogDoesNotExtend) {
			jsonError(w, "the key history offered does not carry on from the one already trusted for this identity", http.StatusConflict)
			return true
		}
	}

	if err := s.recordConnectionRequest(claimedAID, jwm); err != nil {
		log.Printf("[first-contact] could not record a request from %s: %v", claimedAID, err)
		jsonError(w, "could not record the request", http.StatusInternalServerError)
		return true
	}

	log.Printf("[first-contact] %s asked to connect; waiting for the owner", claimedAID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]any{"status": "pending_owner_approval"})
	return true
}

// recordConnectionRequest puts a proven stranger in front of the owner.
//
// Stored as a contact awaiting a decision, never as one that has been accepted:
// everything downstream keys off that status, and the whole point is that
// identifying yourself is not the same as being agreed to.
func (s *CoreServer) recordConnectionRequest(aid string, jwm *didcomm.JWM) error {
	if s.DataStore == nil {
		return fmt.Errorf("no store")
	}
	if existing, _ := s.DataStore.GetContact(aid); existing != nil {
		// Already known in some state. A repeat request must not quietly reset
		// a contact the owner has already judged — including one they rejected.
		// KeepRequestToConnect holds to this again when it writes.
		return nil
	}

	var body struct {
		Alias   string `json:"alias"`
		OobiURL string `json:"oobi_url"`
	}
	_ = json.Unmarshal(jwm.Body, &body)

	alias := cutBetweenCharacters(body.Alias, maxRequestNameLen)
	if alias == "" {
		alias = aid
		if len(alias) > 12 {
			alias = alias[:12]
		}
	}
	// The key the checked history ends on, so that something this contact
	// signs, such as a witness request, can be verified against the contact
	// record. Left empty only when no checked history was kept; a request
	// from such a contact is then refused as requester_key_unknown.
	publicKey := ""
	if kel, _ := s.DataStore.GetContactKEL(aid); kel != nil && kel.KelVerified {
		publicKey = kel.CurrentPublicKey
	}
	// A stranger's address is the stranger's say-so: it is kept only if it names
	// this stranger's own AID.
	//
	// A private address written out is kept, because a local or dev peer is
	// exactly that, but the contact is marked as inbound, so it is not called
	// until the owner accepts the contact (which confirms it). A name is
	// looked up now, and refused if it resolves inward: no owner would be
	// confirming that on purpose.
	oobi := body.OobiURL
	if len(oobi) > maxRequestAddressLen {
		oobi = ""
	} else if u, err := witness.OOBIFitsAID(oobi, aid); err != nil || witness.ResolvesInternal(u.Hostname()) && !witness.LiteralIsLocal(u.Hostname()) {
		oobi = ""
	}
	rec := store.ContactRecord{
		AID:           aid,
		Alias:         alias,
		OobiURL:       oobi,
		ContactSource: witness.ContactSourceInbound,
		PublicKey:     publicKey,
		Status:        store.WaitingForTheOwner,
		DiscoveredAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if kept, err := s.DataStore.KeepRequestToConnect(rec, maxWaitingRequests); err != nil || !kept {
		return err
	}
	s.EventHub.Broadcast(AgentEvent{
		Type:    "contact_request_received",
		Payload: map[string]interface{}{"aid": aid, "alias": alias},
	})
	return nil
}

// checkAWaitingContact checks the key log kept of a contact that waits for the
// owner's answer (checkKeyLog), and keeps the later one where a watcher shows
// one. It is nil for a contact that does not wait: the caller says so itself.
func (s *CoreServer) checkAWaitingContact(ctx context.Context, aid string) error {
	contact, err := s.DataStore.GetContact(aid)
	if err != nil || contact == nil || contact.Status != "pending_inbound" {
		return nil
	}
	held, err := s.DataStore.GetContactKEL(aid)
	if err != nil {
		return fmt.Errorf("the key history kept of %s could not be read: %w", aid, err)
	}
	shown := shownKeyLog{AID: aid, Source: watcher.SourceOOBI}
	if held != nil {
		shown.Records, shown.ServedKey = held.KEL, held.CurrentPublicKey
	}
	checked, err := s.checkKeyLog(ctx, shown)
	if err != nil {
		return err
	}
	if held != nil && checked.verified && !theSameLog(held.KEL, checked.records) {
		if err := s.keepCheckedKeyLog(checked); err != nil {
			return fmt.Errorf("the later key history of %s could not be kept: %w", aid, err)
		}
	}
	return nil
}

// ownKELForIntroduction returns this agent's key history, for presenting to
// somebody who has no record of us.
//
// Public information: a key history is what an OOBI serves to anyone who asks.
// Sending it saves the recipient a fetch and, more to the point, saves them
// having to decide whether to make one on a stranger's say-so.
func (s *CoreServer) ownKELForIntroduction(aid string) []map[string]interface{} {
	if s.DataStore == nil || aid == "" {
		return nil
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		return nil
	}
	out := make([]map[string]interface{}, 0, len(events))
	for _, e := range events {
		var ev map[string]interface{}
		if json.Unmarshal([]byte(e.EventJSON), &ev) != nil {
			return nil
		}
		// The canonical bytes travel with it where they were kept, since that
		// is what the far side checks the event's own digest against.
		rec := map[string]interface{}{
			"event_json":     e.EventJSON,
			"cesr_signature": e.CesrSignature,
			// Every signature, for an event several keys signed (an
			// organisation's rotation by its owners): one alone does not meet
			// its threshold.
			"cesr_signatures": e.ControllerSignatures(),
			"public_key":      e.PublicKey,
			"event_type":      e.EventType,
			"sequence_number": e.SequenceNumber,
		}
		if e.RawBytesB64 != "" {
			rec["raw_bytes_b64"] = e.RawBytesB64
		}
		out = append(out, rec)
	}
	return out
}

// registerPeerFromVerifiedHistory turns an approved introduction into a peer,
// using the key history that was checked when the request arrived.
//
// The alternative — fetching the keys again at approval — would mean the owner
// agrees to one thing and the agent records another, since nothing guarantees a
// second fetch returns what the first did. Here the keys the owner saw are the
// keys that get used.
//
// Does nothing when no verified history is on file, which is the case for a
// contact the owner added by address rather than one that introduced itself.
func (s *CoreServer) registerPeerFromVerifiedHistory(aid, oobiURL string) error {
	if s.DataStore == nil || aid == "" {
		return nil
	}
	rec, err := s.DataStore.GetContactKEL(aid)
	if err != nil || rec == nil || !rec.KelVerified || len(rec.KEL) == 0 {
		return nil
	}

	var kel []map[string]interface{}
	raw, merr := json.Marshal(rec.KEL)
	if merr != nil || json.Unmarshal(raw, &kel) != nil {
		return fmt.Errorf("the stored key history for %s cannot be read", aid)
	}

	icp, err := keySetEventOf(kel)
	if err != nil {
		return err
	}
	x, kem, err := iacrypto.AnchoredAgreementKeys(icp)
	if err != nil {
		return fmt.Errorf("%s does not commit to messaging keys: %w", aid, err)
	}
	ed, dsa, err := iacrypto.AnchoredSigningKeys(icp)
	if err != nil {
		return fmt.Errorf("%s does not commit to signing keys: %w", aid, err)
	}
	did, err := didcomm.DIDFromRawKeys(aid, ed, dsa, x, kem)
	if err != nil {
		return err
	}

	endpoint := ""
	if oobiURL != "" {
		if base, berr := agentBaseFromOOBI(oobiURL); berr == nil {
			endpoint = base + "/didcomm"
		}
	}
	if endpoint == "" {
		// Knowing who somebody is does not tell you where they are. Without an
		// address there is nothing to record, and inventing one would point
		// this agent's replies somewhere nobody chose.
		return fmt.Errorf("%s proved who it is but gave no address to reply to", aid)
	}

	didcommMu.Lock()
	defer didcommMu.Unlock()
	// The owner may have removed them since they were accepted.
	if held, err := s.DataStore.GetContact(aid); err != nil {
		return err
	} else if held == nil {
		return fmt.Errorf("the keys of %s are not kept: %w", aid, errNoSuchContact)
	}
	peers, err := s.loadPeers()
	if err != nil {
		return err
	}
	if p, exists := peers[aid]; exists && !p.Removed {
		return nil
	}
	peers[aid] = peerRecord{AID: aid, DID: *did, Endpoint: endpoint, AddedAt: time.Now().UTC()}
	return s.savePeers(peers)
}

// eventFromKELEntry unwraps the event out of a key-history entry.
//
// A history travels as records — the event as a JSON string alongside its
// signature and the bytes it was serialised as — while everything that reads an
// event wants the event itself. Passing the record where the event belongs
// finds none of the fields it is looking for and reports the identifier as
// committing to nothing, which is indistinguishable from an identifier that
// genuinely commits to nothing.
//
// Accepts either shape, because a history built in memory is already the event.
// keySetEventOf is the event of a verified key history, entries as kept or
// presented, that anchors the keyset in force: the last to anchor one
// (iacrypto.KeySetInForce). Not the founding: after a move to a new recovery
// phrase the founding's keys derive from a phrase that may have leaked, and
// whoever holds it could otherwise present the identity's genuine log and be
// taken for it. When none anchors a keyset, the founding is answered, and its
// missing anchor is what the caller refuses.
func keySetEventOf(kel []map[string]interface{}) (map[string]interface{}, error) {
	events := make([]map[string]interface{}, 0, len(kel))
	for _, entry := range kel {
		ev, err := eventFromKELEntry(entry)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	if len(events) == 0 {
		return eventFromKELEntry(nil)
	}
	if ev, err := iacrypto.KeySetInForce(events); err == nil {
		return ev, nil
	}
	return events[0], nil
}

func eventFromKELEntry(entry map[string]interface{}) (map[string]interface{}, error) {
	if entry == nil {
		return nil, fmt.Errorf("the key history has no first event")
	}
	raw, wrapped := entry["event_json"].(string)
	if !wrapped {
		return entry, nil
	}
	var ev map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		return nil, fmt.Errorf("the first event in the history is not readable: %w", err)
	}
	return ev, nil
}
