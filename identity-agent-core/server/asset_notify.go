package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/didcomm"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/login"
)

// A device this agent owns asking it to tell somebody something.
//
// The device cannot deliver the message itself, and should not. Sending
// requires a post-quantum envelope, a keyset, and a standing relationship with
// the recipient — all of which this agent already has and the device would have
// to acquire separately.
//
// The stronger reason is whose name is on the message. A device is a component;
// the relationship the recipient has is with the identity that owns it. A
// message from an identifier somebody has never seen is one they are right to
// distrust, and a message from the identity they already know is one they can
// evaluate. So the device says what needs saying, and its owner says it.

// Headers a machine signs with. Deliberately parallel to the owner's, and
// deliberately distinct: an asset is not the owner, and a signature that could
// be presented as either would make the weaker key do the stronger key's work.
const (
	headerAssetSig       = "X-IA-Asset-Sig"
	headerAssetTimestamp = "X-IA-Asset-Timestamp"
	headerAssetAID       = "X-IA-Asset-AID"
)

// verifyAssetSignature identifies the machine AND spends the signature, so the
// same request cannot be replayed into a second action. Callers that ACT on a
// request use this one.
// maxSignedBodyBytes is the default bound on what a signed request may make
// this agent buffer before its signature has been checked. Above the 8 MB the
// capability handlers accept, so a legitimate request is never truncated by this
// and an illegitimate one stops here rather than at whatever the sender felt
// like sending. A route that legitimately carries more declares its own bound
// in signedBodyBounds (signed_body_bounds.go).
const maxSignedBodyBytes = 12 << 20

// requestTooLarge is the refusal for a signed body over the bound for its
// route. A type of its own so the gate can answer 413 and say so, where any
// other failure to verify is a 403 that says nothing about size.
type requestTooLarge struct{ limit int64 }

func (e requestTooLarge) Error() string {
	return fmt.Sprintf("this request is too large for this route: a signed request here may carry at most %d bytes", e.limit)
}

// refusedBody is what a refused request's body becomes: it yields nothing and
// says why. Never the part that was read, because a cut-off body handed to a
// handler is read as a whole one.
type refusedBody struct{ err error }

func (b refusedBody) Read([]byte) (int, error) { return 0, b.err }
func (refusedBody) Close() error               { return nil }

// readSignedBody reads a signed request's body to digest it, and puts it back
// for the handler. Over maxSignedBodyBytes it is refused rather than truncated
// -- the larger per-route bounds apply only to a request that declared its
// digest (X-IA-Body-Digest) and so had its signature checked before any of the
// body was read; see readTheBodyAgainst. A body already read and matched that
// way is returned as it is, and on any refusal r.Body is left erroring
// rather than holding the part that was read: a truncated body would be
// checked against a signature over the whole one and handed on cut short.
//
// The one reader for every request whose body a signature covers.
func readSignedBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	if done, ok := r.Body.(*aBodyThatWasChecked); ok {
		_, _ = done.Seek(0, io.SeekStart)
		return done.bytes, nil
	}
	limit := int64(maxSignedBodyBytes)
	// A body that says up front it is too big is refused without reading any of
	// it. A chunked body declares no length (ContentLength is -1), so the
	// bounded read below still covers it.
	if r.ContentLength > limit {
		err := requestTooLarge{limit}
		r.Body = refusedBody{err}
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		err = fmt.Errorf("read body: %w", err)
		r.Body = refusedBody{err}
		return nil, err
	}
	if int64(len(body)) > limit {
		err = requestTooLarge{limit}
		r.Body = refusedBody{err}
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func (s *CoreServer) verifyAssetSignature(r *http.Request) (*asset.Asset, error) {
	found, err := s.identifyAssetFromSignature(r)
	if err != nil {
		return nil, err
	}
	// Spent last, so a bad signature cannot burn a good one by arriving first.
	if rememberSignature(r.Header.Get(headerAssetSig), time.Now().UTC()) {
		return nil, fmt.Errorf("this signed request has already been used")
	}
	return found, nil
}

// identifyAssetFromSignature answers WHO signed this request and spends nothing.
//
// The canonical string is the same one the owner signs — method, path,
// timestamp and a digest of the body — so a signature cannot be moved to
// another endpoint, replayed later, or reused with a different body. Reusing it
// rather than inventing a second format means there is one construction to get
// right and one to review.
//
// Split out because caller resolution can run BEFORE the handler on the same
// request — authorize() resolves the caller for a scoped route, and several
// handlers resolve it themselves — and a resolver that spent the signature made
// the handler's own verification fail with "this signed request has already
// been used". Asking who was calling was enough to refuse them. The replay
// protection has to sit at the point something is DONE, not at the point
// somebody is recognised, or looking becomes the attack.
//
// Both callers still verify the signature in full. What differs is only which
// of them burns it.
func (s *CoreServer) identifyAssetFromSignature(r *http.Request) (*asset.Asset, error) {
	if s.assetHandler == nil || s.assetHandler.Store == nil {
		return nil, fmt.Errorf("this agent has no assets")
	}
	sig := r.Header.Get(headerAssetSig)
	claimedAID := r.Header.Get(headerAssetAID)
	stamp := r.Header.Get(headerAssetTimestamp)
	if sig == "" || claimedAID == "" || stamp == "" {
		return nil, fmt.Errorf("a machine's request must carry %s, %s and %s",
			headerAssetAID, headerAssetTimestamp, headerAssetSig)
	}

	signedAt, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return nil, fmt.Errorf("%s must be RFC3339", headerAssetTimestamp)
	}
	now := time.Now().UTC()
	if diff := now.Sub(signedAt); diff > signedRequestWindow || diff < -signedRequestWindow {
		return nil, fmt.Errorf("signed request is outside the %s window", signedRequestWindow)
	}

	// Find the asset by the identifier it claims, then check the signature
	// against the key recorded when it enrolled. The claim is only a lookup —
	// nothing is trusted until the signature matches.
	found, err := s.theMachineNamed(claimedAID)
	if err != nil {
		return nil, err
	}
	if found.PublicKey == "" {
		// An asset the agent minted itself, whose key lives in the owner's
		// derivation tree rather than on a machine. It has nothing to sign with
		// and nothing here should pretend otherwise.
		return nil, fmt.Errorf("%s did not enrol with a key of its own", claimedAID)
	}

	pub, err := login.DecodeVerkey(found.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("the key recorded for this machine is unusable: %w", err)
	}

	// BOUNDED. An unauthenticated caller reaches this by naming an enrolled
	// identifier and signing garbage — the identifier is not a secret, and the
	// signature is not checked until after the body has been read. An unbounded
	// read there lets anyone who knows one make this agent hold as much memory
	// as they care to send, on a route that then refuses them.
	waits := hasABody(r)
	body, err := readSignedBody(r)
	if err != nil {
		return nil, err
	}

	ok, err := login.VerifyString(
		canonicalRequestString(r.Method, r.URL.Path, stamp, body), sig, pub)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("signature does not match the key %s enrolled with", claimedAID)
	}

	// Read again once the body is here: it may have been removed meanwhile.
	if waits {
		now, err := s.theMachineNamed(claimedAID)
		if err != nil {
			return nil, endedMeanwhile(err)
		}
		if now.PublicKey != found.PublicKey {
			return nil, endedMeanwhile(fmt.Errorf("%s enrolled again with another key", claimedAID))
		}
		found = now
	}

	return found, nil
}

// theMachineNamed is the machine this agent holds under aid.
func (s *CoreServer) theMachineNamed(aid string) (*asset.Asset, error) {
	assets, err := s.assetHandler.Store.ListAssets()
	if err != nil {
		return nil, aGrantNotRead{fmt.Errorf("the machines this agent holds cannot be read: %w", err), err}
	}
	for _, a := range assets {
		if a.PairwiseAID == aid {
			return &a, nil
		}
	}
	return nil, fmt.Errorf("no machine of this agent's is %s", aid)
}

// handleAssetNotify delivers a message on an enrolled machine's behalf.
func (s *CoreServer) handleAssetNotify(w http.ResponseWriter, r *http.Request) {
	sender, err := s.verifyAssetSignature(r)
	if refuseWhatCouldNotBeRead(w, err) {
		return
	}
	if err != nil {
		writeError(w, http.StatusForbidden, "Not one of this agent's machines", err.Error())
		return
	}

	var req struct {
		// ToAID is who to tell. An identifier, not an address: this agent
		// resolves how to reach them, and a machine naming a URL directly could
		// point a message anywhere.
		ToAID string `json:"to_aid"`
		// ToAgentURL is where that identifier can be reached, for the case this
		// agent has no standing relationship with them. That is the ordinary
		// case whenever the first message in a relationship travels outward.
		ToAgentURL string `json:"to_agent_url"`
		Kind       string `json:"kind"`
		Severity   string `json:"severity"`
		Title      string `json:"title"`
		Body       string `json:"body"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Bad request", err.Error())
		return
	}
	if strings.TrimSpace(req.ToAID) == "" || strings.TrimSpace(req.Title) == "" {
		writeError(w, http.StatusBadRequest, "Nothing to send",
			"to_aid and title are both required")
		return
	}

	// The machine's own identifier goes on the message, taken from the verified
	// signature rather than from the body. What it says is its own; who it is
	// is not up to it.
	payload := map[string]string{
		"kind":     req.Kind,
		"severity": req.Severity,
		"title":    req.Title,
		"body":     req.Body,
	}
	if req.ExpiresAt != "" {
		payload["expires_at"] = req.ExpiresAt
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not build the message", err.Error())
		return
	}

	// Sent from this agent's own identity, so it arrives from the party the
	// recipient has a relationship with rather than from one of its components.
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusConflict, "No identity",
			"this agent has no identity, so it cannot send anything")
		return
	}

	if req.ToAgentURL != "" {
		// Recorded before sending, because delivery needs a peer and somebody
		// who has never messaged us is not one yet.
		if err := s.rememberPeer(req.ToAID, req.ToAgentURL, false); err != nil {
			writeError(w, http.StatusBadGateway,
				"Could not reach the recipient's agent", err.Error())
			return
		}
	}

	// The status code is returned SEPARATELY from the error, and both have to be
	// checked. A recipient that refuses the envelope — because it does not know
	// us, because the signature failed, because it is a replay — answers 4xx and
	// produces no error at all, so a caller that reads only err reports every
	// rejection as a successful delivery.
	//
	// That is the worst available outcome here. The device stops retrying, the
	// operator sees a clean log, and the person who needed the message never
	// hears. A warning that silently fails is indistinguishable from one that
	// was never needed.
	_, status, err := s.SendDIDCommMessage(identity.AID, req.ToAID, didcomm.TypeNotification, raw)
	if err != nil {
		// The device is told plainly, because it is the only party that knows
		// this needed saying and it has to decide whether to try again.
		writeError(w, statusForUnreadable(err, http.StatusBadGateway), "The message was not delivered", err.Error())
		return
	}
	if status < 200 || status > 299 {
		writeError(w, http.StatusBadGateway, "The recipient refused the message",
			fmt.Sprintf("their agent answered %d — it may not know this identity yet", status))
		return
	}

	writeJSON(w, map[string]string{
		"status":   "sent",
		"from_aid": identity.AID,
		"to_aid":   req.ToAID,
		"on_behalf_of": fmt.Sprintf("%s (%s)",
			sender.DisplayName, sender.PairwiseAID),
	})
}

// rememberPeerAt fetches an agent's public DIDComm keys and records it as a
// peer, so a message can be encrypted to it.
//
// It is for a contact, and rememberPeer for anybody else: the recipient of
// something the owner sends may have no prior relationship with us, and without
// one there is nothing to encrypt to. Peers are otherwise registered by
// an owner by hand, which cannot be the answer when a device needs to reach
// somebody unattended.
//
// Only PUBLIC key material crosses this call, and it comes from the agent that
// owns the identifier rather than from the machine that asked us to send. A
// machine naming both a recipient and the keys to encrypt to them could have
// the message encrypted to itself.
func (s *CoreServer) rememberPeerAt(aid, agentURL string) error {
	return s.rememberPeer(aid, agentURL, true)
}

// rememberPeer is rememberPeerAt for anybody, or, where onlyAContact, for
// somebody who is still a contact once they have answered: the owner may remove
// a contact while its keys are asked for.
func (s *CoreServer) rememberPeer(aid, agentURL string, onlyAContact bool) error {
	base := strings.TrimRight(agentURL, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return fmt.Errorf("an agent address must be an http(s) URL")
	}

	held, already, err := s.peerNotRemoved(aid)
	if err != nil {
		return err
	}
	if already && held.Removed && onlyAContact {
		// Removed and then added again: asked for the keys and the address they
		// have now.
		agreed, err := s.agreedToHear(held, aid)
		if err != nil {
			return err
		}
		already = !agreed
	}
	if already {
		return nil
	}

	resp, err := s.peerClient(20*time.Second, base).Get(base + "/api/didcomm/did?aid=" + aid)
	if err != nil {
		return fmt.Errorf("could not reach %s: %w", base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s did not publish keys for %s (%d)", base, aid, resp.StatusCode)
	}

	var did didcomm.DID
	if err := boundedread.Decode(resp.Body, boundedread.Document, &did); err != nil {
		return fmt.Errorf("could not read the keys %s published: %w", base, err)
	}
	// The identifier the keys are for must be the one we asked about. Without
	// this an agent could answer any question with its own keys and receive
	// messages meant for somebody else.
	if did.AID != aid {
		return fmt.Errorf("%s answered with keys for %s, not %s", base, did.AID, aid)
	}
	if _, perr := didcomm.ParseDIDForCheck(&did); perr != nil {
		return fmt.Errorf("the keys %s published cannot be used: %w", base, perr)
	}

	// And they must belong to that identifier, which is the check this whole
	// path existed without. Matching the identifier it was asked about proves
	// only that the answering server said the right word back.
	//
	// The history is re-checked here rather than read from an old record: the
	// key these are vouched for by is the one that history currently ends with,
	// and a rotation since we last looked would leave us checking against a key
	// they have retired.
	check := s.contactKeyForUse(aid)
	if check.State == kelFailed {
		return fmt.Errorf("the key history for %s does not check out (%s), so its keys are not "+
			"usable either", aid, check.Reason)
	}
	trust, terr := checkPeerKeys(&did, s.storedKELEvents(aid), check.Key)
	if terr != nil {
		return fmt.Errorf("refusing keys for %s: %w", aid, terr)
	}
	log.Printf("[didcomm] keys for %s accepted — %s", aid, trust)

	didcommMu.Lock()
	defer didcommMu.Unlock()
	if onlyAContact {
		if now, err := s.DataStore.GetContact(aid); err != nil {
			return err
		} else if now == nil {
			return fmt.Errorf("the keys of %s are not kept: %w", aid, errNoSuchContact)
		}
	}
	peers, err := s.loadPeers()
	if err != nil {
		return err
	}
	peers[aid] = peerRecord{
		AID: aid, DID: did,
		Endpoint: canonicalPeerEndpoint(base),
		AddedAt:  time.Now().UTC(),
	}
	return s.savePeers(peers)
}
