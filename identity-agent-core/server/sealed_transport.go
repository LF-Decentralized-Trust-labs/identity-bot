package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/internal/coretypes"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
)

// Carrying a request nobody in the middle can read.
//
// An agent is reached over TLS, and on rented hardware that TLS is terminated
// by somebody else — a proxy on the host, a content network in front of it, or
// both. Each of them decrypts, reads, and re-encrypts. The disk is now
// protected against exactly those parties, which leaves the traffic as the one
// place a customer's data is still handed over in the clear.
//
// So the payload is encrypted between the two ends that already know each
// other. Pairing establishes a relationship with keys on both sides; this
// carries an ordinary request inside that relationship. What sits between sees
// an opaque envelope, its size, and when it arrived.
//
// It is NOT a second API. The request inside is the same request that would
// have been made directly, and it is replayed through the same router — so
// every endpoint works through this without knowing it exists, and no handler
// can be reachable one way and not the other.
//
// What this does not hide, stated so nobody has to infer it: that a request
// happened, roughly how large it was, and when. Traffic analysis is not
// addressed here and cannot be addressed at this layer.

// sealedRequest and sealedResponse are the one format every sealed request
// uses, whichever side sends it.
type (
	sealedRequest  = didcomm.SealedRequest
	sealedResponse = didcomm.SealedResponse
)

const (
	sealedRequestType  = didcomm.TypeSealedRequest
	sealedResponseType = didcomm.TypeSealedResponse
	// sealedMaxBody bounds what one envelope may carry. An encrypted tunnel is
	// still an unauthenticated entry point until the envelope opens, so the
	// work done before that point has to be bounded.
	sealedMaxBody = didcomm.SealedMaxBody
)

// handleSealedTransport opens an envelope, runs the request inside it, and
// seals the answer back.
func (s *CoreServer) handleSealedTransport(w http.ResponseWriter, r *http.Request) {
	body, err := boundedread.All(r.Body, sealedMaxBody)
	if err != nil {
		writeSealedError(w, boundedread.Status(err), "could not read the envelope")
		return
	}

	var env didcomm.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeSealedError(w, http.StatusBadRequest, "this is not an envelope")
		return
	}

	// Who this is from and who it is for, resolved exactly as an ordinary
	// message would be. The peer registry is the only authority on senders, and
	// nothing is minted for an anonymous caller — the same rule the inbound
	// message path states, for the same reason: a pairwise identifier appears
	// in published addresses, so anyone who read one could otherwise make this
	// agent do expensive work on demand.
	peer, agreed, keys, err := s.sealedParties(&env)
	senderDID := &peer.DID
	// refuseSender answers an envelope from nobody we hear, or of whom that
	// cannot be told.
	refuseSender := func(err error) {
		if status := statusForUnreadable(err, http.StatusForbidden); status != http.StatusForbidden {
			// Answered to anybody, so nothing about where or how this
			// Identity Agent keeps its data. The log has the detail.
			log.Printf("[sealed] an envelope arrived and could not be opened here: %v", err)
			writeSealedError(w, status, "this Identity Agent cannot open envelopes right now")
			return
		}
		writeSealedError(w, http.StatusForbidden, err.Error())
	}
	if err != nil {
		refuseSender(err)
		return
	}

	var jwm *didcomm.JWM
	err = s.openWithRecipientKeys(env.Recipients[0].Header.Kid, keys, func(ks *didcomm.KeySet) (e error) {
		jwm, e = didcomm.UnpackAuthcrypt(ks, senderDID, &env)
		return e
	})
	if err != nil {
		// Deliberately not specific. Distinguishing "wrong key" from "corrupt"
		// from "not for us" tells somebody probing which of those they achieved.
		writeSealedError(w, http.StatusForbidden, "this envelope could not be opened")
		return
	}
	// As at the inbox: holding their keys is not having agreed to hear them, and
	// whether they are one of our own is asked once they are proven.
	if !agreed {
		heard, err := s.hearsOnceProven(peer, env.Protected.Skid)
		if err != nil {
			refuseSender(fmt.Errorf("%w: whether %s may write here cannot be told: %v", coretypes.ErrKeysUnavailable, env.Protected.Skid, err))
			return
		}
		if !heard {
			refuseSender(errNoRelationship)
			return
		}
	}
	// Freshness and replay, and everything else a message is held to, because a
	// sealed request is not a weaker thing than a message. The request inside is
	// read before the envelope is remembered: one that cannot be run is refused
	// and nothing of it is kept.
	refuse := func(no *messageRefusal) { writeSealedError(w, no.status, no.detail) }
	kid := env.Recipients[0].Header.Kid
	until, no := whyNotTaken(jwm, isASealedRequest, senderDID.AID, kid)
	if no != nil {
		refuse(no)
		return
	}
	var inner sealedRequest
	if err := json.Unmarshal(jwm.Body, &inner); err != nil {
		writeSealedError(w, http.StatusBadRequest, "the request inside could not be read")
		return
	}
	req, err := carriedRequest(inner, senderDID.AID)
	if err != nil {
		writeSealedError(w, http.StatusBadRequest, err.Error())
		return
	}
	if no := s.seen.take(senderDID.AID, jwm.ID, until); no != nil {
		refuse(no)
		return
	}

	rec := s.replaySealed(r, req)

	out := sealedResponse{
		Status:  rec.Code,
		Header:  map[string]string{},
		BodyB64: base64.StdEncoding.EncodeToString(rec.Body.Bytes()),
	}
	// Only what a caller needs to interpret the body. Copying every header back
	// would carry whatever the stack added on the way out, which is not part of
	// the answer and may describe this machine.
	if ct := rec.Header().Get("Content-Type"); ct != "" {
		out.Header["Content-Type"] = ct
	}

	answer, err := json.Marshal(out)
	if err != nil {
		writeSealedError(w, http.StatusInternalServerError, "could not encode the answer")
		return
	}
	reply, err := didcomm.PackAuthcrypt(keys, senderDID, &didcomm.JWM{
		ID:          jwm.ID,
		Type:        sealedResponseType,
		From:        "did:keri:" + kid,
		To:          []string{jwm.From},
		CreatedTime: time.Now().UTC().Format(time.RFC3339),
		Body:        answer,
	})
	if err != nil {
		writeSealedError(w, http.StatusInternalServerError, "could not seal the answer")
		return
	}

	jsonreply.Write(w, http.StatusOK, reply)
}

// carriedRequest is the request a sealed one carries, as the router is given it
// and marked as from senderAID, or why it cannot be one. It runs nothing.
//
// The path is read as the request line of a direct request is, escapes and all:
// %2F inside a segment stays inside it, and a signature over the target is
// checked over the target that was sent.
func carriedRequest(inner sealedRequest, senderAID string) (*http.Request, error) {
	if inner.Path == "" || inner.Path[0] != '/' {
		return nil, fmt.Errorf("the request inside names no path")
	}
	target := inner.Path
	if inner.Query != "" {
		target += "?" + inner.Query
	}
	// Bounded as a direct request's first line and headers are.
	size := len(inner.Method) + len(target)
	for k, v := range inner.Header {
		size += len(k) + len(v)
	}
	if size > http.DefaultMaxHeaderBytes {
		return nil, fmt.Errorf("the path and headers of the request inside are too large")
	}
	// ParseRequestURI refuses control characters, and unlike Parse does not take
	// //name/path for another host. Its error quotes the path, so it is not
	// repeated.
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return nil, fmt.Errorf("the path of the request inside cannot be read")
	}
	// The tunnel must not carry itself. A request for this endpoint, inside
	// this endpoint, is either a mistake or an attempt to make the agent
	// recurse until it runs out of stack.
	if u.Path == sealedTransportPath {
		return nil, fmt.Errorf("a sealed request cannot carry another")
	}

	raw, err := base64.StdEncoding.DecodeString(inner.BodyB64)
	if err != nil {
		return nil, fmt.Errorf("the body inside is not valid base64")
	}
	req, err := http.NewRequest(inner.Method, "/", bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("the method of the request inside cannot be read")
	}
	req.URL, req.RequestURI = u, u.RequestURI()
	// A name that is nobody's: which address the envelope came to is not part
	// of the request.
	req.Host = "sealed.invalid"
	for k, v := range inner.Header {
		if !usableHeader(k, v) {
			return nil, fmt.Errorf("a header of the request inside cannot be read")
		}
		if k = http.CanonicalHeaderKey(k); !notTheSendersToSay(k) {
			req.Header.Set(k, v)
		}
	}
	// A sealed request is NEVER a local request, whatever address it arrived on.
	//
	// This took the outer connection's address, which is right for rate limiting
	// and catastrophic for authorisation. An agent on rented hardware is reached
	// through a tunnel client that connects to it over loopback — so the outer
	// address is 127.0.0.1 — and ownership here is "loopback, and no forwarding
	// headers". The sender writes the inner headers, so they simply omit the
	// forwarding ones, and every registered peer's request would be served as
	// the owner. The deployment that made it exploitable is the one this
	// transport was built for.
	//
	// So the inner request is marked as what it is: something that arrived from
	// somewhere else. Rate limiting keeps a usable address in a header, which is
	// not what ownership is decided on.
	req.RemoteAddr = sealedRemoteAddr
	req.Header.Set(headerSealedFrom, senderAID)
	return req, nil
}

// notTheSendersToSay reports a header, by its canonical name, that a sealed
// request does not carry. Who the caller is comes from the envelope, and letting
// them also assert it in a header would give two answers to one question. How a
// request travelled, and under which address, is for a proxy to say, and there
// is none inside an envelope.
func notTheSendersToSay(name string) bool {
	switch name {
	case "Authorization", "Cookie", LocalOwnerSecretHeader, headerSealedFrom,
		"Host", "Content-Length", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"Forwarded", "X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip", "X-Ia-Via-Ingress":
		return true
	}
	return strings.HasPrefix(name, "X-Forwarded-") || strings.HasPrefix(name, "Proxy-")
}

// usableHeader reports a header a direct request could have: a name that is one
// token, and a value with no control characters.
func usableHeader(name, value string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", r))
	}) && !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f })
}

// replaySealed runs the carried request through this agent's own router, for as
// long as the one around it, outer, lasts.
//
// Through the router rather than a switch of its own, so that an endpoint
// cannot be reachable through one door and not the other — which is how a
// forgotten authorisation check becomes a way in.
func (s *CoreServer) replaySealed(outer, req *http.Request) *httptest.ResponseRecorder {
	ctx, end := endsWith(outer.Context())
	defer end()
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

// endsWith returns a context that ends when outer does, or when end is called,
// and carries none of outer's values.
//
// It has to end, so that a sealed request is held no longer than the same
// request made directly: a handler waiting for something to happen stops when
// its sender hangs up. It must not carry the values. They say how the outer
// request was routed, which the router would take for the inner one's route,
// and what was decided about the outer request's caller, which is not who sent
// the inner one.
func endsWith(outer context.Context) (ctx context.Context, end func()) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(outer, cancel)
	return ctx, func() { stop(); cancel() }
}

// sealedParties resolves who an envelope is from and which of this agent's
// keysets it is addressed to.
//
// Both come from the envelope's own headers and are then checked against what
// this agent already holds. A sender that is not a registered peer is refused
// without anything being created for them, and a recipient identifier this
// agent does not already have a keyset for is refused rather than minted —
// minting on a stranger's say-so is work an unauthenticated caller gets to
// demand.
//
// agreed is that the sender is somebody we hear. Where it is false, their keys
// are held, and hearsOnceProven decides once the envelope has opened.
func (s *CoreServer) sealedParties(env *didcomm.Envelope) (peer peerRecord, agreed bool, keys *didcomm.KeySet, err error) {
	skid := env.Protected.Skid
	if skid == "" {
		return peer, false, nil, fmt.Errorf("this envelope does not say who it is from")
	}
	peer, known, err := s.peerFor(skid)
	if err != nil {
		return peer, false, nil, err
	}
	if known {
		// A fault in reading the contacts keeps no owner out: hearsOnceProven
		// asks them again, after the owners.
		agreed, _ = s.agreedToHear(peer, skid)
	}
	if !known {
		// A sender the owner has already accepted as a contact is finishing a
		// step the owner authorised. A stranger still gets nothing.
		if resolved, _ := s.resolveKnownContactAsPeer(skid); resolved {
			if peer, known, err = s.peerFor(skid); err != nil {
				return peer, false, nil, err
			}
			agreed = known
		}
	}
	if !known {
		// A sender an add-on recognises, such as an AI agent's body sealing
		// to this Identity Agent from the keys it enrolled with. What it may
		// then do is decided by the routes the request inside reaches, which
		// check its signature again.
		if did, ok := s.sealedSenderOfAnAddon(skid); ok {
			peer, known, agreed = peerRecord{AID: skid, DID: did}, true, true
		}
	}
	if !known {
		return peer, false, nil, errNoRelationship
	}

	if len(env.Recipients) == 0 {
		return peer, false, nil, fmt.Errorf("this envelope names no recipient")
	}
	kid := env.Recipients[0].Header.Kid
	has, err := s.hasRecipientKeySet(kid)
	if err != nil {
		return peer, false, nil, fmt.Errorf("%w: this agent could not load the keys to open it", coretypes.ErrKeysUnavailable)
	}
	if !has {
		return peer, false, nil, fmt.Errorf("this envelope is addressed to an identity this agent does not hold")
	}
	keys, err = s.keySetFor(kid)
	if err != nil {
		return peer, false, nil, fmt.Errorf("%w: this agent could not load the keys to open it", coretypes.ErrKeysUnavailable)
	}
	return peer, agreed, keys, nil
}

var errNoRelationship = errors.New("this agent has no relationship with the sender of this envelope")

// sealedTransportPath is where envelopes arrive.
const sealedTransportPath = didcomm.SealedTransportPath

// sealedRemoteAddr is the address a replayed request appears to come from.
//
// Deliberately not loopback and deliberately not routable: it exists to be
// unmistakably "not local" to anything deciding authority, while still being a
// parseable address for anything that only wants to log or count.
const sealedRemoteAddr = "192.0.2.1:0"

// headerSealedFrom names the peer whose envelope carried a request, set from
// the envelope and stripped from anything the caller sent.
const headerSealedFrom = "X-IA-Sealed-From"

func writeSealedError(w http.ResponseWriter, status int, detail string) {
	jsonreply.Write(w, status, map[string]string{
		"error":  "sealed_transport",
		"detail": detail,
	})
}
