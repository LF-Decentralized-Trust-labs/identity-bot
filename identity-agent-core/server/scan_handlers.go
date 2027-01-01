package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/login"
)

// The single gate for the dumb-router scanner. The scanner forwards the raw scanned URL here;
// Go fetches the Ask, reads its action `t`, and dispatches to the hardcoded handler. No
// per-transaction logic lives in the scanner.
//
//	POST /api/scan/decode  {url}                  -> GenericPreview (what is being asked)
//	POST /api/scan/execute {url, approved, tier}  -> result
//	GET  /api/waiting-requests                    -> what waits for this person, each opened by the two above
func (s *CoreServer) mountScanRoutes(r chi.Router) {
	r.Post("/api/scan/decode", s.handleScanDecode)
	r.Post("/api/scan/execute", s.handleScanExecute)
	r.Get("/api/waiting-requests", s.handleWaitingRequests)
}

// buildAskContext parses a scanned Ask pointer (.../i/{token}), fetches the signed Ask, and
// reads its action `t`. The base is the URL minus the trailing /i/{token} WITH the path prefix
// preserved (so path-based relay tunnels like https://host/green-oak-87 work).
// maxAskBytes is the most of a scanned Ask the core will read from whoever
// serves it.
const maxAskBytes = boundedread.Document

// errAskNotThere is a pointer that nothing is served at.
var errAskNotThere = errors.New("fetch Ask: status 404")

// askNotThereAtTheTap is what a person who answered an Ask is told where it was
// shown to them and is no longer served: an Ask is served only while it waits.
const askNotThereAtTheTap = "This request can no longer be found. It has probably been answered already or has ended. Nothing was sent just now."

func (s *CoreServer) buildAskContext(rawURL string) (AskContext, error) {
	ctx, err := parseAskPointer(rawURL)
	if err != nil {
		return AskContext{}, err
	}

	resp, err := siteClient(15*time.Second, ctx.URL).Get(ctx.URL)
	if err != nil {
		return AskContext{}, fmt.Errorf("fetch Ask: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return AskContext{}, errAskNotThere
	}
	if resp.StatusCode != http.StatusOK {
		return AskContext{}, fmt.Errorf("fetch Ask: status %d", resp.StatusCode)
	}
	// An Ask is a small signed document. One over the limit is refused, never
	// cut short: half a document can still parse as a different one.
	askBytes, err := boundedread.All(resp.Body, maxAskBytes)
	if err != nil {
		return AskContext{}, fmt.Errorf("read Ask: %w", err)
	}
	t, err := askActionType(askBytes)
	if err != nil {
		return AskContext{}, fmt.Errorf("read action t: %w", err)
	}
	ctx.AskBytes, ctx.T = askBytes, t
	return ctx, nil
}

// parseAskPointer reads the asker's base and the token from a scanned Ask
// pointer (.../i/{token}), without fetching anything.
func parseAskPointer(rawURL string) (AskContext, error) {
	// What follows a # is for this device alone. It is taken off before anything can fail with the
	// address in its message.
	rawURL, codePart, _ := strings.Cut(rawURL, "#")
	u, err := url.Parse(rawURL)
	if err != nil {
		return AskContext{}, fmt.Errorf("bad url: %w", err)
	}
	// The path as written, never decoded: the Ask is fetched from, and the
	// answer sent to, the address as written, so the base is that one too.
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	if len(segs) < 2 || segs[len(segs)-2] != "i" {
		return AskContext{}, fmt.Errorf("not an Ask pointer (expected .../i/{token})")
	}
	token := segs[len(segs)-1]
	basePath := strings.Join(segs[:len(segs)-2], "/")
	base := u.Scheme + "://" + u.Host
	if basePath != "" {
		base += "/" + basePath
	}
	return AskContext{URL: rawURL, Base: base, Token: token, CodePart: codePart}, nil
}

func (s *CoreServer) handleScanDecode(w http.ResponseWriter, r *http.Request) {
	boundedread.LimitRequest(w, r, boundedread.Request)
	var body struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.URL == "" {
		if err != nil && boundedread.Status(err) == http.StatusRequestEntityTooLarge {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "url required", http.StatusBadRequest)
		return
	}
	ctx, err := s.buildAskContext(body.URL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// An expired Ask gets no consent screen, so nobody approves what will be
	// refused.
	if ferr := askExpiryFresh(ctx.AskBytes, time.Now()); ferr != nil {
		status, _ := statusForAskExpiry(ferr)
		http.Error(w, ferr.Error(), status)
		return
	}
	// Base-layer verification: a base-layer-signed Ask must have a valid signature.
	if verr := s.verifyAskSignature(ctx.AskBytes); verr != nil {
		http.Error(w, verr.Error(), http.StatusUnauthorized)
		return
	}
	h, ok := lookupAsk(ctx.T)
	if !ok {
		http.Error(w, fmt.Sprintf("unknown Ask action t=%d", ctx.T), http.StatusNotImplemented)
		return
	}
	ctx.Request = r
	preview, err := h.Preview(s, ctx)
	if err != nil {
		if status, ok := statusForAskExpiry(err); ok {
			http.Error(w, err.Error(), status)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Bind this preview to the exact bytes it describes. The client echoes this
	// back on execute so we can prove we are acting on the approved document.
	preview.AskDigest = askDigest(ctx.AskBytes)
	// A sign-in's answer uses this same Ask rather than fetching it again
	// (a_scanned_sign_in_is_fetched_once.go).
	s.keepAsk(ctx, time.Now())
	writeJSON(w, preview)
}

func (s *CoreServer) handleScanExecute(w http.ResponseWriter, r *http.Request) {
	boundedread.LimitRequest(w, r, boundedread.Request)
	// Surface handler panics as a readable 500 body (mobile has no attached
	// console; the recovered stack is the only way to see what broke).
	defer func() {
		if rec := recover(); rec != nil {
			msg := fmt.Sprintf("scan execute panic: %v\n%s", rec, debug.Stack())
			log.Printf("[identity-agent-core] %s", msg)
			http.Error(w, msg, http.StatusInternalServerError)
		}
	}()
	var body struct {
		URL       string `json:"url"`
		Approved  bool   `json:"approved"`
		Tier      string `json:"tier"`
		AskDigest string `json:"ask_digest"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.URL == "" {
		if err != nil && boundedread.Status(err) == http.StatusRequestEntityTooLarge {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "url required", http.StatusBadRequest)
		return
	}
	// A sign-in whose consent screen this Identity Agent built answers with
	// the Ask it fetched then, if it is the one approved; anything else is
	// fetched now. Either way every check below runs on it.
	ctx, kept := s.takeKeptAsk(body.URL, body.AskDigest, time.Now())
	if !kept {
		var err error
		ctx, err = s.buildAskContext(body.URL)
		if errors.Is(err, errAskNotThere) {
			http.Error(w, askNotThereAtTheTap, http.StatusGone)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
	}
	// Freshness: a relayed code must not stay valid forever, so an expired Ask
	// is refused before anything is signed or disclosed.
	if ferr := askExpiryFresh(ctx.AskBytes, time.Now()); ferr != nil {
		status, _ := statusForAskExpiry(ferr)
		http.Error(w, ferr.Error(), status)
		return
	}
	// Base-layer verification: a base-layer-signed Ask must have a valid signature.
	if verr := s.verifyAskSignature(ctx.AskBytes); verr != nil {
		http.Error(w, verr.Error(), http.StatusUnauthorized)
		return
	}
	// Consent integrity: refuse unless these are the bytes the user approved.
	// A valid signature is not enough — the same minter can sign two different
	// Asks and serve one at decode and another at execute.
	if cerr := bindConsent(body.AskDigest, ctx.AskBytes); cerr != nil {
		http.Error(w, cerr.Error(), http.StatusConflict)
		return
	}
	h, ok := lookupAsk(ctx.T)
	if !ok {
		http.Error(w, fmt.Sprintf("unknown Ask action t=%d", ctx.T), http.StatusNotImplemented)
		return
	}
	ctx.Request = r
	result, err := h.Execute(s, ctx, ScanDecision{Approved: body.Approved, Tier: body.Tier})
	if err != nil {
		if writePersonNotAuthenticated(w, err) {
			return
		}
		if status, ok := statusForAskExpiry(err); ok {
			http.Error(w, err.Error(), status)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, result)
}

// askExpiryFresh refuses an Ask that carries an expiry which has passed or
// cannot be read. The Asks an Identity Agent mints itself (add-contact,
// add-employee, add-signer) carry none today and pass. A login must carry one;
// its expiry is checked again inside the login handler against the bundle
// whose signature it verifies, which is the check that binds it.
func askExpiryFresh(askBytes []byte, now time.Time) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(askBytes, &fields); err != nil {
		return login.ErrExpiryUnreadable
	}
	raw, present := fields["expiry"]
	if !present {
		var env askEnvelope
		if err := json.Unmarshal(askBytes, &env); err != nil || env.T == 1 {
			return login.ErrExpiryUnreadable
		}
		return nil
	}
	var expiry string
	if err := json.Unmarshal(raw, &expiry); err != nil {
		return login.ErrExpiryUnreadable
	}
	return login.CheckExpiry(expiry, now)
}

// statusForAskExpiry is the 4xx for an Ask refused on freshness: gone for one
// that expired, bad request for one whose expiry could not be read. ok is
// false for any other error.
func statusForAskExpiry(err error) (status int, ok bool) {
	switch {
	case errors.Is(err, login.ErrExpired):
		return http.StatusGone, true
	case errors.Is(err, login.ErrExpiryUnreadable):
		return http.StatusBadRequest, true
	}
	return 0, false
}
