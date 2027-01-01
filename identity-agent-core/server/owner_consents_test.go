package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/permission"
	"identity-agent-core/setupfile"
)

// An organisation with an owner and a controller the owner authorised, as
// newControllerWorld makes it, serving a test route an act is registered for.
// What runs on a consent is recorded, not run through the gate: the gate's
// replay is owner_consent_replay.go's, and tested there.
type consentWorld struct {
	*controllerWorld
	ownerSeed []byte
	owner     string

	mu    sync.Mutex
	state string        // what the act's StateOf says now
	ran   []FrozenRunOf // every request run on a consent
	// slow holds a run open, so two answers can race.
	slow time.Duration
	// onState, where a test sets it, runs each time the act's StateOf is asked:
	// when the owner is asked, when an answer is checked, and under the lock a
	// request runs under, just before it runs.
	onState func()
}

// FrozenRunOf is one request run on a consent, as the test saw it.
type FrozenRunOf struct {
	Path  string
	Proof ownerConsentProof
}

const (
	thingsAct     = "POST /api/test-consent/things/{name}"
	refusingAct   = "POST /api/test-consent/refuses"
	notOfferedAct = "POST /api/test-consent/not-offered"
)

func aConsentWorld(t *testing.T) *consentWorld {
	t.Helper()
	cw := &consentWorld{controllerWorld: newControllerWorld(t), ownerSeed: testOwnerSeed(), owner: talkSigner, state: "state-1"}
	s := cw.s
	s.MountExtraRoutes(func(r chi.Router) {
		r.Post("/test-consent/things/{name}", func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, map[string]string{"made": chi.URLParam(r, "name")})
		})
		r.Post("/test-consent/refuses", func(w http.ResponseWriter, r *http.Request) {
			jsonError(w, "there is no such thing", http.StatusUnprocessableEntity)
		})
		r.Post("/test-consent/not-offered", func(w http.ResponseWriter, r *http.Request) {})
	})
	rebuildRouter(s)
	if err := s.RegisterOwnerConsentAct(thingsAct, OwnerConsentAct{
		Wording: func(f FrozenRequest) ([]string, error) {
			return []string{"Make the thing " + QuotedLabel(f.Params["name"]) + "."}, nil
		},
		StateOf: func(FrozenRequest) (string, string, error) {
			if cw.onState != nil {
				cw.onState()
			}
			cw.mu.Lock()
			defer cw.mu.Unlock()
			return cw.state, "", nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterOwnerConsentAct(refusingAct, OwnerConsentAct{
		Wording: func(FrozenRequest) ([]string, error) { return []string{"Do what will be refused."}, nil },
		StateOf: func(FrozenRequest) (string, string, error) { return "", "nothing it changes can have moved", nil },
	}); err != nil {
		t.Fatal(err)
	}
	before := runConsented
	runConsented = func(s *CoreServer, rec *ownerConsentRecord, proof ownerConsentProof) (int, []byte, error) {
		cw.mu.Lock()
		slow := cw.slow
		cw.ran = append(cw.ran, FrozenRunOf{Path: rec.Path, Proof: proof})
		cw.mu.Unlock()
		time.Sleep(slow)
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(rec.Method, rec.Path, bytes.NewReader(rec.Body))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
		s.router.ServeHTTP(rr, req)
		return rr.Code, rr.Body.Bytes(), nil
	}
	t.Cleanup(func() { runConsented = before })
	return cw
}

func (cw *consentWorld) runs() []FrozenRunOf {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return append([]FrozenRunOf(nil), cw.ran...)
}

func (cw *consentWorld) serve(r *http.Request) (int, map[string]any, string) {
	rec := httptest.NewRecorder()
	cw.s.router.ServeHTTP(rec, r)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

func askBody(method, path string, body []byte) string {
	js, _ := json.Marshal(map[string]string{"method": method, "path": path, "body_b64": base64.StdEncoding.EncodeToString(body)})
	return string(js)
}

// controllerAsks has the controller ask the owner for a request, through the
// gate, as the controller signs it.
func (cw *consentWorld) controllerAsks(t *testing.T, method, path string, body []byte) (int, map[string]any, string) {
	t.Helper()
	return cw.serve(asThatMachineTo(t, cw.s.thisIdentityAgentsIdentifier(), cw.ctlAID, "POST", "/api/owner-consents",
		askBody(method, path, body), cw.ctlSeed, "", time.Time{}))
}

// controllerSends is any other request from the controller, through the gate.
func (cw *consentWorld) controllerSends(t *testing.T, method, path string) (int, map[string]any, string) {
	t.Helper()
	return cw.serve(asThatMachineTo(t, cw.s.thisIdentityAgentsIdentifier(), cw.ctlAID, method, path, "", cw.ctlSeed, "", time.Time{}))
}

// ownerSends is a request the owner signs (IA-REQ-V2), through the gate.
func (cw *consentWorld) ownerSends(t *testing.T, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	return cw.serve(signedFor(t, cw.s.thisIdentityAgentsIdentifier(), method, path, body, cw.ownerSeed, time.Now()))
}

func (cw *consentWorld) askForAThing(t *testing.T, name string) map[string]any {
	t.Helper()
	code, out, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/"+name, []byte(`{"colour":"green"}`))
	if code != http.StatusCreated {
		t.Fatalf("the controller could not have the owner asked: %d %s", code, raw)
	}
	return out
}

func (cw *consentWorld) record(t *testing.T, id string) ownerConsentRecord {
	t.Helper()
	var out ownerConsentRecord
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		rec, ok := q.records[id]
		if !ok {
			return errors.New("no such record")
		}
		out = *rec
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (cw *consentWorld) status(t *testing.T, id string) map[string]any {
	t.Helper()
	code, out, raw := cw.controllerSends(t, "GET", "/api/owner-consents/"+id)
	if code != http.StatusOK {
		t.Fatalf("how the request stands could not be read: %d %s", code, raw)
	}
	return out
}

func TestTheControllerHasTheOwnerAskedAndTheAskIsTheIdentityAgentsOwn(t *testing.T) {
	cw := aConsentWorld(t)
	out := cw.askForAThing(t, "kettle")
	id, _ := out["id"].(string)
	pointer, _ := out["pointer"].(string)
	if id == "" || out["state"] != ownerConsentPending || !strings.Contains(pointer, "/i/") {
		t.Fatalf("the answer does not say what was made: %v", out)
	}
	if shown, _ := out["shown"].([]any); len(shown) != 1 || shown[0] != "Make the thing “kettle”." {
		t.Fatalf("the lines shown are not the act's: %v", out["shown"])
	}
	rec := cw.record(t, id)

	// The bytes served at /i/{token} are exactly the ones kept, and they are
	// what the identifier is the digest of.
	code, _, served := cw.serve(httptest.NewRequest("GET", "/i/"+rec.Token, nil))
	if code != http.StatusOK || served != string(rec.Ask) || askDigest([]byte(served)) != id {
		t.Fatalf("the Ask served is not the one kept: %d %s", code, served)
	}
	// Signed by this Identity Agent's own key.
	var ask ownerConsentAsk
	if err := json.Unmarshal([]byte(served), &ask); err != nil {
		t.Fatal(err)
	}
	identity, _ := cw.s.DataStore.GetIdentity()
	pub, err := login.DecodeVerkey(identity.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := login.VerifyAsk([]byte(served), ask.Sig, pub); err != nil || !ok {
		t.Fatalf("the Ask is not signed by the Identity Agent's own key: %v", err)
	}
	agent := cw.s.thisIdentityAgentsIdentifier()
	if ask.V != "ASK1" || ask.T != ActionOwnerConsent || ask.Agent != agent || ask.SignerOOBI != ask.AgentOOBI ||
		!strings.HasSuffix(ask.AgentOOBI, "/public/oobi/"+agent) || len(ask.To) != 1 || ask.To[0] != cw.owner {
		t.Fatalf("the Ask does not name this Identity Agent and its owner: %+v", ask)
	}
	p := ask.Params
	if p.Act != thingsAct || p.Request.Path != "/api/test-consent/things/kettle" || p.Precondition.State != "state-1" ||
		p.AskedBy.Kind != "controller" || p.AskedBy.AID != cw.ctlAID || p.AskedBy.Label != "the laptop in the study" {
		t.Fatalf("the Ask does not carry the request, its state and who asked: %+v", p)
	}
	if ks, _ := cw.s.ownKeyState(); ks == "" || p.KeyState != ks {
		t.Fatalf("the Ask is not made under this Identity Agent's key state: %q", p.KeyState)
	}

	// The same request again, while the first waits, is refused. (Signed
	// again in the same second, it is the same signature: forgotten here.)
	resetSeenSignatures(t)
	if code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`)); code != http.StatusConflict {
		t.Fatalf("an identical request was asked twice: %d %s", code, raw)
	}
	if st := cw.status(t, id); st["state"] != ownerConsentPending || st["pointer"] != pointer {
		t.Fatalf("how it stands is not said: %v", st)
	}
}

// R2: an AI agent's token never has the owner asked, nor does a stranger.
func TestAnAIAgentCannotHaveTheOwnerAsked(t *testing.T) {
	cw := aConsentWorld(t)
	body := askBody("POST", "/api/test-consent/things/kettle", nil)
	scoped := withResolvedCaller(remote("POST", "/api/owner-consents", body),
		permission.CallerContext{CallerAID: "an-ai-agent", Scopes: []string{"vault.read"}, Remote: true})
	rec := httptest.NewRecorder()
	cw.s.handleAskTheOwner(rec, scoped)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a caller holding a scoped token had the owner asked: %d %s", rec.Code, rec.Body)
	}
	bearer := remote("POST", "/api/owner-consents", body)
	bearer.Header.Set("Authorization", "Bearer an-ai-agents-token")
	if code, _, raw := cw.serve(bearer); code != http.StatusForbidden {
		t.Fatalf("a bearer token had the owner asked: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(remote("POST", "/api/owner-consents", body)); code != http.StatusForbidden {
		t.Fatalf("a stranger had the owner asked: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", body)); code != http.StatusCreated {
		t.Fatalf("the owner could not have themselves asked: %d %s", code, raw)
	}
}

// R4: only a route an act is registered for is asked for.
func TestOnlyARegisteredRouteIsAskedFor(t *testing.T) {
	cw := aConsentWorld(t)
	for _, path := range []string{"/api/test-consent/not-offered", "/api/controllers", "/api/no-such-route", "/api/test-consent/things/a/b",
		"/api/test-consent/things/a%2Fb", "/api/test-consent/things/../../controllers", "/api/test-consent//things/x"} {
		if code, _, raw := cw.controllerAsks(t, "POST", path, nil); code != http.StatusBadRequest {
			t.Fatalf("%s was asked for: %d %s", path, code, raw)
		}
	}
	if code, _, raw := cw.controllerAsks(t, "GET", "/api/test-consent/things/kettle", nil); code != http.StatusBadRequest {
		t.Fatalf("another method on a registered path was asked for: %d %s", code, raw)
	}
}

// R5: no route closed to a controller at any score can be registered, nor an
// act with no wording or state, nor one twice, nor one for a route not served.
func TestNoOwnerOnlyRouteCanBeRegistered(t *testing.T) {
	cw := aConsentWorld(t)
	act := OwnerConsentAct{
		Wording: func(FrozenRequest) ([]string, error) { return []string{"x"}, nil },
		StateOf: func(FrozenRequest) (string, string, error) { return "s", "", nil },
	}
	closed := everyControllerOwnerOnly()
	if len(closed) == 0 {
		t.Fatal("no owner-only routes to try")
	}
	for pattern := range closed {
		if err := cw.s.RegisterOwnerConsentAct(pattern, act); err == nil {
			t.Fatalf("%s, closed to a controller, was registered", pattern)
		}
		// As the gate keys it, with no slash at its end.
		if err := cw.s.RegisterOwnerConsentAct(strings.TrimSuffix(pattern, "/"), act); err == nil || !strings.Contains(err.Error(), "owner's own keys alone") {
			t.Fatalf("%s, closed to a controller, was not refused for that: %v", pattern, err)
		}
	}
	if err := cw.s.RegisterOwnerConsentAct(notOfferedAct, OwnerConsentAct{Wording: act.Wording}); err == nil {
		t.Fatal("an act with no state was registered")
	}
	if err := cw.s.RegisterOwnerConsentAct(thingsAct, act); err == nil {
		t.Fatal("an act was registered twice")
	}
	if err := cw.s.RegisterOwnerConsentAct("POST /api/test-consent/nowhere", act); err == nil {
		t.Fatal("an act for a route nobody serves was registered")
	}
	if err := cw.s.RegisterOwnerConsentAct("/api/test-consent/not-offered", act); err == nil {
		t.Fatal("a pattern with no method was registered")
	}
	if err := cw.s.RegisterOwnerConsentAct(notOfferedAct, act); err != nil {
		t.Fatalf("an act for a route served and open to a controller was refused: %v", err)
	}
}

// R16: a sixth Ask waiting from one controller is refused.
func TestTheSixthWaitingAskFromOneControllerIsRefused(t *testing.T) {
	cw := aConsentWorld(t)
	for i, name := range []string{"one", "two", "three", "four", "five"} {
		if code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/"+name, nil); code != http.StatusCreated {
			t.Fatalf("ask %d was refused: %d %s", i+1, code, raw)
		}
	}
	code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/six", nil)
	if code != http.StatusTooManyRequests || !strings.Contains(raw, "already waiting") {
		t.Fatalf("a sixth waiting ask was taken: %d %s", code, raw)
	}
	// The owner's own are counted apart.
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/six", nil))); code != http.StatusCreated {
		t.Fatalf("the owner was refused for the controller's count: %d %s", code, raw)
	}
}

// R21: an organisation with two owners is not asked for, and is told why.
func TestAnOrganisationWithTwoOwnersIsNotAskedFor(t *testing.T) {
	s := serverWithTwoOwners(t)
	r := chi.NewRouter()
	r.Post("/api/test-consent/things/{name}", func(http.ResponseWriter, *http.Request) {})
	setRouter(s, r)
	if err := s.RegisterOwnerConsentAct(thingsAct, OwnerConsentAct{
		Wording: func(FrozenRequest) ([]string, error) { return []string{"Make a thing."}, nil },
		StateOf: func(FrozenRequest) (string, string, error) { return "s", "", nil },
	}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.handleAskTheOwner(rec, local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/kettle", nil)))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), manyOwnersRefusal) {
		t.Fatalf("an organisation with two owners was asked for, or not told why: %d %s", rec.Code, rec.Body)
	}
}

// What an act shows the owner is held to one screen of plain lines.
func TestAnActsWordsAreHeldToWhatTheOwnerCanRead(t *testing.T) {
	long := strings.Repeat("x", maxOwnerConsentLineLen+1)
	for name, lines := range map[string][]string{
		"none": nil, "nine": make([]string, 9), "an empty line": {" "}, "a long line": {long},
		"a control character": {"Make\u202ethe thing"}, "a newline": {"one\ntwo"},
	} {
		if name == "nine" {
			for i := range lines {
				lines[i] = "a line"
			}
		}
		if err := checkShown(lines); err == nil {
			t.Fatalf("%s was taken", name)
		}
	}
	if err := checkShown([]string{"Make the thing “kettle”."}); err != nil {
		t.Fatal(err)
	}
	if got := labelForTheOwner("a\nlabel   " + strings.Repeat("y", 60)); strings.ContainsAny(got, "\n") || len([]rune(got)) != maxOwnerConsentLabelLen {
		t.Fatalf("a label was not put on one line and cut: %q", got)
	}
}

// keepAsks puts n Asks in the store as made by asker, open or ended. A
// controller that asked for an open one is on the list of machines.
func (cw *consentWorld) keepAsks(t *testing.T, n int, asker func(i int) ownerConsentAskedBy, open bool) {
	t.Helper()
	keyState, err := cw.s.ownKeyState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	granted := map[string]time.Time{}
	for i := 0; open && i < n; i++ {
		by := asker(i)
		if _, done := granted[by.AID]; done || by.Kind == "owner" {
			continue
		}
		g, had, err := cw.s.controllers().Get(by.AID)
		if err == nil && !had {
			g = ControllerGrant{ControllerAID: by.AID, PublicKey: "a key", Label: by.Label, Grade: GradeEnrolled, GrantedAt: now.Add(-24 * time.Hour)}
			err = cw.s.controllers().Put(g)
		}
		if err != nil {
			t.Fatal(err)
		}
		granted[by.AID] = g.GrantedAt
	}
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for i := 0; i < n; i++ {
			rec := &ownerConsentRecord{
				AskerGranted: granted[asker(i).AID],
				ID:           fmt.Sprintf("E%s%05d", map[bool]string{true: "OPEN", false: "DONE"}[open], i), Act: thingsAct, Method: "POST",
				Path: fmt.Sprintf("/api/test-consent/things/kept%d", i), KeyState: keyState, AskedBy: asker(i),
				State: ownerConsentPending, Created: now.Add(time.Duration(i-n) * time.Minute), Expires: now.Add(time.Hour),
			}
			if !open {
				rec.State, rec.Outcome, rec.Closed = ownerConsentClosed, outcomeWithdrawn, rec.Created.Add(time.Second)
			}
			q.records[rec.ID] = rec
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// One controller asking and withdrawing again and again cannot fill what is
// kept: Asks that ended make room for new ones, the oldest first.
func TestAsksThatEndedNeverStopANewOne(t *testing.T) {
	cw := aConsentWorld(t)
	byTheController := func(int) ownerConsentAskedBy {
		return ownerConsentAskedBy{Kind: "controller", AID: cw.ctlAID, Label: "Orders"}
	}
	cw.keepAsks(t, maxOwnerConsentsKept, byTheController, false)
	if code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", nil); code != http.StatusCreated {
		t.Fatalf("a full store of ended Asks stopped a controller asking: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/teapot", nil))); code != http.StatusCreated {
		t.Fatalf("a full store of ended Asks stopped the owner asking: %d %s", code, raw)
	}
	_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		if _, kept := q.records["EDONE00000"]; kept {
			t.Error("the Ask that ended longest ago was kept while a newer one was forgotten")
		}
		if _, kept := q.records[fmt.Sprintf("EDONE%05d", maxOwnerConsentsKept-1)]; !kept {
			t.Error("the Ask that ended last was forgotten first")
		}
		return nil
	})
}

// When the store is full of Asks still open (each asker has at most a few),
// a controller is refused, and the owner still asks.
func TestTheOwnerAsksWhenEveryKeptAskIsStillOpen(t *testing.T) {
	cw := aConsentWorld(t)
	cw.keepAsks(t, maxOwnerConsentsKept, func(i int) ownerConsentAskedBy {
		return ownerConsentAskedBy{Kind: "controller", AID: fmt.Sprintf("ECONTROLLER%04d", i/maxPendingOwnerConsentsPerAsker), Label: "a controller"}
	}, true)
	code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", nil)
	if code != http.StatusServiceUnavailable || !strings.Contains(raw, "too many requests are waiting") {
		t.Fatalf("a controller was let past a store full of open Asks: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/teapot", nil))); code != http.StatusCreated {
		t.Fatalf("controllers' open Asks stopped the owner asking: %d %s", code, raw)
	}
}

// What the owner reads holds no character that is not shown as itself: no
// line or paragraph separator (drawn as a line break), no zero-width or other
// format character, on this organisation's side and on the owner's device.
func TestACharacterThatIsNotShownAsItselfIsNeverShown(t *testing.T) {
	for _, line := range []string{
		"Give “Orders” the capability read.\u2028Remove nothing.",
		"Give “Orders” the capability read.\u2029",
		"Give “Ord\u200bers” the capability read.",
		"Give “Orders\ufeff” the capability read.",
		"Give “Orders\u00ad” the capability read.",
		"Give “Orders\u202e” the capability read.",
		"Give “Orders\x07” the capability read.",
	} {
		if checkShown([]string{line}) == nil {
			t.Errorf("this organisation would show %q", line)
		}
		if readableAsItIs(line) {
			t.Errorf("the owner's device would show %q", line)
		}
	}
	if !readableAsItIs("Give “Orders” the capability read.") || checkShown([]string{"Give “Orders” the capability read."}) != nil {
		t.Fatal("a plain line is refused")
	}
	for _, name := range []string{"kettle\u200b", "ket\u200btle", "\ufeffkettle", "kettle\u2028", "kettle\u2060"} {
		if QuotedLabel(name) != QuotedLabel("kettle") {
			t.Errorf("a name that reads as “kettle” is quoted apart from it: %q", QuotedLabel(name))
		}
		if labelForTheOwner(name) != "kettle" {
			t.Errorf("a controller's label that reads as kettle is kept as %q", labelForTheOwner(name))
		}
	}
}

// A path carrying a line separator or a zero-width character is never
// frozen, nor matched to an act on the owner's device.
func TestAPathWithACharacterThatIsNotShownAsItselfIsNotAskedFor(t *testing.T) {
	cw := aConsentWorld(t)
	for _, path := range []string{"/api/test-consent/things/kettle\u2028Delete-everything", "/api/test-consent/things/ket\u200btle"} {
		if code, _, raw := cw.controllerAsks(t, "POST", path, nil); code != http.StatusBadRequest {
			t.Errorf("a path %q was frozen and asked for: %d %s", path, code, raw)
		}
		if pathMatchesPattern(path, "/api/test-consent/things/{name}") {
			t.Errorf("the owner's device matched %q to an act", path)
		}
	}
}

// A joiner that changes how a living script is drawn is ordinary writing and
// is kept: ZWNJ in a Persian word, ZWJ after a virama in a Sinhala conjunct,
// ZWJ inside an emoji sequence. Anywhere else a joiner draws as nothing, and
// is refused as any other hidden character is, on both sides.
func TestAJoinerIsKeptOnlyWhereItChangesHowTheWordIsDrawn(t *testing.T) {
	cw := aConsentWorld(t)
	for _, name := range []string{
		"می\u200cخواهم",                                       // Persian, ZWNJ between joining letters
		"ශ්\u200dරී",                                          // Sinhala "Sri", ZWJ after the virama
		"क्\u200cष",                                           // Devanagari, ZWNJ after the virama
		"র\u200d্যাব",                                         // Bengali ra with ya-phala and no reph
		"👩\u200d💻",                                            // woman technologist
		"👨\u200d👩\u200d👧",                                     // a family
		"🏳\ufe0f\u200d🌈",                                      // a rainbow flag, through the variation selector
		"👩🏽\u200d💻",                                           // with a skin tone
		"🧑\u200d🤝\u200d🧑", "❤\ufe0f\u200d🔥", "🏴\u200d☠\ufe0f", // whole listed sequences
	} {
		line := "Give " + QuotedLabel(name) + " the capability read."
		if !strings.Contains(QuotedLabel(name), name) {
			t.Errorf("the name %q is quoted as %q, drawn differently from how it was named", name, QuotedLabel(name))
		}
		if checkShown([]string{line}) != nil || !readableAsItIs(line) {
			t.Errorf("a line naming %q is refused", name)
		}
		if labelForTheOwner(name) != name {
			t.Errorf("a controller's label %q is kept as %q", name, labelForTheOwner(name))
		}
		code, out, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/"+name, nil)
		if code != http.StatusCreated {
			t.Errorf("a thing named %q cannot be asked for: %d %s", name, code, raw)
			continue
		}
		// Withdrawn, so the next name is not one more waiting from this controller.
		cw.controllerSends(t, "POST", "/api/owner-consents/"+out["id"].(string)+"/withdraw")
	}
	for _, name := range []string{
		"kettle\u200d", "ket\u200dtle", "\u200dkettle", "\u200ckettle", "kettle\u200c",
		"ශ්\u200d\u200dරී", "👩\u200d\u200d💻", "👩\u200d", "\u200d💻", "می\u200c\u200cخواهم", "ab\u200cc",
		"دا\u200cود",           // after alef, which never joins on its left
		"😀\u200d😀",             // two emoji no listed sequence joins
		"ا\u200cب",             // after alef again, before a letter that joins
		"ক\u200dখ", "র\u200dক", // a joiner elsewhere in Bengali
		"👨\u200d👩", "❤\ufe0f\u200d💋", "🧑\u200d🤝", // only part of a listed sequence
		"د\u200cر", // between two letters that join only on their right
	} {
		line := "Give “" + name + "” the capability read."
		if checkShown([]string{line}) == nil || readableAsItIs(line) {
			t.Errorf("a line holding a joiner that draws as nothing is shown: %q", name)
		}
		// What is quoted holds only joiners that shape the word: of two after
		// a virama, the first is kept and the second dropped.
		if hidesOrMovesText(oneLineOf(name)) {
			t.Errorf("a joiner that draws as nothing is kept in %q", oneLineOf(name))
		}
		if pathMatchesPattern("/api/test-consent/things/"+name, "/api/test-consent/things/{name}") {
			t.Errorf("the owner's device matched a path holding %q to an act", name)
		}
	}
	if QuotedLabel("ket\u200dtle") != QuotedLabel("kettle") || QuotedLabel("kettle\u200c") != QuotedLabel("kettle") {
		t.Error("a name that reads as “kettle” is quoted apart from it")
	}
}

// keepEnded puts an Ask in the store that ended at closed, asked by asker.
func (cw *consentWorld) keepEnded(t *testing.T, id string, asker ownerConsentAskedBy, outcome string, closed time.Time) {
	t.Helper()
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		q.records[id] = &ownerConsentRecord{
			ID: id, Act: thingsAct, Method: "POST", Path: "/api/test-consent/things/" + id, AskedBy: asker,
			State: ownerConsentClosed, Outcome: outcome, Created: closed.Add(-time.Minute), Closed: closed,
			Expires: closed.Add(time.Hour),
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (cw *consentWorld) storeIsFull(t *testing.T) bool {
	t.Helper()
	full := false
	_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		full = len(q.records) >= maxOwnerConsentsKept
		return nil
	})
	return full
}

func (cw *consentWorld) kept(t *testing.T, id string) bool {
	t.Helper()
	held := false
	_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		_, held = q.records[id]
		return nil
	})
	return held
}

// A controller that asks and withdraws again and again, into a full store,
// pushes out its own history and never another controller's outcome that
// ended within the day: that controller can still read how its Ask ended.
// When nothing but others' fresh outcomes is left, the controller is refused
// and the owner still asks.
func TestAControllerAskingAgainAndAgainCannotEraseAnotherControllersFreshOutcome(t *testing.T) {
	cw := aConsentWorld(t)
	now := time.Now().UTC()
	other := func(i int) ownerConsentAskedBy {
		return ownerConsentAskedBy{Kind: "controller", AID: fmt.Sprintf("EOTHER%04d", i), Label: "another"}
	}
	ours := ownerConsentAskedBy{Kind: "controller", AID: cw.ctlAID, Label: "Orders"}
	// The other controller's approved Ask ended five hours ago, before any
	// other kept Ask: the oldest there is.
	cw.keepEnded(t, "EOTHERSDONE", other(0), outcomeDone, now.Add(-5*time.Hour))
	const ownHistory = 3
	for i := 0; i < maxOwnerConsentsKept-1; i++ {
		asker := other(i + 1)
		if i < ownHistory {
			asker = ours
		}
		cw.keepEnded(t, fmt.Sprintf("EKEPT%05d", i), asker, outcomeWithdrawn, now.Add(-time.Duration(maxOwnerConsentsKept-i)*time.Minute))
	}
	for i := 0; i < 2*ownHistory; i++ {
		code, out, raw := cw.controllerAsks(t, "POST", fmt.Sprintf("/api/test-consent/things/again%d", i), nil)
		if code != http.StatusCreated {
			t.Fatalf("ask %d: a controller with its own history to push out was refused: %d %s", i, code, raw)
		}
		if code, _, raw := cw.controllerSends(t, "POST", "/api/owner-consents/"+out["id"].(string)+"/withdraw"); code != http.StatusOK {
			t.Fatalf("withdraw %d: %d %s", i, code, raw)
		}
	}
	if !cw.kept(t, "EOTHERSDONE") {
		t.Fatal("another controller's approved Ask, ended within the day, was forgotten to make room for this controller")
	}
	for i := ownHistory; i < maxOwnerConsentsKept-1; i++ {
		if !cw.kept(t, fmt.Sprintf("EKEPT%05d", i)) {
			t.Fatalf("another controller's Ask EKEPT%05d was forgotten", i)
		}
	}

	// Now the store holds only others' outcomes from within the day: the
	// controller's own history is gone, and there is nothing it may push out.
	_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for id, rec := range q.records {
			if rec.AskedBy.AID == ours.AID {
				delete(q.records, id)
			}
		}
		return nil
	})
	for i := 0; !cw.storeIsFull(t); i++ {
		cw.keepEnded(t, fmt.Sprintf("EOTHERLATE%03d", i), other(1000+i), outcomeWithdrawn, now)
	}
	code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/and-again", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("a controller pushed out what is not its own: %d %s", code, raw)
	}
	if !cw.kept(t, "EOTHERSDONE") {
		t.Fatal("another controller's approved Ask was forgotten")
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/teapot", nil))); code != http.StatusCreated {
		t.Fatalf("the owner could not ask: %d %s", code, raw)
	}
}

// When this Identity Agent's key state cannot be read, a full store forgets
// nothing: an Ask still open must not read as void, and be forgotten, because
// of one failed read. The new Ask is refused, the owner's too.
func TestAFullStoreForgetsNothingWhenTheKeyStateCannotBeRead(t *testing.T) {
	cw := aConsentWorld(t)
	cw.keepAsks(t, maxOwnerConsentsKept, func(i int) ownerConsentAskedBy {
		return ownerConsentAskedBy{Kind: "controller", AID: fmt.Sprintf("ECONTROLLER%04d", i/maxPendingOwnerConsentsPerAsker), Label: "a controller"}
	}, true)
	before := readOwnKeyState
	readOwnKeyState = func(*CoreServer) (string, error) { return "", errors.New("the key log cannot be read") }
	t.Cleanup(func() { readOwnKeyState = before })
	if code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("a controller's Ask was taken with the key state unread: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/teapot", nil))); code != http.StatusServiceUnavailable {
		t.Fatalf("the owner's Ask was taken with the key state unread: %d %s", code, raw)
	}
	for i := 0; i < maxOwnerConsentsKept; i++ {
		if !cw.kept(t, fmt.Sprintf("EOPEN%05d", i)) {
			t.Fatalf("an open Ask was forgotten because the key state could not be read")
		}
	}
}

// A name holding a quotation mark, or anything that reads as one, cannot
// close its own quote and read as words of the sentence it is shown in:
// inside the quotes, every mark that reads as a double quote, and every run of
// marks that reads as one, is a single apostrophe. One apostrophe is kept.
func TestANameCannotCloseItsOwnQuote(t *testing.T) {
	for _, name := range []string{
		"Ada” is given nothing new. “Ada", `Ada" is given nothing new. "Ada`, "Ada„ x ‟Ada",
		"Ada» x «Ada", "Ada› x ‹Ada", "Ada＂ x 〝Ada〞", "Ada″",
		"Adaˮ x ˮAda", "Ada’’ x ‘‘Ada", "Ada'' x ''Ada", "Adaʺ x", "Ada״ x", "Ada❞ x ❝Ada",
		"Ada〃 x", "Ada⹂ x", "Ada🙸 x", "Ada'\" x", "Ada′′ x",
	} {
		quoted := QuotedLabel(name)
		inside := []rune(strings.TrimSuffix(strings.TrimPrefix(quoted, "“"), "”"))
		for i, c := range inside {
			if setupfile.ReadsAsDoubleQuote(c) {
				t.Errorf("the name %q can end its own quote: %s", name, quoted)
			}
			if i > 0 && setupfile.ReadsAsSingleQuote(c) && setupfile.ReadsAsSingleQuote(inside[i-1]) {
				t.Errorf("the name %q keeps two single quotes together: %s", name, quoted)
			}
		}
	}
	for name, want := range map[string]string{
		"Rob's kettle":                      "“Rob's kettle”",
		"Rob’s kettle":                      "“Rob’s kettle”",
		"Ada” is given nothing new. “Ada":   "“Ada' is given nothing new. 'Ada”",
		"Ada’’ is given nothing new. ‘‘Ada": "“Ada' is given nothing new. 'Ada”",
		"ייִדיש":                            "“ייִדיש”", // the Hebrew yod is a letter, not a quote
	} {
		if got := QuotedLabel(name); got != want {
			t.Errorf("QuotedLabel(%q) = %s, want %s", name, got, want)
		}
	}
}

// A caller that asks again for exactly a request it already has waiting is
// refused as before, and given back that Ask (its id, pointer, expiry, lines
// and state), so its screen can show the code again or withdraw it. Another
// caller asking for the identical request learns nothing of an Ask that is
// not its own.
func TestAskingAgainForTheSameRequestGivesBackYourOwnAskOnly(t *testing.T) {
	resetSeenSignatures(t)
	cw := aConsentWorld(t)
	first := cw.askForAThing(t, "kettle")
	// Signed in the same second as the first ask, so the same signature: the
	// memory of spent signatures is cleared, as a second later it would be new.
	resetSeenSignatures(t)
	code, again, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`))
	if code != http.StatusConflict || !strings.Contains(raw, "already being asked") {
		t.Fatalf("asking again was not refused as a repeat: %d %s", code, raw)
	}
	for _, k := range []string{"id", "pointer", "expires", "state"} {
		if again[k] != first[k] {
			t.Errorf("the repeat gives back %s %v, the Ask has %v", k, again[k], first[k])
		}
	}
	if fmt.Sprint(again["shown"]) != fmt.Sprint(first["shown"]) {
		t.Errorf("the repeat gives back lines %v, the Ask shows %v", again["shown"], first["shown"])
	}

	// Another controller the owner authorised, asking for the identical request.
	otherSeed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)
	otherAID := iacrypto.NonTransferableAIDQB64(otherPub)
	if _, err := cw.s.controllers().Grant(ControllerGrant{ControllerAID: otherAID, PublicKey: iacrypto.VerkeyQB64(otherPub),
		Label: "the front desk", Grade: GradeEnrolled, ApprovalNote: "locked"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	g, _, _ := cw.s.controllers().Get(otherAID)
	if _, err := cw.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	code, theirs, raw := cw.serve(asThatMachineTo(t, cw.s.thisIdentityAgentsIdentifier(), otherAID, "POST", "/api/owner-consents",
		askBody("POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`)), otherSeed, "", time.Time{}))
	if code != http.StatusConflict {
		t.Fatalf("another controller's identical ask: %d %s", code, raw)
	}
	for _, k := range []string{"id", "pointer", "expires", "shown", "state"} {
		if _, told := theirs[k]; told {
			t.Errorf("another controller was told the Ask's %s: %s", k, raw)
		}
	}
	// And the owner, who did not ask it either.
	code, _, raw = cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`))))
	if code != http.StatusConflict || strings.Contains(raw, `"pointer"`) {
		t.Fatalf("the owner's identical ask: %d %s", code, raw)
	}
}

// One controller that fills the store with its own fresh ended Asks (asking
// and withdrawing again and again) does not keep another controller from
// asking: past its share, its own history is forgotten first, however fresh.
// Another controller's fresh outcome, within its share, is still kept.
func TestOneControllersHistoryDoesNotKeepAnotherFromAsking(t *testing.T) {
	cw := aConsentWorld(t)
	noisy := ownerConsentAskedBy{Kind: "controller", AID: "ENOISYCONTROLLER", Label: "noisy"}
	cw.keepAsks(t, maxOwnerConsentsKept-1, func(int) ownerConsentAskedBy { return noisy }, false)
	cw.keepEnded(t, "EQUIETDONE", ownerConsentAskedBy{Kind: "controller", AID: "EQUIETCONTROLLER", Label: "quiet"},
		outcomeDone, time.Now().UTC().Add(-time.Hour))
	if code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", nil); code != http.StatusCreated {
		t.Fatalf("one controller's history kept another from asking: %d %s", code, raw)
	}
	if !cw.kept(t, "EQUIETDONE") {
		t.Fatal("a quiet controller's fresh outcome was forgotten for a noisy one's")
	}
	if cw.kept(t, "EDONE00000") {
		t.Fatal("the noisy controller's oldest ended Ask was kept while it held more than its share")
	}
}

// An asker that asks again for exactly its waiting request after what the
// request changes has moved (a grant widened since, say) gets a new Ask, made
// against the state as it is now, and the old one, which could never be
// approved and would show the owner what is no longer true, is closed as
// withdrawn.
func TestAskingAgainAfterTheStateMovedReplacesTheStaleAsk(t *testing.T) {
	resetSeenSignatures(t)
	cw := aConsentWorld(t)
	first := cw.askForAThing(t, "kettle")
	cw.mu.Lock()
	cw.state = "state-2"
	cw.mu.Unlock()
	resetSeenSignatures(t)
	code, again, raw := cw.controllerAsks(t, "POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`))
	if code != http.StatusCreated {
		t.Fatalf("asking again after the state moved did not make a new Ask: %d %s", code, raw)
	}
	if again["id"] == first["id"] {
		t.Fatal("the stale Ask was handed back")
	}
	old := cw.record(t, first["id"].(string))
	if old.State != ownerConsentClosed || old.Outcome != outcomeWithdrawn || !strings.Contains(old.Reason, "replaced") {
		t.Fatalf("the stale Ask was not closed as replaced: %s %s %q", old.State, old.Outcome, old.Reason)
	}
	if fresh := cw.record(t, again["id"].(string)); fresh.Precondition.State != "state-2" {
		t.Fatalf("the new Ask was made against %q", fresh.Precondition.State)
	}
}

// A character newer than the Unicode version text is judged by (an emoji
// added since, say) is shown as the replacement mark, never dropped: a name
// holding one is not quoted as the name without it. In a path it is refused.
func TestACharacterNewerThanThePinnedUnicodeIsShownAsUnknown(t *testing.T) {
	const newer = "\U0001FAE9" // face with bags under the eyes, Unicode 16.0
	if QuotedLabel("Ada"+newer) == QuotedLabel("Ada") {
		t.Fatalf("a name holding a newer character is quoted as the name without it: %s", QuotedLabel("Ada"+newer))
	}
	if got := QuotedLabel(newer); got != "“�”" {
		t.Fatalf("a newer character is quoted as %s", got)
	}
	if line := "Give " + QuotedLabel("Ada"+newer) + " the capability read."; checkShown([]string{line}) != nil || !readableAsItIs(line) {
		t.Fatalf("a line naming it with the replacement mark is refused: %q", line)
	}
	if pathMatchesPattern("/api/test-consent/things/Ada"+newer, "/api/test-consent/things/{name}") {
		t.Fatal("the owner's device matched a path holding a character it cannot judge")
	}
}

// An act whose words for one request hold a character the owner cannot be
// shown as it is (a no-break space from a name it did not quote) is refused
// for that request as 400, and nothing is asked: not a fault of this
// Identity Agent.
func TestAnActsWordsTheOwnerCannotBeShownRefuseTheRequest(t *testing.T) {
	cw := aConsentWorld(t)
	const act = "POST /api/test-consent/spaced/{name}"
	cw.s.MountExtraRoutes(func(r chi.Router) {
		r.Post("/test-consent/spaced/{name}", func(w http.ResponseWriter, r *http.Request) {})
	})
	rebuildRouter(cw.s)
	if err := cw.s.RegisterOwnerConsentAct(act, OwnerConsentAct{
		Wording: func(f FrozenRequest) ([]string, error) {
			return []string{"Make the thing " + f.Params["name"] + "."}, nil
		},
		StateOf: func(FrozenRequest) (string, string, error) { return "", "nothing it changes can move", nil },
	}); err != nil {
		t.Fatal(err)
	}
	code, _, raw := cw.controllerAsks(t, "POST", "/api/test-consent/spaced/kettle", nil)
	if code != http.StatusBadRequest || !strings.Contains(raw, "wording") {
		t.Fatalf("an act's words holding a no-break space: %d %s", code, raw)
	}
	_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		if len(q.records) != 0 {
			t.Errorf("%d Asks were kept for a request that was refused", len(q.records))
		}
		return nil
	})
}
