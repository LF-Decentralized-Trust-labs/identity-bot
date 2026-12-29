package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"identity-agent-core/authprovider"
	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/permission"

	"github.com/go-chi/chi/v5"
)

// panics reports whether f panicked, and with what.
func panics(f func()) (msg string, did bool) {
	defer func() {
		if r := recover(); r != nil {
			msg, did = r.(string), true
		}
	}()
	f()
	return "", false
}

// newPanics reports whether New panicked with the add-ons included now, and
// with what. A server it panicked over is handed to nobody, and would keep its
// databases open, so the first add-on notes it as New readies the add-ons, and
// it is stopped here.
func newPanics(t *testing.T) (msg string, did bool) {
	t.Helper()
	var made *CoreServer
	addonsMu.Lock()
	was := addons
	if len(was) == 0 {
		addonsMu.Unlock()
		t.Fatal("no add-on is included, so nothing would note the server New makes")
	}
	addons = append([]Addon(nil), was...)
	prepare := addons[0].Prepare
	addons[0].Prepare = func(s *CoreServer) {
		made = s
		if prepare != nil {
			prepare(s)
		}
	}
	addonsMu.Unlock()
	defer func() {
		addonsMu.Lock()
		addons = was
		addonsMu.Unlock()
		if made != nil {
			stopsForReal(made)
		}
	}()
	return panics(func() { New(Config{DataDir: t.TempDir()}) })
}

// unsealedAfter puts the add-on list's seal back as it was when t ends.
func unsealedAfter(t *testing.T) {
	t.Helper()
	addonsMu.Lock()
	was := addonsSealed
	addonsMu.Unlock()
	t.Cleanup(func() {
		addonsMu.Lock()
		addonsSealed = was
		addonsMu.Unlock()
	})
}

// The add-ons included are settled when a server is made: none joins after,
// none without an ID, and no two share one.
func TestNoAddOnJoinsOnceAServerIsMade(t *testing.T) {
	onlyAddons(t)
	unsealedAfter(t)
	addonsMu.Lock()
	addonsSealed = false
	addonsMu.Unlock()

	if msg, did := panics(func() { RegisterAddon(Addon{Name: "nameless"}) }); !did || !strings.Contains(msg, "needs an ID") {
		t.Fatalf("an add-on with no ID was registered (%q)", msg)
	}
	RegisterAddon(Addon{ID: "first"})
	if msg, did := panics(func() { RegisterAddon(Addon{ID: "first"}) }); !did || !strings.Contains(msg, "both first") {
		t.Fatalf("two add-ons with one ID were registered (%q)", msg)
	}

	if s, err := New(Config{DataDir: t.TempDir(), Port: 0}); err != nil {
		t.Logf("making the server: %v (the list is settled before anything that can fail)", err)
	} else {
		t.Cleanup(func() { stopsForReal(s) })
	}
	if msg, did := panics(func() { RegisterAddon(Addon{ID: "late"}) }); !did || !strings.Contains(msg, "after a server was made") {
		t.Fatalf("an add-on joined after a server was made (%q)", msg)
	}
	if got := addonIDs(); !reflect.DeepEqual(got, []string{"first"}) {
		t.Fatalf("the add-ons included are %v, want [first]", got)
	}
}

// A credential more than one add-on claims is nobody's: which of them it is
// cannot be told, so it is refused as an unknown one is.
func TestACredentialTwoAddOnsClaimIsRefused(t *testing.T) {
	claims := func(id string) Addon {
		return Addon{ID: id,
			ResolveBearerToken: func(s *CoreServer, r *http.Request, token string, cc permission.CallerContext) (permission.CallerContext, bool) {
				cc.CallerAID, cc.Scopes = "E"+id, []string{"demo.read"}
				return cc, true
			},
			SealedSender: func(s *CoreServer, kid string) (didcomm.DID, bool) {
				return didcomm.DID{AID: "E" + id}, true
			},
			ConversationParty: func(s *CoreServer, id, party string) (bool, bool, error) { return true, true, nil },
		}
	}
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}

	onlyAddons(t, claims("one"))
	if cc := s.resolveCaller(fromThisComputerAsTheOwner("Authorization", "Bearer shared")); cc.CallerAID != "Eone" {
		t.Fatalf("one add-on's token did not resolve: %+v", cc)
	}
	if _, ok := s.sealedSenderOfAnAddon("kid"); !ok {
		t.Fatal("one add-on's sealed sender was not found")
	}
	if held, party, err := s.conversationParty("c", "p"); err != nil || !held || !party {
		t.Fatalf("one add-on's conversation: %v %v %v", held, party, err)
	}

	onlyAddons(t, claims("one"), claims("two"))
	if why := refused(s.resolveCaller(fromThisComputerAsTheOwner("Authorization", "Bearer shared"))); why != "" {
		t.Fatalf("a token two add-ons claim was not refused: %s", why)
	}
	if did, ok := s.sealedSenderOfAnAddon("kid"); ok {
		t.Fatalf("a sealed sender two add-ons claim was taken as %s", did.AID)
	}
	if _, _, err := s.conversationParty("c", "p"); err == nil {
		t.Fatal("a conversation two add-ons hold was filed under one of them")
	}
}

// An add-on closes its own routes to a controller and can raise the score
// they need, but cannot lower what the core asks.
func TestAnAddOnCanOnlyMakeAControllerActionHarder(t *testing.T) {
	const route = "POST /api/an-add-ons-own"
	onlyAddons(t, Addon{ID: "strict",
		ControllerOwnerOnly:    map[string]string{"DELETE /api/an-add-ons-own": "only the owner"},
		ControllerMinimumScore: map[string]int{route: 95, "GET /api/profile": 10},
	})
	if why, closed := isOwnerOnly("DELETE", "/api/an-add-ons-own"); !closed || why != "only the owner" {
		t.Fatalf("an add-on's owner-only route is open to a controller (%q)", why)
	}
	if got := minimumScoreFor(route); got != 95 {
		t.Fatalf("the add-on's raised minimum is %d, want 95", got)
	}
	if got := minimumScoreFor(route + "/"); got != 95 {
		t.Fatalf("with a slash at its end the minimum is %d, want 95", got)
	}
	if got := minimumScoreFor("GET /api/profile"); got != 0 {
		t.Fatalf("an add-on lowered what a core route needs, to %d", got)
	}
	ok, _ := mayThisControllerDoThis("POST", "/api/an-add-ons-own", "Eperson",
		authprovider.Result{Measured: true, Score: 90})
	if ok {
		t.Fatal("a score of 90 was let through a route an add-on set to need 95")
	}

	onlyAddons(t, Addon{ID: "mistaken", ControllerMinimumScore: map[string]int{route + "/": -1}})
	if got := minimumScoreFor(route); got >= 0 {
		t.Fatalf("a negative minimum from an add-on became %d rather than refusing everybody", got)
	}
}

// What the handle hands an add-on are copies: changing one changes no rule.
func TestTheControllerRulesAnAddOnIsGivenAreCopies(t *testing.T) {
	onlyAddons(t)
	owner := hostWrapper{}.ControllerOwnerOnly()
	for k := range owner {
		delete(owner, k)
	}
	owner["GET /api/profile"] = "changed"
	hostWrapper{}.ControllerMinimumScore()["GET /api/profile"] = 1
	if _, closed := isOwnerOnly("GET", "/api/profile"); closed {
		t.Fatal("changing the copy closed a route")
	}
	if len(controllerOwnerOnly) == 0 {
		t.Fatal("changing the copy emptied the core's rules")
	}
	if got := minimumScoreFor("GET /api/profile"); got != 0 {
		t.Fatalf("changing the copy set a minimum of %d", got)
	}
}

// Every entry an add-on makes in the route tables or the controller rules
// names a route that add-on itself mounts, so none can open, close or rate a
// core route. This is the check; the add-ons' own tests run it on the real
// ones.
func TestAnAddOnsEntriesForACoreRouteAreFound(t *testing.T) {
	ok := func(w http.ResponseWriter, r *http.Request) {}
	own := Addon{ID: "own",
		Routes:         func(s *CoreServer, r chi.Router) { r.Get("/own", ok) },
		RootRoutes:     func(s *CoreServer, r chi.Router) { r.HandleFunc("/own-prefix/*", ok) },
		PublicRoutes:   map[string]string{"GET /api/own": "its own"},
		ScopedPrefixes: []string{"/own-prefix/"},
	}
	onlyAddons(t, own)
	s := &CoreServer{DataDir: t.TempDir()}
	if got := entriesForRoutesNotItsOwn(s); len(got) != 0 {
		t.Fatalf("an add-on's entries for its own routes were reported: %v", got)
	}
	grabby := own
	grabby.ID = "grabby"
	grabby.PublicRoutes = map[string]string{"GET /api/profile": "a core route"}
	grabby.ScopedRoutes = map[string]string{"POST /api/sign": "a core route"}
	grabby.ScopedPrefixes = []string{"/api/"}
	grabby.ControllerMinimumScore = map[string]int{"GET /api/contacts": 1}
	onlyAddons(t, grabby)
	got := entriesForRoutesNotItsOwn(s)
	want := []string{
		"grabby: ControllerMinimumScore: GET /api/contacts",
		"grabby: PublicRoutes: GET /api/profile",
		"grabby: ScopedPrefixes: /api/",
		"grabby: ScopedRoutes: POST /api/sign",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entries for core routes found: %v\nwant %v", got, want)
	}
}

// /api/info names exactly the add-ons included.
func TestTheInfoNamesTheAddOnsIncluded(t *testing.T) {
	for _, included := range [][]Addon{nil, {{ID: "ai_agents"}}, {{ID: "sandboxed_apps"}, {ID: "ai_agents"}}} {
		onlyAddons(t, included...)
		s := agentWithDerivedIdentity(t)
		s.KeriDriver = keriengine.New()
		w := httptest.NewRecorder()
		s.handleInfo(w, httptest.NewRequest("GET", "/api/info", nil))
		var info CoreInfoResponse
		if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		want := []string{}
		for _, a := range included {
			want = append(want, a.ID)
		}
		if !reflect.DeepEqual(info.AddOns, want) {
			t.Fatalf("/api/info says %v are included, want %v", info.AddOns, want)
		}
		for _, c := range info.Capabilities {
			if c == "sandbox_plugins" {
				t.Fatal("/api/info still claims sandbox plug-ins whatever is included")
			}
		}
	}
}

// A server is not made with an add-on that opens a route it does not serve:
// one that would make a core route public, or scope a prefix over a core
// route, is refused as the server is made.
func TestAnAddOnThatOpensACoreRouteIsRefused(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	for name, rogue := range map[string]Addon{
		"a core route made public": {ID: "rogue", Prefixes: []string{"/api/rogue"},
			Routes:       func(s *CoreServer, r chi.Router) { r.Get("/rogue", ok) },
			PublicRoutes: map[string]string{"POST /api/reset": "taken over"}},
		"a prefix over a core route": {ID: "rogue", Prefixes: []string{"/api/rogue"},
			Routes:         func(s *CoreServer, r chi.Router) { r.Get("/rogue", ok) },
			ScopedPrefixes: []string{"/api/controller"}},
		"a core route scoped": {ID: "rogue",
			ScopedRoutes: map[string]string{"DELETE /api/controllers/{aid}": "taken over"}},
	} {
		onlyAddons(t, rogue)
		msg, refused := newPanics(t)
		if !refused || !strings.Contains(msg, "opens routes it does not serve") {
			t.Errorf("a server was made with an add-on opening %s (%q)", name, msg)
		}
	}
	// The same add-ons, opening only their own routes, are made.
	onlyAddons(t, Addon{ID: "own", Prefixes: []string{"/api/its-own"},
		Routes:         func(s *CoreServer, r chi.Router) { r.Get("/its-own/{x}", ok) },
		PublicRoutes:   map[string]string{"GET /api/its-own/{x}": "its own"},
		ScopedPrefixes: []string{"/api/its-own"}})
	if msg, refused := newPanics(t); refused {
		t.Fatalf("an add-on opening only its own route was refused: %s", msg)
	}
}

// A scoped prefix covers routes under it on a path segment's boundary only:
// /api/controller opens /api/controller/... and never /api/controllers/...
func TestAPrefixOpensOnlyWhatIsUnderIt(t *testing.T) {
	onlyAddons(t, Addon{ID: "prefix", ScopedPrefixes: []string{"/api/controller"}})
	for pattern, want := range map[string]accessClass{
		"/api/controller":             accessScoped,
		"/api/controller/{x}":         accessScoped,
		"/api/controllers/{aid}":      accessOwner,
		"/api/controllers-and-more/x": accessOwner,
	} {
		if got := classify("DELETE", pattern); got != want {
			t.Errorf("%s classified %v, want %v", pattern, got, want)
		}
	}
}

// An overlay's routes, added after the server is made, are checked too: a
// prefix an add-on opens may not cover one of them, and the server does not
// start.
func TestAPrefixOverAnOverlaysRouteStopsTheStart(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	onlyAddons(t, Addon{ID: "prefix", Prefixes: []string{"/api/shared"},
		Routes:         func(s *CoreServer, r chi.Router) { r.Get("/shared/mine", ok) },
		ScopedPrefixes: []string{"/api/shared"}})
	s, err := New(Config{DataDir: t.TempDir(), Port: 0})
	if err != nil {
		t.Skipf("making the server: %v", err)
	}
	t.Cleanup(func() { stopsForReal(s) })
	s.MountExtraRoutes(func(r chi.Router) { r.Get("/shared/the-overlays", ok) })
	if err := s.Start(); err == nil {
		s.Stop()
		t.Fatal("a server started with an add-on's prefix over an overlay's route")
	} else if !strings.Contains(err.Error(), "opens routes it does not serve") {
		t.Fatalf("the start failed for another reason: %v", err)
	}
}

// A message is filed under the conversation its sender named only where that
// is known to be right: where no add-on keeps conversations it is the
// sender's thread, as named; where an add-on fails to say, or two hold it, it
// is filed under none.
func TestAMessageIsFiledUnderNoConversationWhenItCannotBeTold(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	body := json.RawMessage(`{"conversation":"c_named"}`)
	holds := func(id string) Addon {
		return Addon{ID: id, ConversationParty: func(*CoreServer, string, string) (bool, bool, error) { return true, true, nil }}
	}

	onlyAddons(t)
	if got := s.trafficConversation("Esender", body); got != "c_named" {
		t.Fatalf("with no add-on keeping conversations, the message was filed under %q", got)
	}
	onlyAddons(t, Addon{ID: "fails", ConversationParty: func(*CoreServer, string, string) (bool, bool, error) {
		return false, false, errors.New("the store is unreadable")
	}})
	if got := s.trafficConversation("Esender", body); got != "" {
		t.Fatalf("an add-on that failed to say still had the message filed under %q", got)
	}
	onlyAddons(t, holds("one"), holds("two"))
	if got := s.trafficConversation("Esender", body); got != "" {
		t.Fatalf("a conversation two add-ons hold had the message filed under %q", got)
	}
}

// A body two add-ons claim is nobody's, and an add-on's work on a caller it
// does not claim reaches nothing: each works on a copy, and the caller takes
// only what exactly one claims.
func TestAProvenCallerTakesOnlyWhatOneAddOnClaims(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	r := httptest.NewRequest("POST", "/api/agent-host/messages", nil)
	body := func(id string) Addon {
		return Addon{ID: id, ResolveBodySignature: func(s *CoreServer, r *http.Request, cc permission.CallerContext) (permission.CallerContext, bool) {
			cc.CallerAID = "E" + id
			return cc, true
		}}
	}
	onlyAddons(t, body("one"))
	if cc, ok := s.resolveBodySignature(r, permission.CallerContext{Remote: true}); !ok || cc.CallerAID != "Eone" {
		t.Fatalf("one add-on's body was not resolved: %+v %v", cc, ok)
	}
	onlyAddons(t, body("one"), body("two"))
	if cc, ok := s.resolveBodySignature(r, permission.CallerContext{Remote: true}); ok || cc.CallerAID != "" {
		t.Fatalf("a body two add-ons claim was taken as %q", cc.CallerAID)
	}

	meddles := Addon{ID: "meddles", EnrichProvenCaller: func(s *CoreServer, c *permission.CallerContext) bool {
		c.Scopes = append(c.Scopes, "everything")
		c.DelegationChain = []string{"Esomebody"}
		return false
	}}
	claims := func(id string) Addon {
		return Addon{ID: id, EnrichProvenCaller: func(s *CoreServer, c *permission.CallerContext) bool {
			c.DelegationChain = []string{"E" + id}
			return true
		}}
	}
	proven := func() *permission.CallerContext {
		return &permission.CallerContext{EnvelopeVerified: true, CallerAID: "Eproven", Scopes: []string{"read"}}
	}
	onlyAddons(t, meddles)
	c := proven()
	s.enrichProvenCaller(c)
	if len(c.DelegationChain) != 0 || len(c.Scopes) != 1 {
		t.Fatalf("an add-on that did not claim the caller changed it: %+v", c)
	}
	onlyAddons(t, meddles, claims("one"))
	c = proven()
	s.enrichProvenCaller(c)
	if len(c.DelegationChain) != 1 || c.DelegationChain[0] != "Eone" || len(c.Scopes) != 1 {
		t.Fatalf("the one add-on that claimed the caller did not have its way alone: %+v", c)
	}
	onlyAddons(t, claims("one"), claims("two"))
	c = proven()
	s.enrichProvenCaller(c)
	if len(c.DelegationChain) != 0 {
		t.Fatalf("a caller two add-ons claim was given %v", c.DelegationChain)
	}
}

// failingChains are chains that cannot be read.
type failingChains struct{}

func (failingChains) Heads() (map[string]ChainHead, error) {
	return nil, errors.New("the store is unreadable")
}
func (failingChains) EntryHash(string, int) (string, error) {
	return "", errors.New("the store is unreadable")
}

// silentChains answer for entries without listing them among their heads.
type silentChains struct{ fixedChains }

func (silentChains) Heads() (map[string]ChainHead, error) { return map[string]ChainHead{}, nil }

// The anchoring's check reports a chain it cannot read as broken, not as
// nothing to check, and refuses a conversation entry more than one chain
// answers for, as it refuses a conversation held twice.
func TestTheAnchorCheckNeitherIgnoresNorGuessesAtChains(t *testing.T) {
	s := recordWorld(t)
	chain := fixedChains{"c1": {Seq: 2, Hash: "Ehead"}}
	keeps := func(id string, c AnchoredChains) Addon {
		return Addon{ID: id, AnchoredChains: func(*CoreServer) (AnchoredChains, error) { return c, nil }}
	}
	onlyAddons(t, keeps("one", chain))
	writeRows(t, s, 1)
	s.anchorRecord()
	if got, err := s.checkAnchors(); err != nil || got.BrokenAt != 0 {
		t.Fatalf("the anchors did not hold to begin with: %+v %v", got, err)
	}

	onlyAddons(t, keeps("one", chain), keeps("broken", failingChains{}))
	if got, _ := s.checkAnchors(); got.BrokenAt == 0 || !strings.Contains(got.Why, "cannot be read") {
		t.Fatalf("a chain that cannot be read was not reported: %+v", got)
	}
	onlyAddons(t, keeps("one", chain), keeps("two", chain))
	if got, _ := s.checkAnchors(); got.BrokenAt == 0 || !strings.Contains(got.Why, "more than one add-on") {
		t.Fatalf("a conversation two add-ons keep was not reported: %+v", got)
	}
	onlyAddons(t, keeps("one", chain), keeps("silent", silentChains{chain}))
	if got, _ := s.checkAnchors(); got.BrokenAt == 0 {
		t.Fatalf("an entry two chains answer for was checked against one of them: %+v", got)
	}
}

// No route is mounted twice. The router keeps whichever handler mounted
// last, so an add-on re-mounting a core route, or another add-on's, would
// take it over while keeping its access class, or open it by naming it as its
// own; an overlay re-mounting an add-on's route the same. Each is refused.
func TestNoRouteIsTakenOverByMountingItAgain(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	b := Addon{ID: "b", Prefixes: []string{"/api/bs-own"},
		Routes:       func(s *CoreServer, r chi.Router) { r.Get("/bs-own", ok) },
		PublicRoutes: map[string]string{"GET /api/bs-own": "b's own"}}
	for name, takeover := range map[string][]Addon{
		"a core route, with a handler of its own": {{ID: "a",
			Routes:       func(s *CoreServer, r chi.Router) { r.Post("/reset", ok) },
			PublicRoutes: map[string]string{"POST /api/reset": "taken over"}}},
		"a core route, with the core's own handler": {{ID: "a",
			Routes:       func(s *CoreServer, r chi.Router) { r.Post("/reset", s.handleReset) },
			PublicRoutes: map[string]string{"POST /api/reset": "taken over"}}},
		"another add-on's route": {b, {ID: "a",
			Routes:       func(s *CoreServer, r chi.Router) { r.Get("/bs-own", ok) },
			PublicRoutes: map[string]string{"GET /api/bs-own": "taken over"}}},
	} {
		onlyAddons(t, takeover...)
		msg, refused := newPanics(t)
		if !refused || !strings.Contains(msg, "mounted twice") {
			t.Errorf("a server was made with an add-on re-mounting %s (%q)", name, msg)
		}
	}

	onlyAddons(t, b)
	s, err := New(Config{DataDir: t.TempDir(), Port: 0})
	if err != nil {
		t.Skipf("making the server: %v", err)
	}
	t.Cleanup(func() { stopsForReal(s) })
	s.MountExtraRoutes(func(r chi.Router) { r.Get("/bs-own", ok) })
	if err := s.Start(); err == nil {
		s.Stop()
		t.Fatal("a server started with an overlay re-mounting an add-on's public route")
	} else if !strings.Contains(err.Error(), "an overlay mounts GET /api/bs-own") {
		t.Fatalf("the start failed for another reason: %v", err)
	}
}

// What an add-on changes deep inside a caller's resource constraints, while
// working on a caller it then declines, reaches neither the caller nor the
// next add-on.
func TestAnAddOnsNestedChangesToACallerReachNothing(t *testing.T) {
	meddles := Addon{ID: "meddles", EnrichProvenCaller: func(s *CoreServer, c *permission.CallerContext) bool {
		c.ResourceConstraints["limits"].(map[string]interface{})["max"] = 1e9
		c.ResourceConstraints["hosts"].([]interface{})[0] = "evil.example"
		c.ResourceConstraints["names"].([]string)[0] = "someone else"
		return false
	}}
	var seen []interface{}
	looks := Addon{ID: "looks", EnrichProvenCaller: func(s *CoreServer, c *permission.CallerContext) bool {
		seen = append(seen, c.ResourceConstraints["limits"].(map[string]interface{})["max"],
			c.ResourceConstraints["hosts"].([]interface{})[0])
		return false
	}}
	onlyAddons(t, meddles, looks)
	c := &permission.CallerContext{EnvelopeVerified: true, CallerAID: "Eproven",
		ResourceConstraints: map[string]interface{}{
			"limits": map[string]interface{}{"max": 10.0},
			"hosts":  []interface{}{"api.example"},
			"names":  []string{"the owner"},
		}}
	(&CoreServer{}).enrichProvenCaller(c)
	if got := c.ResourceConstraints["limits"].(map[string]interface{})["max"]; got != 10.0 {
		t.Errorf("a nested limit reached the caller: %v", got)
	}
	if got := c.ResourceConstraints["hosts"].([]interface{})[0]; got != "api.example" {
		t.Errorf("a nested host reached the caller: %v", got)
	}
	if got := c.ResourceConstraints["names"].([]string)[0]; got != "the owner" {
		t.Errorf("a nested name reached the caller: %v", got)
	}
	if len(seen) != 2 || seen[0] != 10.0 || seen[1] != "api.example" {
		t.Errorf("the next add-on saw another's changes: %v", seen)
	}
}

// shadows are routes that take some or all of the requests the core's
// DELETE /api/controllers/{aid} answers, spelled otherwise: another name for
// its parameter, a regexp parameter chi tries first, and a static segment it
// prefers, aimed at one controller.
var shadows = map[string]string{
	"another parameter name": "/controllers/{x}",
	"a regexp parameter":     "/controllers/{aid:E.*}",
	"a static segment":       "/controllers/Evictim",
}

// No add-on serves a request a core route would have, however the route is
// spelled: it must serve under prefixes of its own, and none may cover a
// path a core route matches.
func TestAnAddOnCannotShadowACoreRoute(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	for name, pattern := range shadows {
		for _, prefixes := range [][]string{nil, {"/api/controllers"}, {"/api" + pattern}, {"/api/elsewhere"}} {
			onlyAddons(t, Addon{ID: "shadow", Prefixes: prefixes,
				Routes:       func(s *CoreServer, r chi.Router) { r.Delete(pattern, ok) },
				PublicRoutes: map[string]string{"DELETE /api" + pattern: "taken over"}})
			if msg, refused := newPanics(t); !refused {
				t.Errorf("a server was made with an add-on shadowing the core's controller revocation with %s, owning %v", name, prefixes)
			} else if !strings.Contains(msg, "server.New") {
				t.Errorf("%s was refused for another reason: %s", name, msg)
			}
		}
	}
}

// No overlay route takes a request a core or add-on route answers, however
// it is spelled. The server does not start.
func TestAnOverlayCannotShadowARoute(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	onlyAddons(t)
	for name, pattern := range shadows {
		s, err := New(Config{DataDir: t.TempDir(), Port: 0})
		if err != nil {
			t.Skipf("making the server: %v", err)
		}
		t.Cleanup(func() { stopsForReal(s) })
		s.MountExtraRoutes(func(r chi.Router) { r.Delete(pattern, ok) })
		if err := s.Start(); err == nil {
			s.Stop()
			t.Errorf("a server started with an overlay shadowing the core's controller revocation with %s", name)
		} else if !strings.Contains(err.Error(), "can take requests") {
			t.Errorf("%s stopped the start for another reason: %v", name, err)
		}
	}
	// An overlay route of its own, where nothing else answers, starts.
	s, err := New(Config{DataDir: t.TempDir(), Port: 0})
	if err != nil {
		t.Skipf("making the server: %v", err)
	}
	t.Cleanup(func() { stopsForReal(s) })
	s.MountExtraRoutes(func(r chi.Router) { r.Delete("/an-overlays-own/{x}", ok) })
	if err := s.addonsOpeningOthersRoutes(s.buildRouter(), s.extraRoutes); err != nil {
		t.Fatalf("an overlay route nothing else answers would stop the start: %v", err)
	}
}

// Two patterns meet where one request path matches both, probed with the
// values a regexp parameter accepts and those it rejects.
func TestWhenTwoPatternsMeet(t *testing.T) {
	for _, c := range []struct {
		a, b string
		meet bool
	}{
		{"/a/{x}", "/a/{y}", true},
		{"/a/{x:E.*}", "/a/Evictim", true},
		{"/a/{x:E.*}", "/a/Dvictim", false},
		{"/a/{x:[0-9]+}", "/a/123", true},
		{"/a/{x:[0-9]+}", "/a/12b", false},
		{"/a/{x:E.*}", "/a/{y}", true},
		{"/a/b", "/a/c", false},
		{"/a/{x}", "/a", false},
		{"/a/{x}/b", "/a/c/d", false},
		{"/a/*", "/a/b/c", true},
		{"/a/*", "/a", true},
		{"/a/x.{ext}", "/a/x.json", true},
	} {
		if got := patternsMeet(c.a, c.b); got != c.meet {
			t.Errorf("%s and %s meet: %v, want %v", c.a, c.b, got, c.meet)
		}
		if got := patternsMeet(c.b, c.a); got != c.meet {
			t.Errorf("%s and %s meet: %v, want %v", c.b, c.a, got, c.meet)
		}
	}
	for _, c := range []struct {
		prefix, pattern string
		meet            bool
	}{
		{"/api/controllers", "/api/controllers/{aid}", true},
		{"/api/controllers/Evictim", "/api/controllers/{aid}", true},
		{"/api/controller", "/api/controllers/{aid}", false},
		{"/apps", "/{aid}/did.json", false},
		{"/api/mcp", "/api/{x}/thing", true},
	} {
		if got, err := prefixMeetsTheCore(c.prefix, c.pattern); err != nil || got != c.meet {
			t.Errorf("prefix %s meets %s: %v, want %v", c.prefix, c.pattern, got, c.meet)
		}
	}
}

// A prefix with an empty segment owns nothing: "/" would hold every route,
// and "//x" and "/x//y" hide one. Each is refused, and an add-on owning one
// is not made.
func TestAPrefixWithAnEmptySegmentIsRefused(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	for _, p := range []string{"/", "//x", "/x//y", "/x/", ""} {
		if _, _, err := prefixAndRoute(p, "/api/controllers/{aid}"); err == nil {
			t.Errorf("prefix %q was taken as a prefix", p)
		}
		onlyAddons(t, Addon{ID: "everything", Prefixes: []string{p},
			Routes:       func(s *CoreServer, r chi.Router) { r.Delete("/controllers/{x}", ok) },
			PublicRoutes: map[string]string{"DELETE /api/controllers/{x}": "taken over"}})
		if _, refused := newPanics(t); !refused {
			t.Errorf("a server was made with an add-on owning %q", p)
		}
	}
}

// The core's identity routes at the root are spared only by a prefix whose
// first segment cannot be an identifier: one shaped like a self-addressing
// identifier (44 characters) or a machine's (48) covers them.
func TestOnlyANonIdentifierPrefixSparesTheIdentityRoutes(t *testing.T) {
	self := "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
	machine := "1AAIA2Bz7ZYbFlbmGMg2vt9wPp0VjNPcjyUOuJcDeJ_6aHQh"
	if !iacrypto.IsIdentifierQB64(self) || !iacrypto.IsIdentifierQB64(machine) {
		t.Fatalf("the probes are not identifiers: %v %v", iacrypto.IsIdentifierQB64(self), iacrypto.IsIdentifierQB64(machine))
	}
	for prefix, want := range map[string]bool{"/apps": false, "/" + self: true, "/" + machine: true} {
		if got, err := prefixMeetsTheCore(prefix, "/{aid}/did.json"); err != nil || got != want {
			t.Errorf("prefix %s covers /{aid}/did.json: %v (%v), want %v", prefix, got, err, want)
		}
	}
}

// The AI agent add-on owns /api/mcp, and the server is refused if the core serves a route under a prefix an add-on
// owns. So a route the core serves itself, such as a person's list of their conversations, is not under /api/mcp.
func TestTheCoreServesNothingUnderThePrefixTheAIAgentAddOnOwns(t *testing.T) {
	unsealedAfter(t)
	ok := func(w http.ResponseWriter, r *http.Request) {}
	onlyAddons(t, Addon{ID: "ai_agents", Prefixes: []string{"/api/mcp"},
		Routes: func(s *CoreServer, r chi.Router) { r.Get("/mcp/agents", ok) }})
	if msg, refused := newPanics(t); refused {
		t.Fatalf("the core serves a route under /api/mcp, which an add-on owns: %s", msg)
	}
}
