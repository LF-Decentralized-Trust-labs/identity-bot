package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/authprovider"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/permission"
	"identity-agent-core/store"
)

// heldBody is a body that runs meanwhile before its end.
type heldBody struct {
	io.Reader
	meanwhile func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	if b.meanwhile != nil {
		do := b.meanwhile
		b.meanwhile = nil
		do()
	}
	return b.Reader.Read(p)
}

func (*heldBody) Close() error { return nil }

// heldWorld is a controllerWorld with a route that says whether it ran.
type heldWorld struct {
	*controllerWorld
	h   http.Handler
	ran string
}

func newHeldWorld(t *testing.T) *heldWorld {
	t.Helper()
	w := &heldWorld{controllerWorld: newControllerWorld(t)}
	w.s.MountExtraRoutes(func(r chi.Router) {
		r.Post("/held", func(_ http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			w.ran = string(b)
		})
	})
	w.h = w.s.buildRouter()
	return w
}

const heldText = `{"do":"it"}`

// runs sends req, whose body ends only after meanwhile, and says whether its
// handler ran with the whole body.
func (w *heldWorld) runs(t *testing.T, req *http.Request, meanwhile func()) bool {
	t.Helper()
	w.ran = ""
	resetSeenSignatures(t) // two requests signed alike within a second
	asked := false
	req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: func() {
		asked = true
		if meanwhile != nil {
			meanwhile()
		}
	}}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if !asked {
		t.Fatalf("the body was never waited for, so this proves nothing: %d %s", rec.Code, rec.Body)
	}
	if w.ran == "" && rec.Code != http.StatusForbidden {
		t.Fatalf("refused with %d: %s", rec.Code, rec.Body)
	}
	if w.ran != "" && w.ran != heldText {
		t.Fatalf("the handler was given %q", w.ran)
	}
	return w.ran == heldText
}

// inEachForm runs f for a request that declares its digest, for one that does
// not, and for one that does not say how long its body is.
func inEachForm(t *testing.T, f func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request)) {
	for name, form := range map[string]func(*http.Request) *http.Request{
		"digest declared": func(r *http.Request) *http.Request {
			r.Header.Set(headerBodyDigest, digestOf(heldText))
			return r
		},
		"no digest": func(r *http.Request) *http.Request { return r },
		"no length": func(r *http.Request) *http.Request {
			r.Header.Set(headerBodyDigest, digestOf(heldText))
			r.ContentLength = -1
			return r
		},
	} {
		t.Run(name, func(t *testing.T) { f(t, newHeldWorld(t), form) })
	}
}

func (w *heldWorld) byMachine(t *testing.T, aid string, seed []byte) *http.Request {
	return asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), aid, "POST", "/api/held", heldText, seed, "", time.Time{})
}

func (w *heldWorld) byOwner(t *testing.T) *http.Request {
	return signedFor(t, w.s.thisIdentityAgentsIdentifier(), "POST", "/api/held", heldText, rootDeviceSeeds[t.Name()], time.Now())
}

func TestARequestRunsWhereNothingChanged(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		other, _ := w.anotherMachine(t, GradeEnrolled)
		if !w.runs(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() {
			if err := w.s.revokeController(other); err != nil {
				t.Error(err)
			}
		}) {
			t.Error("a machine's request did not run after another machine was removed")
		}
		if !w.runs(t, form(w.byOwner(t)), nil) {
			t.Error("the owner's request did not run")
		}
	})
}

func TestARequestDoesNotRunAfterItsMachineIsRemoved(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		if w.runs(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() {
			if err := w.s.revokeController(w.ctlAID); err != nil {
				t.Error(err)
			}
		}) {
			t.Error("it ran")
		}
	})
}

func TestARequestDoesNotRunAfterItsMachinesAuthorisationExpires(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		aid, seed := w.anotherMachine(t, GradeScoped)
		g, _, _ := w.s.controllers().Get(aid)
		if err := w.s.revokeController(aid); err != nil {
			t.Fatal(err)
		}
		g.CredentialSAID, g.ExpiresAt = "", time.Now().Add(3*time.Second)
		g, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{})
		if err != nil {
			t.Fatal(err)
		}
		if w.runs(t, form(w.byMachine(t, aid, seed)), func() { time.Sleep(time.Until(g.ExpiresAt) + 50*time.Millisecond) }) {
			t.Error("it ran")
		}
	})
}

func TestARequestDoesNotRunAfterItsMachineIsRemovedAndAuthorisedAgain(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		if w.runs(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() {
			g, _, _ := w.s.controllers().Get(w.ctlAID)
			if err := w.s.controllers().Revoke(w.ctlAID); err != nil {
				t.Error(err)
			}
			g.CredentialSAID = ""
			if _, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
				t.Error(err)
			}
		}) {
			t.Error("it ran")
		}
		if !w.runs(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), nil) {
			t.Error("the machine authorised again was refused its next request")
		}
	})
}

// An act that needs a high score, on a statement of it that runs out meanwhile.
func TestARequestDoesNotRunAfterThePersonsScoreRunsOut(t *testing.T) {
	ran := 0
	onlyAddons(t, anAddOnWithARoute(&ran, Addon{ControllerMinimumScore: map[string]int{"POST /api/held/{id}": 90}}))
	w := newControllerWorld(t)
	h := w.s.buildRouter()
	send := func(left, held time.Duration) {
		measured := time.Now().Add(left - controllerAuthenticationFreshness)
		req := asThatMachineScored(t, w.s.thisIdentityAgentsIdentifier(), w.ctlAID, "POST", "/api/held/x", heldText,
			w.ctlSeed, authprovider.LevelForScore(95), measured, 95)
		req.Header.Set(headerBodyDigest, digestOf(heldText))
		req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: func() { time.Sleep(held) }}
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	send(time.Minute, 0)
	if ran != 1 {
		t.Fatal("a machine whose person has the score was refused")
	}
	send(3*time.Second, 3100*time.Millisecond)
	if ran != 1 {
		t.Fatal("it ran on a score that had run out")
	}
}

// Whether a machine is on the list is told to nobody who has not proved it is
// that machine, by the work done for it either.
func TestTheOwnersAreReadAlikeForAMachineOnTheListAndOneThatIsNot(t *testing.T) {
	w := newHeldWorld(t)
	engine := &countsLogReads{KeriEngine: w.s.KeriDriver}
	w.s.KeriDriver = engine
	stranger := iacrypto.NonTransferableAIDQB64(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	for _, declared := range []bool{true, false} {
		reads := map[string]int64{}
		for _, aid := range []string{w.ctlAID, stranger} {
			req := w.byMachine(t, aid, bytes.Repeat([]byte{3}, 32)) // neither machine's key
			if declared {
				req.Header.Set(headerBodyDigest, digestOf(heldText))
			}
			before := engine.reads.Load()
			w.h.ServeHTTP(httptest.NewRecorder(), req)
			reads[aid] = engine.reads.Load() - before
		}
		if reads[w.ctlAID] != reads[stranger] {
			t.Errorf("digest declared %v: the key log was read %d times for a machine on the list and %d for one that is not",
				declared, reads[w.ctlAID], reads[stranger])
		}
	}
}

type countsLogReads struct {
	drivers.KeriEngine
	reads atomic.Int64
}

func (c *countsLogReads) GetKel(aid string) (*drivers.DriverKelResponse, error) {
	c.reads.Add(1)
	return c.KeriEngine.GetKel(aid)
}

func TestARequestDoesNotRunAfterTheOwnerOrTheirKeyChanges(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		was, err := w.s.ownerAuthority()
		if err != nil {
			t.Fatal(err)
		}
		if w.runs(t, form(w.byOwner(t)), func() { w.nextOwner(t, was.AID) }) {
			t.Error("the owner's request ran after their key changed")
		}
		w.sealsTheOwner(t, was.AID, was.PublicKey)
		if w.runs(t, form(w.byOwner(t)), func() { w.nextOwner(t, "ENEXTOWNER") }) {
			t.Error("the owner's request ran after the owner changed")
		}
		w.sealsTheOwner(t, was.AID, was.PublicKey)
		if w.runs(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() { w.nextOwner(t, "ENEXTOWNER") }) {
			t.Error("a machine's request ran after the owner changed")
		}
	})
}

// anAddOnWithARoute has a route an app may use and scoped callers reach.
func anAddOnWithARoute(ran *int, a Addon) Addon {
	a.ID, a.Name = "held", "held"
	a.Routes = func(_ *CoreServer, r chi.Router) {
		r.Post("/held/{id}", func(w http.ResponseWriter, r *http.Request) {
			var said struct{ Do string }
			if err := json.NewDecoder(r.Body).Decode(&said); err != nil || said.Do != "it" {
				http.Error(w, "unreadable", http.StatusBadRequest)
				return
			}
			*ran++
		})
	}
	return a
}

func TestAnAppsRequestDoesNotRunAfterItsCredentialIsWithdrawn(t *testing.T) {
	ran := 0
	onlyAddons(t, anAddOnWithARoute(&ran, Addon{AppRoutes: map[string]AppRoute{
		"POST /api/held/{id}": {Capability: "agent.message.send"},
	}}))
	w := newAnAppWorld(t)
	send := func(meanwhile func()) int {
		req := w.signedAsTheApp(t, "POST", "/api/held/x", heldText)
		req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: meanwhile}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send(func() {}); code != http.StatusOK || ran != 1 {
		t.Fatalf("an app's request did not run: %d", code)
	}
	for _, said := range []string{"Egrant", "Ebody"} {
		if code := send(func() {
			if err := w.cw.s.DataStore.UpdateCredentialStatus(said, "revoked"); err != nil {
				t.Error(err)
			}
		}); code != http.StatusForbidden || ran != 1 {
			t.Errorf("%s withdrawn while the body arrived: answered %d, ran %d", said, code, ran)
		}
		if err := w.cw.s.DataStore.UpdateCredentialStatus(said, "issued"); err != nil {
			t.Fatal(err)
		}
	}
}

// A caller an add-on recognises, by a token or by its machine's signature.
func TestARequestDoesNotRunAfterAnAddOnNoLongerKnowsItsCaller(t *testing.T) {
	was := aTokenIsAskedAboutEvery.set(0)
	t.Cleanup(func() { aTokenIsAskedAboutEvery.set(was) })
	scopes, ran := []string{"demo.read"}, 0
	known := func(cc permission.CallerContext) (permission.CallerContext, bool) {
		cc.CallerAID, cc.Scopes = "Eknown", scopes
		return cc, scopes != nil
	}
	onlyAddons(t, anAddOnWithARoute(&ran, Addon{
		ScopedRoutes: map[string]string{"POST /api/held/{id}": "a test"},
		ResolveBearerToken: func(_ *CoreServer, _ *http.Request, _ string, cc permission.CallerContext) (permission.CallerContext, bool) {
			return known(cc)
		},
		// As an add-on does: who it is, and then the signature over the body.
		ResolveBodySignature: func(_ *CoreServer, r *http.Request, cc permission.CallerContext) (permission.CallerContext, bool) {
			cc, ok := known(cc)
			_, _ = hostWrapper{}.ReadSignedBody(r)
			return cc, ok
		},
	}))
	s := newControllerWorld(t).s
	h := s.buildRouter()
	for name, header := range map[string]string{"a token": "Authorization", "a machine's signature": permission.HeaderBodyHost} {
		send := func(length int64, meanwhile func()) {
			req := remote("POST", "/api/held/x", heldText)
			req.Header.Set(header, "Bearer known")
			req.ContentLength = length
			req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: meanwhile}
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		for _, length := range []int64{int64(len(heldText)), -1} {
			ran = 0
			send(length, func() {})
			if ran != 1 {
				t.Fatalf("%s: the request did not run", name)
			}
			send(length, func() { scopes = nil })
			scopes = []string{"demo.read"}
			if ran != 1 {
				t.Errorf("%s: it ran after its caller was removed", name)
			}
			if header == "Authorization" {
				send(length, func() { scopes = []string{"demo.other"} })
				scopes = []string{"demo.read"}
				if ran != 1 {
					t.Errorf("%s: it ran with scopes since taken away", name)
				}
			}
		}
	}
}

// However long the answer about a token takes, it is not asked for again while
// nothing is waited for.
func TestATokenIsAskedAboutForTheTimeItsBodyIsWaitedFor(t *testing.T) {
	was := aTokenIsAskedAboutEvery.set(20 * time.Millisecond)
	t.Cleanup(func() { aTokenIsAskedAboutEvery.set(was) })
	asked := 0
	b := &aBodyUnderAToken{
		ReadCloser: &heldBody{Reader: iotest.OneByteReader(strings.NewReader(heldText)), meanwhile: func() { time.Sleep(25 * time.Millisecond) }},
		stands:     func() bool { asked++; time.Sleep(25 * time.Millisecond); return true },
	}
	if got, err := io.ReadAll(b); err != nil || string(got) != heldText {
		t.Fatalf("read %q, %v", got, err)
	}
	if asked != 1 {
		t.Fatalf("asked %d times for one wait", asked)
	}
}

func TestARequestIsNotFromAMachineRemovedMeanwhile(t *testing.T) {
	s := notifyTestServer(t)
	key := enrolledMachine(t, s, "EMACHINE")
	send := func(meanwhile func()) error {
		req := signedNotify(t, key, "EMACHINE", []byte(heldText))
		req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: meanwhile}
		_, err := s.identifyAssetFromSignature(req)
		return err
	}
	if err := send(func() {}); err != nil {
		t.Fatal(err)
	}
	if err := send(func() {
		a, err := s.theMachineNamed("EMACHINE")
		if err != nil {
			t.Error(err)
			return
		}
		a.PublicKey = iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
		if err := s.assetHandler.Store.UpsertAsset(*a); err != nil {
			t.Error(err)
		}
	}); err == nil {
		t.Fatal("a machine enrolled again with another key meanwhile was recognised")
	}
	key = enrolledMachine(t, s, "EMACHINE")
	if err := send(func() {
		if err := s.assetHandler.Store.DeleteAsset("asset-1"); err != nil {
			t.Error(err)
		}
	}); err == nil {
		t.Fatal("a machine removed while its request arrived was recognised")
	}
}

// The call that closes streams at once for a removal this Identity Agent finds
// in the key log it keeps, with nothing else happening that would close them.
func TestAStreamIsClosedWhenTheKeptKeyLogIsFoundToRevokeItsMachinesGrant(t *testing.T) {
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeEnrolled)
	theirs := w.opensAsMachine(t, aid, seed)
	w.happens("before")
	hears(t, theirs, "before")
	g, _, _ := w.s.controllers().Get(aid)
	identity, err := w.s.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	anchorsTheRevocation(t, w.s, identity.AID, g.CredentialSAID)
	if err := w.s.recordWhatTheKeptLogRevokes(identity.AID); err != nil {
		t.Fatal(err)
	}
	isClosed(t, theirs)
}

// anchorsTheRevocation keeps an event of aid's key log that seals said's
// revocation, as one made elsewhere and taken up here does.
func anchorsTheRevocation(t *testing.T, s *CoreServer, aid, said string) {
	t.Helper()
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		t.Fatal("no key log to add to", err)
	}
	raw, _ := json.Marshal(map[string]any{"t": "ixn", "a": []any{map[string]string{"i": said, "s": "1", "d": said}}})
	if err := s.DataStore.SaveEvent(store.EventRecord{AID: aid, SequenceNumber: events[len(events)-1].SequenceNumber + 1,
		EventType: "ixn", RawBytesB64: base64.StdEncoding.EncodeToString(raw)}); err != nil {
		t.Fatal(err)
	}
}
