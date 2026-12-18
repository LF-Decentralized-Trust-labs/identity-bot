package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/asset"
)

// aCountedSite counts what the site serves, and can hold its key log back, so
// a test can tell what the consent screen fetches and what the person's tap
// waits for.
type aCountedSite struct {
	askGets  atomic.Int32 // GETs of the Ask (/i/{token})
	logGets  atomic.Int32 // GETs of an introduction (/public/oobi/...)
	counting atomic.Bool
	holding  atomic.Bool
	hold     chan struct{}
	holdOnce sync.Once
}

func (c *aCountedSite) release() { c.holdOnce.Do(func() { close(c.hold) }) }

func countTheSite(t *testing.T, w *aWebsiteWorld) *aCountedSite {
	t.Helper()
	c := &aCountedSite{hold: make(chan struct{})}
	t.Cleanup(c.release)
	inner := w.srv.Config.Handler
	w.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if c.counting.Load() && r.Method == http.MethodGet {
			switch {
			case strings.Contains(r.URL.Path, "/i/"):
				c.askGets.Add(1)
			case strings.HasPrefix(r.URL.Path, "/public/oobi/"):
				c.logGets.Add(1)
				if c.holding.Load() {
					<-c.hold
				}
			}
		}
		inner.ServeHTTP(rw, r)
	})
	return c
}

func postScan(s *CoreServer, route string, handle func(http.ResponseWriter, *http.Request), body map[string]interface{}) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	handle(rec, httptest.NewRequest(http.MethodPost, route, strings.NewReader(string(b))))
	return rec
}

// A person scans a sign-in code and taps Approve. The consent screen is built
// from the Ask, which is the challenge, fetched once, and the site's key log.
// The tap signs what the person was shown: it fetches none of them again, and
// it does not wait for the site's key log to record the site as a contact,
// which happens after the answer.
//
// Fails before the fix: decode fetched the Ask and then the same challenge
// again; execute fetched the Ask, then the challenge again (prepareLogin,
// since decode kept nothing), and fetched the site's key log twice (to verify
// the challenge, then to record the contact) before answering, so here it
// waits on the held key log.
func TestAScannedSignInIsFetchedOnceAndAnsweredWithoutWaitingForTheContact(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the site is a local test server
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	site := countTheSite(t, w)
	req := w.challenge(t)
	scanned := w.srv.URL + "/i/" + req.SessionToken

	person := agentWithDerivedIdentity(t)
	person.loginHandler = aPersonsIdentityAgent(t)

	site.counting.Store(true)
	dec := postScan(person, "/api/scan/decode", person.handleScanDecode, map[string]interface{}{"url": scanned})
	if dec.Code != http.StatusOK {
		t.Fatalf("the consent screen was not built: %d %s", dec.Code, dec.Body.String())
	}
	var preview GenericPreview
	if err := json.Unmarshal(dec.Body.Bytes(), &preview); err != nil || preview.AskDigest == "" {
		t.Fatalf("the consent screen carried no digest: %v %s", err, dec.Body.String())
	}
	if n := len(person.loginHandler.Pending.List()); n != 0 {
		t.Fatalf("a scanned sign-in, already on its own consent screen, was offered on the pending list too (%d)", n)
	}

	if n := site.askGets.Load(); n != 1 {
		t.Fatalf("the consent screen fetched the Ask and challenge %d times, want once", n)
	}
	site.askGets.Store(0)
	site.logGets.Store(0)
	site.holding.Store(true)
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		answered <- postScan(person, "/api/scan/execute", person.handleScanExecute, map[string]interface{}{
			"url": scanned, "approved": true, "ask_digest": preview.AskDigest,
		})
	}()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-answered:
	case <-time.After(5 * time.Second):
		site.release()
		<-answered
		t.Fatalf("the tap waited on the site's key log (%d fetch(es) of it, %d of the Ask): "+
			"it fetched and checked the sign-in again, or recorded the contact before answering",
			site.logGets.Load(), site.askGets.Load())
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("the approved sign-in was not completed: %d %s", rec.Code, rec.Body.String())
	}
	if n := site.askGets.Load(); n != 0 {
		t.Fatalf("the tap fetched the Ask or challenge %d more time(s) after the consent screen", n)
	}

	// The site still becomes a contact, once its key log answers.
	site.release()
	siteAID := preview.Counterparty
	for i := 0; i < 250; i++ {
		if c, _ := person.DataStore.GetContact(siteAID); c != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the site %s was never recorded as a contact after the sign-in", siteAID)
}

// The Ask kept for a sign-in answers only the execute that echoes its digest,
// and only once. Any other is fetched again, so every existing check still
// sees what the site serves.
func TestAKeptSignInAskAnswersOnlyItsOwnDigestOnce(t *testing.T) {
	s := &CoreServer{}
	now := time.Now()
	ask := []byte(`{"v":"ASK1","t":1,"expiry":"2099-01-01T00:00:00Z"}`)
	url := "https://site.example/i/tok"
	s.keepAsk(AskContext{URL: url, AskBytes: ask, T: 1}, now)

	if _, ok := s.takeKeptAsk(url, askDigest([]byte(`{"v":"ASK1","t":1}`)), now); ok {
		t.Fatal("a kept Ask answered an execute that approved a different document")
	}
	if _, ok := s.takeKeptAsk(url, askDigest(ask), now); !ok {
		t.Fatal("an execute with another digest used up the Ask kept for the one approved")
	}
	s.keepAsk(AskContext{URL: url, AskBytes: ask, T: 1}, now)
	if _, ok := s.takeKeptAsk(url, askDigest(ask), now.Add(keptAskLifetime+time.Second)); ok {
		t.Fatal("a kept Ask answered after its lifetime")
	}
	s.keepAsk(AskContext{URL: url, AskBytes: ask, T: 1}, now)
	ctx, ok := s.takeKeptAsk(url, askDigest(ask), now)
	if !ok || ctx.Token != "tok" || ctx.Base != "https://site.example" || ctx.T != 1 {
		t.Fatalf("the kept Ask did not answer its own execute: ok=%v %+v", ok, ctx)
	}
	if _, ok := s.takeKeptAsk(url, askDigest(ask), now); ok {
		t.Fatal("a kept Ask answered a second execute")
	}

	s.keepAsk(AskContext{URL: url, AskBytes: []byte(`{"v":"ASK1","t":2}`), T: 2}, now)
	if _, ok := s.takeKeptAsk(url, askDigest([]byte(`{"v":"ASK1","t":2}`)), now); ok {
		t.Fatal("an Ask other than a sign-in was kept; it must be fetched again when answered")
	}

	for i := 0; i < keptAskMax+10; i++ {
		s.keepAsk(AskContext{URL: url + string(rune('a'+i%26)) + strings.Repeat("x", i), AskBytes: ask, T: 1}, now)
	}
	if n := len(s.keptAsks); n > keptAskMax {
		t.Fatalf("%d Asks kept, more than the %d allowed", n, keptAskMax)
	}
}
