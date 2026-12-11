package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"identity-agent-core/login"
)

// The OpenID Connect routes are not on the public list, so through the router
// that serves the network they answer only the person who owns this Identity
// Agent. Somebody else who names a client whose key log verifies, with a
// redirect of their own, is refused before the handler runs, and no
// relationship is made with that client. The owner's own request reaches the
// handler, so the refusal is the gate's and not a route that was never mounted.
func TestTheOpenIDRoutesAnswerOnlyTheOwner(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	if err := s.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	if err := s.initOIDCHandler(); err != nil {
		t.Fatal(err)
	}
	// Every client verifies, as a real one whose key log is served would.
	s.verifyParty = func(aid, _, _ string) (login.VerifiedParty, error) { return login.PartyForATest(aid), nil }
	h := s.buildRouter()

	aid := "E" + strings.Repeat("A", 43)
	somebodyElsesClient := "E" + strings.Repeat("B", 43)
	q := url.Values{
		"client_id":     {somebodyElsesClient},
		"redirect_uri":  {"https://not-the-client.example/collect"},
		"response_type": {"id_token"},
		"scope":         {"openid profile email"},
		"nonce":         {"chosen-by-the-caller"},
		"state":         {"s"},
	}.Encode()

	notTheOwner := map[string]func(method, path string) *http.Request{
		"a caller on the network": func(m, p string) *http.Request { return remote(m, p, "") },
		"a caller on this machine without the owner's secret": func(m, p string) *http.Request {
			r := httptest.NewRequest(m, p, nil)
			r.RemoteAddr = "127.0.0.1:51000"
			return r
		},
	}
	for who, ask := range notTheOwner {
		for _, c := range []struct{ method, path string }{
			{http.MethodGet, "/" + aid + "/oidc/authorize?" + q},
			{http.MethodPost, "/" + aid + "/oidc/complete"},
			{http.MethodGet, "/" + aid + "/.well-known/openid-configuration"},
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, ask(c.method, c.path))
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s %s was answered %d (%s), want 403", who, c.method, c.path, rec.Code, rec.Body)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("%s: %s %s was sent on to %s", who, c.method, c.path, loc)
			}
		}
	}
	if n := len(s.loginHandler.Store.All()); n != 0 {
		t.Fatalf("%d relationships were made for a request the owner did not send", n)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, local(http.MethodGet, "/"+aid+"/.well-known/openid-configuration", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("the owner's own request was answered %d (%s), want 200", rec.Code, rec.Body)
	}
}
