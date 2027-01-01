package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/internal/boundedread"
)

// spaces is a body with no end. It counts what is read of it.
type spaces struct{ read int64 }

func (s *spaces) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	s.read += int64(len(p))
	return len(p), nil
}

// Anybody can send a request to a public route, so on every one the core lists
// the gate decides how much of the body can be read, whatever the handler does.
func TestAHandlerOfAPublicRouteCannotReadABodyWithoutEnd(t *testing.T) {
	s := newAuthTestServer(t)
	routes := chi.NewRouter()
	for route := range publicRoutes {
		method, pattern, _ := strings.Cut(route, " ")
		routes.MethodFunc(method, pattern, func(http.ResponseWriter, *http.Request) {})
	}
	checked := 0
	for route := range publicRoutes {
		method, pattern, _ := strings.Cut(route, " ")
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			continue
		}
		limit, larger := publicBodyBounds[route]
		if !larger {
			limit = boundedread.Request
		}
		var got int64
		var failed error
		handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			// Far enough to pass any bound, so a route without one ends the test too.
			got, failed = io.Copy(io.Discard, io.LimitReader(r.Body, limit+(1<<20)))
		})
		req := remote(method, strings.NewReplacer("{", "", "}", "").Replace(pattern), "")
		req.Body, req.ContentLength = io.NopCloser(&spaces{}), -1
		s.authorize(routes)(handler).ServeHTTP(httptest.NewRecorder(), req)
		if got != limit+1 || boundedread.Status(failed) != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: its handler read %d bytes (%v), want it stopped after %d", route, got, failed, limit+1)
		}
		checked++
	}
	if checked < 40 {
		t.Fatalf("only %d public routes that take a body were checked", checked)
	}
	for route, limit := range publicBodyBounds {
		if _, ok := publicRoutes[route]; !ok || limit <= boundedread.Request {
			t.Errorf("%s has a bound of its own (%d) and is not public, or needs none", route, limit)
		}
	}
}

// The two routes that start a sign-in refuse a body that is too large, after
// reading little of it, and one that goes on after its JSON value.
func TestAStartOfASignInReadsLittle(t *testing.T) {
	router := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen}).org.buildRouter()
	for _, path := range []string{"/api/login/challenge", "/api/login/session/" + theWebsite} {
		body := &spaces{}
		req := remote("POST", path, "")
		req.Body, req.ContentLength = io.NopCloser(body), -1
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusRequestEntityTooLarge || body.read > 2*maxSignInStart {
			t.Errorf("%s: answered %d after reading %d bytes, want 413 after about %d", path, w.Code, body.read, maxSignInStart)
		}
		w = httptest.NewRecorder()
		router.ServeHTTP(w, remote("POST", path, `{"asset_id":"`+theWebsite+`","audience":"https://portal.example"} {}`))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad json") {
			t.Errorf("%s: a second value was answered %d %s", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, remote("POST", "/api/login/session/"+theWebsite, ""))
	if strings.Contains(w.Body.String(), "bad json") {
		t.Errorf("an empty body, which asks for nothing in particular, was refused as unreadable: %s", w.Body.String())
	}
}

// Somebody who accepts an invitation to work sends their picture along, and one
// kept from before pictures were made small can be 12 MiB.
func TestALargePictureDoesNotStopSomebodyAcceptingAnInvitation(t *testing.T) {
	router := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen}).org.buildRouter()
	w := httptest.NewRecorder()
	// The picture stands before the identifier, so the answer shows that the
	// body was read to its end.
	router.ServeHTTP(w, remote("POST", "/api/employees/invites/no-such-invite/redeem",
		`{"photo":"`+strings.Repeat("A", 12<<20/3*4)+`","pairwise_aid":"Esomebody"}`))
	if !strings.Contains(w.Body.String(), "invalid invite") {
		t.Fatalf("answered %d %s, want the invitation to be looked up", w.Code, w.Body.String())
	}
}
