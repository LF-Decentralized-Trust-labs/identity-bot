package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/authprovider"
)

// Every founding route is mounted by the real router and reached only as the
// authorisation table and the controller rules say: the machine's routes by
// anybody before an owner exists (each checked by what it carries), the owner's
// device's routes by its owner alone, and never by a controller acting for the
// owner, whatever it proves.
func TestTheFoundingRoutesAreReachedOnlyAsTheRulesSay(t *testing.T) {
	machineRoutes := []string{
		"POST /api/pairing/begin", "POST /api/pairing/prepare", "POST /api/pairing/complete",
		"GET /api/pairing/exchanges/{id}", "GET /api/pairing/owner-logs", "POST /api/pairing/cancel",
		"POST /api/pairing/cancel-on-this-computer",
	}
	ownersRoutes := []string{
		"POST /api/pairing/adopt", "GET /api/pairing/attempts",
		"POST /api/pairing/attempts/{id}/resume", "POST /api/pairing/attempts/{id}/abandon",
		"POST /api/organisations/{aid}/replace-machine",
	}
	s := newAuthTestServer(t)
	mounted := map[string]bool{}
	_ = chi.Walk(s.buildRouter(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		mounted[method+" "+route] = true
		return nil
	})
	for _, r := range append(append([]string{}, machineRoutes...), ownersRoutes...) {
		if !mounted[r] {
			t.Errorf("%s is not mounted by the router", r)
		}
	}
	for _, r := range machineRoutes {
		if _, open := publicRoutes[r]; !open {
			t.Errorf("%s answers before any owner exists and is not in the table of public routes", r)
		}
	}
	for _, r := range ownersRoutes {
		if _, open := publicRoutes[r]; open {
			t.Errorf("%s is the owner's and is listed as public", r)
		}
		if _, closed := controllerOwnerOnly[r]; !closed {
			t.Errorf("%s is open to a controller", r)
		}
	}

	// Through the router: somebody who is not the owner, and a controller at
	// the highest score, are both refused every one of the owner's routes.
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	router := s.buildRouter()
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/pairing/adopt"}, {"GET", "/api/pairing/attempts"},
		{"POST", "/api/pairing/attempts/A1/resume"}, {"POST", "/api/pairing/attempts/A1/abandon"},
		{"POST", "/api/organisations/EOrg/replace-machine"},
	} {
		w := httptest.NewRecorder()
		noPanicIn(t, router).ServeHTTP(w, remote(c.method, c.path, `{}`))
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
			t.Errorf("%s %s answered %d to somebody who is not the owner", c.method, c.path, w.Code)
		}
		w = httptest.NewRecorder()
		noPanicIn(t, router).ServeHTTP(w, asThatMachineScored(t, "", aid, c.method, c.path, `{}`, seed,
			authprovider.LevelHigh, time.Now().Add(-time.Second), 100))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s answered %d to a controller", c.method, c.path, w.Code)
		}
	}
}
