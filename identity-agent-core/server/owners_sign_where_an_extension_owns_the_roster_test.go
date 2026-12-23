package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

// An extension that owns the roster serves the signer invitations in the
// core's place. The core still serves where an owner's device reads and signs
// a change of the organisation's owners or of its machine, to anybody the
// invitation's code reaches, and the extension's own routes are its own.
func TestOwnersReadAndSignWhereAnExtensionOwnsTheRoster(t *testing.T) {
	for _, extension := range []bool{false, true} {
		s := agentWithDerivedIdentity(t)
		if err := s.initAssetHandler(); err != nil {
			t.Fatal(err)
		}
		redeemed := false
		if extension {
			t.Setenv("OVERLAY_OWNS_ORG_ROUTES", "1")
			s.MountExtraRoutes(func(r chi.Router) {
				r.Route("/signer", func(r chi.Router) {
					r.Post("/invites/{token}/redeem", func(w http.ResponseWriter, r *http.Request) {
						redeemed = chi.URLParam(r, "token") == "a-code"
						w.WriteHeader(http.StatusAccepted)
					})
				})
			})
		}
		router := s.buildRouter()
		ask := func(method, path string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, "/api/signer/invites/a-code/"+path, nil)
			req.RemoteAddr = "203.0.113.9:5000"
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			return w
		}
		for _, c := range []struct {
			method, path string
			core         http.HandlerFunc
		}{
			{http.MethodGet, "ceremony-event", s.handleCeremonyEvent},
			{http.MethodGet, "ceremony-terms", s.handleCeremonyTerms},
			{http.MethodPost, "ceremony-signature", s.handleCeremonySignature},
		} {
			direct := chi.NewRouter()
			direct.Method(c.method, "/api/signer/invites/{token}/"+c.path, c.core)
			want := httptest.NewRecorder()
			direct.ServeHTTP(want, httptest.NewRequest(c.method, "/api/signer/invites/a-code/"+c.path, nil))
			if got := ask(c.method, c.path); got.Code != want.Code || got.Body.String() != want.Body.String() {
				t.Errorf("extension=%v: %s answered %d %s, and the core's own answer is %d %s",
					extension, c.path, got.Code, got.Body, want.Code, want.Body)
			}
		}
		if extension {
			if w := ask(http.MethodPost, "redeem"); w.Code == http.StatusNotFound {
				t.Errorf("the extension's own redeem is not reached: %d %s", w.Code, w.Body)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/signer/invites/a-code/redeem", nil)
			req.RemoteAddr = "127.0.0.1:5000"
			req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
			router.ServeHTTP(httptest.NewRecorder(), req)
			if !redeemed {
				t.Error("the redeem did not reach the extension")
			}
		}
	}
}
