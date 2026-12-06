package asset

import (
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Fails when a list route with nothing to list writes null: a client that
// requires an array refuses null.
func TestAListWithNothingInItIsAnEmptyArray(t *testing.T) {
	h, err := NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Get("/assets", h.HandleListAssets)
	r.Get("/assets/{id}/invites", h.HandleListInvites)
	r.Get("/assets/{id}/requests", h.HandleListRequests)
	r.Get("/assets/{id}/members", h.HandleListMembers)

	cases := map[string]string{
		"/assets":            `{"assets":[]}`,
		"/assets/x/invites":  `[]`,
		"/assets/x/requests": `[]`,
		"/assets/x/members":  `[]`,
	}
	for path, want := range cases {
		rec := do(r, "GET", path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d", path, rec.Code)
		}
		if got := strings.TrimSpace(rec.Body.String()); got != want {
			t.Fatalf("%s wrote %s, want %s", path, got, want)
		}
	}
}
