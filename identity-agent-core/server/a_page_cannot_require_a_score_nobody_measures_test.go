package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/asset"
)

// A website that requires an identity level is told at the start that it cannot be asked
// for, before anybody approves anything, whichever way it starts a sign-in and
// however it spells the request. One that asks without requiring it is served.
func TestAPageThatRequiresAScoreIsRefusedAtTheStart(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	routes := []struct {
		name  string
		start func(fields string) (int, string)
	}{
		{"from a page", func(fields string) (int, string) {
			return postASession(t, w, "https://portal.example", "{"+fields+"}")
		}},
		{"from a server", func(fields string) (int, string) {
			body := `{"asset_id":"` + theWebsite + `","audience":"https://portal.example"`
			if fields != "" {
				body += "," + fields
			}
			rec := httptest.NewRecorder()
			w.org.handleCreateAssetChallenge(rec, httptest.NewRequest("POST", "/api/login/challenge", strings.NewReader(body+"}")))
			return rec.Code, rec.Body.String()
		}},
	}
	started := func(start func() (int, string)) (code int, answer string, made int) {
		count := func() int {
			w.org.challengeMu.Lock()
			defer w.org.challengeMu.Unlock()
			return len(w.org.challenges)
		}
		before := count()
		code, answer = start()
		return code, answer, count() - before
	}
	for _, route := range routes {
		for _, field := range []string{"requestScore", "requestedScore", "requested_score"} {
			for _, c := range []struct {
				asked   string
				refused bool
			}{
				{`{"min_score":50,"required":true}`, true},
				{`{"required":true}`, true},
				{`{"min_score":50,"required":"true"}`, true},
				{`[{"min_score":50,"required":true}]`, true},
				{`"50"`, true},
				{`true`, true},
				{`{"min_score":50}`, false},
				{`{"min_score":50,"required":false}`, false},
				{`{}`, false},
				{`false`, false},
				{`null`, false},
			} {
				what := route.name + `, "` + field + `":` + c.asked
				code, answer, made := started(func() (int, string) { return route.start(`"` + field + `":` + c.asked) })
				if c.refused {
					if code != http.StatusBadRequest || !strings.Contains(answer, "requires an identity level") || made != 0 {
						t.Errorf("%s: got %d %s, and %d sign-ins were started", what, code, answer, made)
					}
				} else if code != http.StatusOK || made != 1 {
					t.Errorf("%s: got %d %s, and %d sign-ins were started", what, code, answer, made)
				}
			}
		}
		if code, answer, made := started(func() (int, string) { return route.start("") }); code != http.StatusOK || made != 1 {
			t.Errorf("%s, no score: got %d %s, and %d sign-ins were started", route.name, code, answer, made)
		}
	}

	// An empty body is served, and one that cannot be read starts nothing.
	if code, answer, made := started(func() (int, string) { return postASession(t, w, "https://portal.example", "") }); code != http.StatusOK || made != 1 {
		t.Errorf("an empty body: got %d %s, and %d sign-ins were started", code, answer, made)
	}
	for _, body := range []string{
		`{"requestScore":{"min_score":50,"required":true}`,
		`"{\"requestScore\":{\"required\":true}}"`,
		`[{"requestScore":{"required":true}}]`,
		`requestScore[required]=true`,
	} {
		if code, answer, made := started(func() (int, string) { return postASession(t, w, "https://portal.example", body) }); code != http.StatusBadRequest || made != 0 {
			t.Errorf("%s: got %d %s, and %d sign-ins were started", body, code, answer, made)
		}
	}
}
