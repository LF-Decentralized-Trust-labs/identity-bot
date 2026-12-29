package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Contract ap-1 makes the score a whole number in every score answer, so a
// provider that measured nothing answers with an error and no number.
func TestAProviderThatMeasuredNothingSendsNoScore(t *testing.T) {
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		request *http.Request
	}{
		"/score":           {handleScore, httptest.NewRequest(http.MethodGet, "/score", nil)},
		"/check":           {handleCheck, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(`{"operation":"x","required":50}`))},
		"/check, for zero": {handleCheck, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(`{"operation":"x","required":0}`))},
	} {
		w := httptest.NewRecorder()
		c.handler(w, c.request)
		var said map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &said); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if w.Code != http.StatusServiceUnavailable || said["error"] != "not_measured" {
			t.Errorf("%s answered %d %v; want 503, not_measured", name, w.Code, said)
		}
		for _, field := range []string{"score", "band", "current", "sufficient"} {
			if v, there := said[field]; there {
				t.Errorf("%s sent %s %v, which nobody measured", name, field, v)
			}
		}
	}
}
