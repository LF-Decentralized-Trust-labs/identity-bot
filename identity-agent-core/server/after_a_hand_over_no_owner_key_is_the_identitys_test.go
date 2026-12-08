package server

import (
	"encoding/json"
	"identity-agent-core/endpoint"
	"net/http"
	"net/http/httptest"
	"testing"
)

// After a hand-over no one key signs for the identity: its keys are its
// owners', and its threshold needs more than one of them. The introduction it
// publishes, and the record it keeps, then name no key as the identity's,
// never whichever owner's key the log lists first.
func TestAfterAHandOverTheIntroductionNamesNoOwnersKeyAsTheIdentitys(t *testing.T) {
	h := handOverBox(t, false)
	if h.rot2Code != http.StatusCreated {
		t.Fatalf("rot2, signed by the devices alone: %d %v", h.rot2Code, h.rot2Out)
	}
	owners := map[string]bool{}
	for _, k := range append(append([]aSigner{}, h.a...), h.c...) {
		owners[k.key()] = true
	}

	own, _ := h.s.DataStore.GetIdentity()
	if owners[own.PublicKey] || own.PublicKey != "" {
		t.Errorf("the identity's record keeps %q as its key after the hand-over, want none", own.PublicKey)
	}

	rec := httptest.NewRecorder()
	h.s.buildRouter().ServeHTTP(rec, remote("GET", "/public/oobi/"+h.aid, ""))
	var served struct {
		PublicKey string                   `json:"public_key"`
		KEL       []map[string]interface{} `json:"kel"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &served) != nil {
		t.Fatalf("the introduction was not served: %d %s", rec.Code, rec.Body.String())
	}
	if served.PublicKey != "" {
		t.Errorf("the introduction serves %q as the identity's key after the hand-over, want none", served.PublicKey)
	}
	if n := len(served.KEL); n == 0 || served.KEL[n-1]["public_key"] != "" {
		t.Errorf("the hand-over's event record names a key as the identity's: %v", served.KEL[n-1]["public_key"])
	}

	h.s.EndpointService = endpoint.New(nil, 0)
	gen := httptest.NewRecorder()
	h.s.handleOobiGenerate(gen, httptest.NewRequest("GET", "/api/oobi", nil))
	var made struct {
		PublicKey string `json:"public_key"`
	}
	if gen.Code != http.StatusOK || json.Unmarshal(gen.Body.Bytes(), &made) != nil {
		t.Fatalf("the introduction link was not made: %d %s", gen.Code, gen.Body.String())
	}
	if made.PublicKey != "" {
		t.Errorf("the introduction link names %q as the identity's key after the hand-over, want none", made.PublicKey)
	}
}
