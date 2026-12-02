package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/iacrypto"
)

// The seal a caller is asked to put in the event it is about to build. Prepared
// before the identity exists, because the identifier is derived from an event
// that has to contain it.
func TestTheCommitmentIsPreparedBeforeTheIdentityExists(t *testing.T) {
	s := witnessWithSeed(t, 1)
	w := httptest.NewRecorder()
	s.handlePrepareMessagingKeys(w, ownerRequest(http.MethodPost, "/api/messaging-keys/prepare", nil, s))
	if w.Code != http.StatusOK {
		t.Fatalf("preparing the commitment failed: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Anchor map[string]interface{} `json:"anchor"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// It must be readable by the same code that reads it out of a real event.
	event := map[string]interface{}{"a": []interface{}{out.Anchor}}
	if _, _, err := iacrypto.AnchoredAgreementKeys(event); err != nil {
		t.Fatalf("the prepared seal cannot be read back as a commitment: %v", err)
	}
	if _, _, err := iacrypto.AnchoredSigningKeys(event); err != nil {
		t.Fatalf("the prepared seal does not carry the signing keys: %v", err)
	}
}

// Asking twice must not strand the first set: a caller that retries would
// otherwise found an identity committing to keys the agent has replaced.
func TestPreparingTwiceYieldsTheSameCommitment(t *testing.T) {
	s := witnessWithSeed(t, 1)
	get := func() string {
		w := httptest.NewRecorder()
		s.handlePrepareMessagingKeys(w, ownerRequest(http.MethodPost, "/x", nil, s))
		if w.Code != http.StatusOK {
			t.Fatalf("prepare failed: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if first, second := get(), get(); first != second {
		t.Fatal("asking twice produced different keys, so a retry would strand the first set")
	}
}
