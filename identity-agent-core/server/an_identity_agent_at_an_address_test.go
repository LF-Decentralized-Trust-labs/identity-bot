package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/didcomm"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/iacrypto"
)

// anIdentityWithKeys is a real, signed key log whose inception commits to a
// messaging keyset, and that keyset.
func anIdentityWithKeys(t *testing.T) (*signedlog.Log, *didcomm.KeySet) {
	t.Helper()
	ks, err := didcomm.GenerateKeySet("named below")
	if err != nil {
		t.Fatal(err)
	}
	l := signedlog.InceptWith(t, signedlog.NewKeys(t, 3), keri.InceptionInput{Data: []json.RawMessage{theKeysetSealOf(t, ks)}})
	ks.AID = l.AID
	return l, ks
}

// theKeysetSealOf is the seal with which a key log commits to ks.
func theKeysetSealOf(t *testing.T, ks *didcomm.KeySet) json.RawMessage {
	t.Helper()
	dsa, err := ks.DsaPub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := ks.KemPub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := iacrypto.KeySetAnchor(ks.XPub[:], kem, ks.EdPub, dsa)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	return seal
}

// anAddress serves an identity's published answer, and answers the question
// whether it holds that identity's keys with prove. It counts that question.
type anAddress struct {
	URL string

	mu     sync.Mutex
	answer map[string]any
	prove  http.HandlerFunc
	asked  int
}

// anAddressServing serves answer at a local address, with prove for the key proof.
func anAddressServing(t *testing.T, answer map[string]any, prove http.HandlerFunc) *anAddress {
	t.Helper()
	a := &anAddress{answer: answer, prove: prove}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		doc, proof := a.answer, a.prove
		if r.URL.Path == "/api/identity/proof" {
			a.asked++
		}
		a.mu.Unlock()
		if r.URL.Path == "/api/identity/proof" {
			proof(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	a.URL = srv.URL
	return a
}

func (a *anAddress) timesAsked() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked
}

// provenWith answers the question with a proof signed by ks, for the origin
// asked and off from this clock.
func provenWith(ks *didcomm.KeySet, off time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p, err := didcomm.ProveKeysInForce(ks, "", q.Get("origin"), q.Get("challenge"), time.Now().Add(off))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(p)
	}
}
