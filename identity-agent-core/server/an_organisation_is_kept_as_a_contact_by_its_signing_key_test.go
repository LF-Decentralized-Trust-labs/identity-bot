package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
)

// An organisation founded with its owner lists two keys, the machine's and the
// owner's, and only the machine's carries weight. Another Identity Agent that
// reads its log as served, verifies it and keeps it as a contact takes the
// machine's key as the organisation's, the one drivers.TheSigningKey names,
// and the store settles the same key from the events. Fails with the store
// reading the key by a rule of its own that refuses every event of more than
// one key: no organisation is then kept as a verified contact.
func TestAnOrganisationFoundedWithItsOwnerIsKeptAsAContact(t *testing.T) {
	m, _, _ := aMachineFoundedByExchange(t)
	aid := m.thisIdentityAgentsIdentifier()
	rec := httptest.NewRecorder()
	m.buildRouter().ServeHTTP(rec, remote("GET", "/public/oobi/"+aid, ""))
	var doc struct {
		KEL []map[string]interface{} `json:"kel"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil || len(doc.KEL) == 0 {
		t.Fatalf("the organisation's log was not served: %d %s", rec.Code, rec.Body.String())
	}
	in, ok := drivers.ValidateKELInputFromRecords(aid, doc.KEL)
	if !ok {
		t.Fatal("the served log carries no event bytes")
	}
	verdict, err := m.KeriDriver.ValidateKELBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	key, err := verdict.SigningKey()
	if err != nil {
		t.Fatalf("the organisation's log names no signing key: %v", err)
	}
	if key != verdict.CurrentKeys[0] || len(verdict.CurrentKeys) != 2 {
		t.Fatalf("the signing key is not the machine's: %s of %v", key, verdict.CurrentKeys)
	}

	other := agentWithNoIdentity(t)
	if err := other.DataStore.SaveContactKEL(store.ContactKELRecord{AID: aid, KEL: doc.KEL, KelVerified: true}); err != nil {
		t.Fatalf("the organisation's verified log was not kept as a contact: %v", err)
	}
	held, err := other.DataStore.GetContactKEL(aid)
	if err != nil || held == nil || !held.KelVerified || held.CurrentPublicKey != key {
		t.Fatalf("the contact's key is not the organisation's signing key: %+v err=%v", held, err)
	}
	if err := other.DataStore.SaveContactKEL(store.ContactKELRecord{AID: aid, KEL: doc.KEL, KelVerified: true,
		CurrentPublicKey: verdict.CurrentKeys[1]}); err == nil {
		t.Fatal("the owner's key was kept as the organisation's")
	}
}
