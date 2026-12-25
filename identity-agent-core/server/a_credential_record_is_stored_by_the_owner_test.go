package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/store"
)

// A credential's record is written by the owner. A controller is refused, for a new record and for one there is, and a
// withdrawn grant stays withdrawn; the owner at their own device is served.
func TestACredentialRecordIsStoredByTheOwner(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(&asset.Asset{ID: "a1", DisplayName: "a1", AssetType: "ai_agent", PairwiseAID: agent,
		DelegatorAID: s.OwnerRootAID(), Capabilities: []string{"system.info.read"}}, coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	s.withdrawIssued(said)
	if s.findCapabilityGrant(agent) != nil {
		t.Fatal("the grant was not withdrawn")
	}
	withdrawn, err := s.DataStore.GetCredential(said)
	if err != nil || withdrawn == nil {
		t.Fatalf("the withdrawn grant's record: %v", err)
	}
	again := *withdrawn
	again.Status = "issued"
	added := store.CredentialRecord{SAID: "Eadded", IssuerAID: s.OwnerRootAID(), HolderAID: agent, SchemaSAID: withdrawn.SchemaSAID, Status: "issued"}

	target, err := s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]store.CredentialRecord{"one there is": again, "a new one": added} {
		resetSeenSignatures(t)
		body, _ := json.Marshal(record)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, asThatMachineTo(t, target, w.ctlAID, http.MethodPost, "/api/store/credential", string(body), w.ctlSeed, "", time.Time{}))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: a controller storing a record got %d %s, want 403", name, rec.Code, rec.Body)
		}
	}
	if s.findCapabilityGrant(agent) != nil {
		t.Error("a withdrawn grant stands again")
	}
	if kept, _ := s.DataStore.GetCredential("Eadded"); kept != nil {
		t.Error("the controller's record was kept")
	}

	body, _ := json.Marshal(store.CredentialRecord{SAID: "Eowners", IssuerAID: s.OwnerRootAID()})
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(http.MethodPost, "/api/store/credential", string(body)))
	if rec.Code != http.StatusCreated {
		t.Errorf("the owner storing a record got %d %s, want 201", rec.Code, rec.Body)
	}
}
