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

// Nobody stores a credential's record directly, neither a controller nor the owner at their own device: a withdrawn
// grant stays withdrawn, and nothing new is recorded.
func TestNoRouteStoresACredentialsRecordDirectly(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(&asset.Asset{ID: "a1", DisplayName: "a1", AssetType: "ai_agent", PairwiseAID: agent,
		DelegatorAID: s.OwnerRootAID(), Capabilities: []string{"system.info.read"}}, coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	s.withdrawIssued(said)
	withdrawn, err := s.DataStore.GetCredential(said)
	if err != nil || withdrawn == nil || s.findCapabilityGrant(agent) != nil {
		t.Fatalf("the grant was not withdrawn: %+v, %v", withdrawn, err)
	}
	again := *withdrawn
	again.Status = "issued"
	added := store.CredentialRecord{SAID: "Eadded", IssuerAID: s.OwnerRootAID(), HolderAID: agent, SchemaSAID: withdrawn.SchemaSAID, Status: "issued"}

	target, err := s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]store.CredentialRecord{"one there is": again, "a new one": added} {
		body, _ := json.Marshal(record)
		resetSeenSignatures(t)
		for who, r := range map[string]*http.Request{
			"a controller": asThatMachineTo(t, target, w.ctlAID, http.MethodPost, "/api/store/credential", string(body), w.ctlSeed, "", time.Time{}),
			"the owner":    local(http.MethodPost, "/api/store/credential", string(body)),
		} {
			rec := httptest.NewRecorder()
			if s.router.ServeHTTP(rec, r); rec.Code < http.StatusBadRequest {
				t.Errorf("%s: %s storing a record got %d %s", name, who, rec.Code, rec.Body)
			}
		}
	}
	if s.findCapabilityGrant(agent) != nil {
		t.Error("a withdrawn grant stands again")
	}
	if kept, _ := s.DataStore.GetCredential("Eadded"); kept != nil {
		t.Error("a record was kept")
	}
}
