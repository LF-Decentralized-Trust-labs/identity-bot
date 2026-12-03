package login

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/secureenclave/seedwraptest"
)

// The registry POST is reached (the relationship has a seed and an inception),
// and goes through PeerClient, not the plain HTTPClient.
func TestThePairwiseKeyIsPostedToTheRegistryThroughThePeerClient(t *testing.T) {
	var calls []string
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, "registry "+r.URL.Path)
	}))
	defer reg.Close()
	store, err := NewRelationshipStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		Store:      store,
		dataDir:    t.TempDir(),
		HTTPClient: &http.Client{Transport: recordingTransport{"plain", &calls}},
		PeerClient: func(string) *http.Client {
			return &http.Client{Transport: countingTransport{"guarded", &calls}}
		},
	}
	root := make([]byte, 64)
	copy(root, "a root seed for the registry test, and for nothing else 00000000")
	if err := seedwraptest.ThisMachinesOwnSeedIs(h.dataDir, root); err != nil {
		t.Fatal(err)
	}
	rel, err := h.getOrCreateRelationship(partyForATest("Esite"), &ChallengeBundle{SiteOOBI: reg.URL + "/oobi/Esite"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.registerPairwiseOnDevRelay(rel, nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != "guarded /_dev/register" || calls[1] != "registry /_dev/register" {
		t.Fatalf("the registry POST was not made through the peer client: %v", calls)
	}
}

