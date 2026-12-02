package server

import (
	"encoding/json"
	"errors"
	"identity-agent-core/secureenclave"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/endpoint"
	"identity-agent-core/store"
)

// Every route that has to derive from the root seed answers the same way
// where no root seed is stored: 409, one title, and the code `no_root_seed` a
// client keys on. Nothing makes a seed for a route that needs one (decision 2 of
// ADR-029 Amendment 10),
// so this is a refusal and never a fault. Taking refuseIfRootSeedRefused out
// of any one of these handlers turns its answer into a 500 or 503 and fails
// the matching test below.

func theRefusalWasAnswered(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusConflict {
		t.Fatalf("%s: got %d, want 409: %s", name, w.Code, w.Body)
	}
	var body ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: not the shared body: %v: %s", name, err, w.Body)
	}
	if body.Code != noRootSeedCode || body.Error != "No root seed is stored here" || body.Details == "" {
		t.Fatalf("%s: not the shared refusal body: %s", name, w.Body)
	}
}

// aMachineThatHoldsNoSeed is an Identity Agent with no identity and no root
// seed: a machine that could not make one, or a core nobody has started.
func aMachineThatHoldsNoSeed(t *testing.T) *CoreServer {
	t.Helper()
	resetPairingOfferForTest()
	t.Cleanup(resetPairingOfferForTest)
	s := agentWithNoIdentity(t)
	s.EndpointService = endpoint.New(nil, 0)
	if secureenclave.ARootSeedIsStored(s.DataDir) {
		t.Fatal("a seed is stored, so this is not the case under test")
	}
	t.Cleanup(func() {
		if secureenclave.ARootSeedIsStored(s.DataDir) {
			t.Error("a route that needed a root seed made one")
		}
	})
	return s
}

func TestAskCreateAnswersThatNoSeedIsStored(t *testing.T) {
	s := aMachineThatHoldsNoSeed(t)
	w := httptest.NewRecorder()
	s.handleAskCreate(w, httptest.NewRequest(http.MethodPost, "/api/ask/create", strings.NewReader(`{"t":2}`)))
	theRefusalWasAnswered(t, "ask create", w)
}

func TestAddEmployeeAnswersThatNoSeedIsStored(t *testing.T) {
	s := aMachineThatHoldsNoSeed(t)
	ah, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ah.Store.UpsertAsset(asset.Asset{ID: "site", PairwiseAID: "ESite"}); err != nil {
		t.Fatal(err)
	}
	s.assetHandler = ah
	w := httptest.NewRecorder()
	s.handleCreateEmployeeInvite(w, httptest.NewRequest(http.MethodPost, "/api/employees/invites",
		strings.NewReader(`{"role":"Staff","label":"x","max_uses":1,"asset_id":"site"}`)))
	theRefusalWasAnswered(t, "add employee", w)
}

func TestSignerInviteAnswersThatNoSeedIsStored(t *testing.T) {
	s := aMachineThatHoldsNoSeed(t)
	ah, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.assetHandler = ah
	if err := s.DataStore.SaveProfile(store.ProfileData{OrgName: "An Organisation"}); err != nil {
		t.Fatalf("profile: %v", err)
	}
	w := httptest.NewRecorder()
	s.handleCreateSignerInvite(w, httptest.NewRequest(http.MethodPost, "/api/signer/invites", nil))
	theRefusalWasAnswered(t, "signer invite", w)
}

func TestProvisioningPairingAnswersThatNoSeedIsStored(t *testing.T) {
	s := aMachineThatHoldsNoSeed(t)
	w := httptest.NewRecorder()
	s.handleProvisioningPairing(w, httptest.NewRequest(http.MethodGet, "/api/provisioning/pairing", nil))
	theRefusalWasAnswered(t, "provisioning pairing", w)
}

// Founding a machine mints the identity it answers to, which needs the seed.
func TestAdoptAnswersThatNoSeedIsStored(t *testing.T) {
	s := adoptingOwner(t)
	// The owner's seed is gone from this computer.
	if err := os.Remove(filepath.Join(s.DataDir, "secureenclave", "root_seed.key")); err != nil {
		t.Fatal(err)
	}

	rec, _ := adopt(t, s, "http://127.0.0.1:1", "code", "")
	theRefusalWasAnswered(t, "adopt", rec)
}

// That no seed is stored survives identitySigningSeed and ownKeyAt: it is
// still secureenclave.ErrNoRootSeed (so a route can answer no_root_seed) as
// well as errKeyUnavailable. Wrapping with %v instead of %w turned it into a
// bare errKeyUnavailable. And none of them makes a seed.
func TestThatNoSeedIsStoredSurvivesTheSigningKeyLookups(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	if err := os.Remove(filepath.Join(s.DataDir, "secureenclave", "root_seed.key")); err != nil {
		t.Fatal(err)
	}
	_, err := s.identitySigningSeed()
	if !isNoRootSeed(err) || !errors.Is(err, errKeyUnavailable) {
		t.Fatalf("identitySigningSeed lost that no seed is stored: %v", err)
	}
	_, _, err = s.ownKeyAt("DAnyKey")
	if !isNoRootSeed(err) || !errors.Is(err, errKeyUnavailable) {
		t.Fatalf("ownKeyAt lost that no seed is stored: %v", err)
	}
	if err := s.keyCanSign(); !isNoRootSeed(err) {
		t.Fatalf("keyCanSign lost that no seed is stored: %v", err)
	}
	if _, err := s.ownRotationKeys(); !isNoRootSeed(err) {
		t.Fatalf("ownRotationKeys lost that no seed is stored: %v", err)
	}
	if secureenclave.ARootSeedIsStored(s.DataDir) {
		t.Fatal("looking for the signing key made a root seed")
	}
}
