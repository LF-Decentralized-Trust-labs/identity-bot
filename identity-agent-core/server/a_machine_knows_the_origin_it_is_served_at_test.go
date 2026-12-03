package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/endpoint"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// A machine somebody else set up is told the origin it is served at, on the
// expectation that names who may claim it, and from then on proves its keys
// there; nobody else moves it.

const (
	hostOrigin    = "http://127.0.0.1:39559"
	hostElsewhere = "https://somebody-else.example:443"
	servedClaim   = "a-claim-token-for-this-machine"
	servedOwner   = "EOwnerWhoMayClaimThisMachine"
	servedOther   = "EAnotherWhoWouldLikeTo"
	servedRemain  = "a-claim-token-somebody-else"
)

// aMachineNobodyHasClaimed is a machine reached through its host, with no
// identity yet and nothing told.
func aMachineNobodyHasClaimed(t *testing.T) *CoreServer {
	t.Helper()
	forgetExpectedClaim()
	clearLocalPairingOffer()
	t.Cleanup(func() { forgetExpectedClaim(); clearLocalPairingOffer() })
	s := agentWithNoIdentity(t)
	s.EndpointService = endpoint.New(nil, 8080)
	s.proofLimiter = newIPRateLimiter(600, time.Minute)
	return s
}

func expect(s *CoreServer, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handleProvisioningExpect(w, remote(http.MethodPost, "/api/provisioning/expect", body))
	return w
}

// itsFoundedNow gives the machine an identity and the messaging keys it proves
// them with, as a founding leaves it, and returns the log that commits to them.
func itsFoundedNow(t *testing.T, s *CoreServer) []map[string]interface{} {
	t.Helper()
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{AID: proofAgentAID}); err != nil {
		t.Fatal(err)
	}
	ks, err := didcomm.GenerateKeySet(proofAgentAID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.storeKeySetFor(proofAgentAID, ks); err != nil {
		t.Fatal(err)
	}
	return []map[string]interface{}{{"t": "icp", "i": proofAgentAID, "a": []interface{}{anchorOf(t, ks)}}}
}

func ownsOrigin(s *CoreServer, origin string) bool {
	return slices.Contains(s.EndpointService.OwnURLs(), origin)
}

func TestAMachineProvesItsKeysAtTheOriginItIsServedAt(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	log := itsFoundedNow(t, s)
	p := theProofIn(t, askForProof(s, hostOrigin, proofFresh))
	if err := didcomm.CheckKeyProof(p, proofAgentAID, hostOrigin, proofFresh, log, "", time.Now()); err != nil {
		t.Fatalf("the proof at the origin it is served at does not verify: %v", err)
	}
	// It is an address the machine answers for, not one it publishes.
	if got := s.EndpointService.CurrentURL(); strings.HasPrefix(got, hostOrigin) {
		t.Errorf("the origin it is served at became the address it publishes: %s", got)
	}
}

// Without being told, the same machine refuses, as on main: the origin is the
// host's, and it is not one of the machine's own.
func TestAMachineNotToldWhereItIsServedSignsNothingThere(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	itsFoundedNow(t, s)
	if w := askForProof(s, hostOrigin, proofFresh); w.Code != http.StatusForbidden {
		t.Fatalf("it signed for an origin nobody told it: %d", w.Code)
	}
}

func TestTheOriginOutlivesARestart(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	again := &CoreServer{DataDir: s.DataDir, EndpointService: endpoint.New(nil, 8080)}
	again.loadServedOrigin()
	if !ownsOrigin(again, hostOrigin) {
		t.Fatalf("after a restart the machine no longer answers for %s: %v", hostOrigin, again.EndpointService.OwnURLs())
	}
}

// Whoever arrives second, with another claim and another origin, moves
// neither: the machine still answers for the first origin and not theirs.
func TestASecondCallerCannotMoveTheOrigin(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	if w := expect(s, `{"claim_token":"`+servedRemain+`","owner_aid":"`+servedOther+`","origin":"`+hostElsewhere+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("a second caller was answered %d", w.Code)
	}
	if ownsOrigin(s, hostElsewhere) || !ownsOrigin(s, hostOrigin) {
		t.Fatalf("a second caller moved the origin: %v", s.EndpointService.OwnURLs())
	}
	if kept, _ := os.ReadFile(filepath.Join(s.DataDir, servedOriginFile)); strings.TrimSpace(string(kept)) != hostOrigin {
		t.Fatalf("a second caller changed the kept origin to %q", kept)
	}
}

// Once the machine has an identity, nobody tells it anything, its origin
// included.
func TestAFoundedMachinesOriginIsNotMoved(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	itsFoundedNow(t, s)
	forgetExpectedClaim() // as a commit leaves it
	if w := expect(s, `{"claim_token":"`+servedRemain+`","owner_aid":"`+servedOther+`","origin":"`+hostElsewhere+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("a founded machine was told something: %d", w.Code)
	}
	if ownsOrigin(s, hostElsewhere) {
		t.Fatal("a founded machine was moved to another origin")
	}
}

func TestAnOriginThatIsNotOneIsRefusedAndNothingIsHeld(t *testing.T) {
	for _, bad := range []string{"http://127.0.0.1:39559/a/path", "ftp://box.example", "box.example", "https://user@box.example"} {
		s := aMachineNobodyHasClaimed(t)
		if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+bad+`"}`); w.Code != http.StatusBadRequest {
			t.Errorf("%s was answered %d", bad, w.Code)
		}
		if expectedAdoptionHeld() {
			t.Errorf("after refusing %s the machine holds an expectation anyway", bad)
		}
		if _, err := os.Stat(filepath.Join(s.DataDir, servedOriginFile)); err == nil {
			t.Errorf("%s was kept", bad)
		}
	}
}

// A computer offered from its own screen is told who may claim it by the
// person who read the code, and never where it is served: only whoever set a
// machine up serves it anywhere.
func TestACodeFromAScreenDoesNotSayWhereTheMachineIsServed(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	localOffer.Lock()
	localOffer.token, localOffer.expires = servedClaim, time.Now().Add(time.Minute)
	localOffer.Unlock()
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusForbidden {
		t.Fatalf("a code from the screen said where the machine is served: %d", w.Code)
	}
	if ownsOrigin(s, hostOrigin) || expectedAdoptionHeld() {
		t.Fatal("the refused expectation left something behind")
	}
}

// A restore names the origin the machine is reached at already (ADR-034
// Amendment 3); the machine answers for it as for a founding's.
func TestARestoreExpectationMakesItsOriginTheMachinesOwn(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	body := `{"claim_token":"` + servedClaim + `","owner_aid":"` + servedOwner + `","expect":"` + store.ExchangeKindRestoreIdentity +
		`","identifier":"EAnIdentityToBringBack","origin":"` + hostOrigin + `"}`
	if w := expect(s, body); w.Code != http.StatusOK {
		t.Fatalf("the restore expectation was refused: %d %s", w.Code, w.Body)
	}
	if !ownsOrigin(s, hostOrigin) {
		t.Fatalf("the machine does not answer for the origin its restore names: %v", s.EndpointService.OwnURLs())
	}
}

func anchorOf(t *testing.T, ks *didcomm.KeySet) map[string]interface{} {
	t.Helper()
	dsa, _ := ks.DsaPub.MarshalBinary()
	kem, _ := ks.KemPub.MarshalBinary()
	anchor, err := iacrypto.KeySetAnchor(ks.XPub[:], kem, ks.EdPub, dsa)
	if err != nil {
		t.Fatal(err)
	}
	return anchor
}
