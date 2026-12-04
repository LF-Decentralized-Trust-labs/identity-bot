package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"identity-agent-core/endpoint"
	"identity-agent-core/store"
)

// A machine somebody else set up is told the origin it is served at, with the
// expectation that names who may claim it. It is kept, and becomes one of the
// machine's own origins, only when the founding that expectation admitted
// commits; nobody else's origin ever is.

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
	return s
}

// expect tells the machine what to expect through its own router, as a caller
// over the network does: the route is open to anybody while it is unclaimed.
func expect(s *CoreServer, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := remote(http.MethodPost, "/api/provisioning/expect", body)
	r.Header.Set("Content-Type", "application/json")
	s.buildRouter().ServeHTTP(w, r)
	return w
}

func ownsOrigin(s *CoreServer, origin string) bool {
	return slices.Contains(s.EndpointService.OwnURLs(), origin)
}

func keptOrigin(s *CoreServer) string {
	b, _ := os.ReadFile(filepath.Join(s.DataDir, servedOriginFile))
	return string(b)
}

// The whole founding, through the owner's device and the machine's routes: the
// machine answers at an address that is not its loopback, as one behind its
// host does, and the owner's device founds it only because the machine proves
// its keys at the origin it was told. Without the origin the founding stays
// committed, waiting for that proof.
func TestAFoundingCompletesWhereTheMachineIsServed(t *testing.T) {
	for _, told := range []bool{true, false} {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		m.EndpointService = endpoint.New(nil, 1) // its loopback is not where the owner reaches it
		owner := adoptingOwner(t)
		claimer, _, _, err := owner.mintAMachineOwnerIdentity("claimer", machineKindIndividual)
		if err != nil {
			t.Fatal(err)
		}
		code := m.offeredFromItsScreen(t)
		origin := ""
		if told {
			origin = m.srv.URL
		}
		// As the host tells it; the route itself refuses an origin with a code
		// from a screen, which this harness uses to skip the witnesses.
		forgetExpectedClaim()
		if err := setExpectedFounding(code, claimer, origin); err != nil {
			t.Fatal(err)
		}
		rec, a := adopt(t, owner, m.srv.URL, code, claimer)
		if told {
			if rec.Code != http.StatusOK || a.State != store.AttemptFounded {
				t.Fatalf("told its origin, the founding did not complete: %d %s %s", rec.Code, a.State, a.Error)
			}
			if !ownsOrigin(m.CoreServer, m.srv.URL) || keptOrigin(m.CoreServer) != m.srv.URL+"\n" {
				t.Fatalf("the founded machine does not keep the origin it was told: %v", m.EndpointService.OwnURLs())
			}
		} else if a.State != store.AttemptCommitted || a.Reason != reasonWaitingForProof {
			t.Fatalf("not told its origin, the founding is %s (%s), and should wait for the proof", a.State, a.Reason)
		}
	}
}

// Somebody who reaches an unclaimed machine first and tells it their own
// origin gets nothing kept: after a restart the machine has forgotten them,
// and a later founding keeps only the origin its own expectation carried.
func TestAnOriginToldBySomebodyFirstIsNotKept(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedRemain+`","owner_aid":"`+servedOther+`","origin":"`+hostElsewhere+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	if ownsOrigin(s, hostElsewhere) || keptOrigin(s) != "" {
		t.Fatal("an origin was kept before any founding")
	}
	forgetExpectedClaim() // a restart: what it was told lives in memory
	again := &CoreServer{DataDir: s.DataDir, EndpointService: endpoint.New(nil, 8080)}
	again.loadServedOrigin()
	if ownsOrigin(again, hostElsewhere) {
		t.Fatal("after a restart the machine answers for an origin nobody founded it with")
	}
}

func TestAKeptOriginOutlivesARestart(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if err := s.recordServedOrigin(hostOrigin); err != nil {
		t.Fatal(err)
	}
	again := &CoreServer{DataDir: s.DataDir, EndpointService: endpoint.New(nil, 8080)}
	again.loadServedOrigin()
	if !ownsOrigin(again, hostOrigin) {
		t.Fatalf("after a restart the machine no longer answers for %s: %v", hostOrigin, again.EndpointService.OwnURLs())
	}
}

// Whoever arrives second, with another claim and another origin, moves
// neither: the expectation holds the first origin.
func TestASecondCallerCannotMoveTheOrigin(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if w := expect(s, `{"claim_token":"`+servedClaim+`","owner_aid":"`+servedOwner+`","origin":"`+hostOrigin+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the expectation was refused: %d %s", w.Code, w.Body)
	}
	if w := expect(s, `{"claim_token":"`+servedRemain+`","owner_aid":"`+servedOther+`","origin":"`+hostElsewhere+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("a second caller was answered %d", w.Code)
	}
	if got := expectedOrigin(); got != hostOrigin {
		t.Fatalf("a second caller moved the origin held to %q", got)
	}
}

// While a founding is prepared the same claim is answered as held only with
// the same origin: told another, the host would be answered yes for an origin
// nothing holds.
func TestAPreparedFoundingHoldsOnlyItsOwnOrigin(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	code := m.offeredFromItsScreen(t)
	c := claimFor(t, owner, m, code, false)
	c.prepare(t, m)
	clearLocalPairingOffer() // as the host re-arms it: the code is no longer on its screen
	if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": code, "owner_aid": c.attempt.ClaimerAID})); status != http.StatusOK {
		t.Fatalf("the prepared claim with its own (no) origin was answered %d", status)
	}
	if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": code, "owner_aid": c.attempt.ClaimerAID, "origin": hostElsewhere})); status != http.StatusConflict {
		t.Fatalf("the prepared claim with another origin was answered %d", status)
	}
}

// Once the machine has an identity, nobody tells it anything, its origin
// included.
func TestAFoundedMachineIsToldNoOrigin(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{AID: proofAgentAID}); err != nil {
		t.Fatal(err)
	}
	if w := expect(s, `{"claim_token":"`+servedRemain+`","owner_aid":"`+servedOther+`","origin":"`+hostElsewhere+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("a founded machine was told something: %d", w.Code)
	}
	if ownsOrigin(s, hostElsewhere) || expectedOrigin() != "" {
		t.Fatal("a founded machine took an origin")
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
	if expectedAdoptionHeld() || expectedOrigin() != "" {
		t.Fatal("the refused expectation left something behind")
	}
}

// A restore names the origin the machine is reached at already (ADR-034
// Amendment 3); it is held with the restore and kept when the restore goes
// live, never before.
func TestARestoreHoldsItsOriginUntilItGoesLive(t *testing.T) {
	s := aMachineNobodyHasClaimed(t)
	body := `{"claim_token":"` + servedClaim + `","owner_aid":"` + servedOwner + `","expect":"` + store.ExchangeKindRestoreIdentity +
		`","identifier":"EAnIdentityToBringBack","origin":"` + hostOrigin + `"}`
	if w := expect(s, body); w.Code != http.StatusOK {
		t.Fatalf("the restore expectation was refused: %d %s", w.Code, w.Body)
	}
	if expectedOrigin() != hostOrigin || ownsOrigin(s, hostOrigin) || keptOrigin(s) != "" {
		t.Fatal("a restore's origin was kept before the restore went live, or not held")
	}
}

// A machine restarted while a founding is prepared holds the claim it admitted
// again, its origin with it, so the founding it then commits keeps that origin.
func TestARestartWhilePreparedHoldsTheAdmittedOrigin(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	code := m.offeredFromItsScreen(t)
	c := claimFor(t, owner, m, code, false)
	forgetExpectedClaim()
	if err := setExpectedFounding(code, c.attempt.ClaimerAID, hostOrigin); err != nil {
		t.Fatal(err)
	}
	if status, _, body := c.prepare(t, m); status != http.StatusOK {
		t.Fatalf("prepare: %d %s", status, body)
	}
	m.restart(t)
	if got := expectedOrigin(); got != hostOrigin {
		t.Fatalf("after a restart while prepared the machine holds origin %q, not the one its claim came with", got)
	}
	if ownsOrigin(m.CoreServer, hostOrigin) {
		t.Fatal("the origin became the machine's own before the founding committed")
	}
}
