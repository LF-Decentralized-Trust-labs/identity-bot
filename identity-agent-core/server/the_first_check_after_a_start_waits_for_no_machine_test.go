package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/store"
)

// startedOnWhatItKeptBefore is w's Identity Agent started on data kept before
// its machine was removed, behind its whole router. Its witnesses hold the
// removal, unless fails says why they cannot be read; asked counts the readings.
func startedOnWhatItKeptBefore(t *testing.T, w *controllerWorld, asked *int, fails *error) *CoreServer {
	t.Helper()
	earlier := anEarlierCopy(t, w)
	if err := w.s.revokeController(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	aid := w.s.thisIdentityAgentsIdentifier()
	s := startedOn(t, w, earlier, func() ([]store.EventRecord, error) {
		*asked++
		if *fails != nil {
			return nil, *fails
		}
		return w.s.DataStore.GetEvents(aid)
	})
	s.router = s.buildRouter()
	if !lists(t, s, w.ctlAID) {
		t.Fatal("the earlier copy does not list the machine, so this proves nothing")
	}
	return s
}

// lists is whether the owner, asking at this computer, is shown the machine.
func lists(t *testing.T, s *CoreServer, machine string) bool {
	t.Helper()
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local("GET", "/api/controllers", ""))
	var out struct {
		Controllers []ControllerGrant `json:"controllers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("the owner's list: %d %s", rec.Code, rec.Body)
	}
	for _, g := range out.Controllers {
		if g.ControllerAID == machine {
			return true
		}
	}
	return false
}

// With no machine listed there is none to remove, and the witnesses are left alone.
func TestTheTickAsksNoWitnessWhereNoMachineIsListed(t *testing.T) {
	w := newControllerWorld(t)
	var asked int
	var fails error
	s := startedOnWhatItKeptBefore(t, w, &asked, &fails)
	if err := s.controllers().Revoke(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	s.keepTheLogLevel()
	if asked != 0 {
		t.Fatalf("the witnesses were asked %d time(s)", asked)
	}
}

// An add-on asks what the gate asks before it admits a machine: it is told that
// the answer is not known, and the answer takes in the removal.
func TestAnAddOnAsksWhetherTheKeyLogIsKnownToBeLevel(t *testing.T) {
	w := newControllerWorld(t)
	var asked int
	fails := errors.New("too few witnesses answered")
	s := startedOnWhatItKeptBefore(t, w, &asked, &fails)
	now := time.Now()
	setFor(t, witnessClock, func() time.Time { return now })
	h := hostWrapper{s}
	if err := h.KeyLogIsLevel(); !errors.Is(err, fails) || !lists(t, s, w.ctlAID) {
		t.Fatalf("the witnesses cannot be read, and an add-on is told: %v", err)
	}
	fails, now = nil, now.Add(levelRetryEvery)
	for range 3 {
		if err := h.KeyLogIsLevel(); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 2 || lists(t, s, w.ctlAID) {
		t.Fatalf("asked %d times, and the machine is still listed: %v", asked, lists(t, s, w.ctlAID))
	}
}

func TestTheTickLearnsOfARemovalThoughNoMachineAsks(t *testing.T) {
	w := newControllerWorld(t)
	var asked int
	var fails error
	s := startedOnWhatItKeptBefore(t, w, &asked, &fails)
	s.keepTheLogLevel()
	if asked != 1 || lists(t, s, w.ctlAID) {
		t.Fatalf("the witnesses were asked %d time(s), and the removed machine is still listed: %v", asked, lists(t, s, w.ctlAID))
	}
	s.keepTheLogLevel()
	if asked != 1 {
		t.Fatalf("a check that still stands was made again: %d", asked)
	}
}

// Where the witnesses cannot be read, the tick asks them again, and no sooner
// than a request would.
func TestTheTickTriesAFailedCheckAgain(t *testing.T) {
	w := newControllerWorld(t)
	var asked int
	fails := errors.New("too few witnesses answered")
	s := startedOnWhatItKeptBefore(t, w, &asked, &fails)
	now := time.Now()
	setFor(t, witnessClock, func() time.Time { return now })
	s.keepTheLogLevel()
	s.keepTheLogLevel()
	if asked != 1 {
		t.Fatalf("asked %d times at once", asked)
	}
	if !lists(t, s, w.ctlAID) {
		t.Fatal("removed on no evidence")
	}
	fails, now = nil, now.Add(levelRetryEvery)
	s.keepTheLogLevel()
	if asked != 2 || lists(t, s, w.ctlAID) {
		t.Fatalf("asked %d times, and the machine is still listed: %v", asked, lists(t, s, w.ctlAID))
	}
}
