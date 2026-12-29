package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/permission"
)

// A controller whose person is vouched for at a low score may take an action
// marked as needing none, through the real route. The same action is refused
// when it says nothing, and when it names a score above theirs.
func TestAControllerAtALowScoreMayTakeAnActionThatNeedsNone(t *testing.T) {
	const route = "GET /api/profile"
	s := newAuthTestServer(t)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	r := s.buildRouter()
	moment := time.Now()
	ask := func(score int) *httptest.ResponseRecorder {
		// Each request its own moment, so none is refused as a reused signature.
		moment = moment.Add(-time.Second)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, asThatMachineScored(t, "", aid, "GET", "/api/profile", "", seed,
			authprovider.LevelHigh, moment, score))
		return w
	}
	if w := ask(10); w.Code != http.StatusForbidden {
		t.Fatalf("an action that says nothing was open at 10: %d %s", w.Code, w.Body.String())
	}
	controllerNeedsScore(t, route, 50)
	if w := ask(49); w.Code != http.StatusForbidden {
		t.Fatalf("an action needing 50 was open at 49: %d %s", w.Code, w.Body.String())
	}
	if w := ask(50); w.Code != http.StatusOK {
		t.Fatalf("an action needing 50 was refused at 50: %d %s", w.Code, w.Body.String())
	}
	controllerNeedsScore(t, route, permission.NoMinimumScore)
	if w := ask(10); w.Code != http.StatusOK {
		t.Fatalf("an action that needs no score was refused at 10: %d %s", w.Code, w.Body.String())
	}
}

// A route the core sets below the default needs that score and no more: set to
// 50, it is open at 50 and refused at 49. An add-on may raise it from there.
func TestARouteSetBelowTheDefaultNeedsThatScore(t *testing.T) {
	const route = "GET /api/profile"
	at := func(score int) bool {
		ok, _ := mayThisControllerDoThis("GET", "/api/profile", "EMachine",
			authprovider.Result{Score: score, Measured: true, At: time.Now().UTC()})
		return ok
	}
	for _, needs := range []int{1, 50, 79} {
		controllerNeedsScore(t, route, needs)
		if at(needs-1) || !at(needs) {
			t.Errorf("set to %d: open at %d is %v, open at %d is %v", needs, needs-1, at(needs-1), needs, at(needs))
		}
	}
	controllerNeedsScore(t, route, 50)
	for asked, want := range map[int]int{permission.NoMinimumScore: 50, 0: 50, 10: 50, 60: 60, 90: 90, -1: -1} {
		onlyAddons(t, Addon{ID: "asks", ControllerMinimumScore: map[string]int{route: asked}})
		if got := minimumScoreFor(route); got != want {
			t.Errorf("an add-on asking %d made the minimum %d, want %d", asked, got, want)
		}
	}
}

// Where the core sets a route's two spellings differently, the stricter holds,
// and a 0 written for one of them is the default, not a spelling left out.
func TestTheStricterOfARoutesTwoSpellingsHolds(t *testing.T) {
	const route = "GET /api/profile"
	for _, c := range []struct{ plain, slash, want int }{
		{50, permission.NoMinimumScore, 50},
		{permission.NoMinimumScore, 50, 50},
		{50, 60, 60},
		{60, 50, 60},
		{permission.NoMinimumScore, -1, -1},
		{permission.NoMinimumScore, 0, permission.DefaultMinimumScore},
		{0, permission.NoMinimumScore, permission.DefaultMinimumScore},
		{50, 0, permission.DefaultMinimumScore},
		{0, 50, permission.DefaultMinimumScore},
		{0, 90, 90},
		{0, -1, -1},
	} {
		controllerNeedsScore(t, route, c.plain)
		controllerNeedsScore(t, route+"/", c.slash)
		if got := minimumScoreFor(route); got != c.want {
			t.Errorf("%d and %d were read as %d, want %d", c.plain, c.slash, got, c.want)
		}
	}
}

// Needing no score opens nothing on the owner-only list.
func TestNeedingNoScoreDoesNotOpenAnOwnerOnlyAction(t *testing.T) {
	controllerNeedsScore(t, "POST /api/rotation", permission.NoMinimumScore)
	sure := authprovider.Result{Score: 100, Measured: true, At: time.Now().UTC()}
	if ok, _ := mayThisControllerDoThis("POST", "/api/rotation", "EMachine", sure); ok {
		t.Fatal("an owner-only action was opened to a controller")
	}
	if got := whyAControllerWasRefused("POST", "/api/rotation", sure); got != reasonOwnerOnly {
		t.Fatalf("refused as %q", got)
	}
}

// Only the core says that a route needs no score. An add-on that says so
// changes nothing, on its own routes too, and one that asks for a score is
// heard over the core's mark.
func TestOnlyTheCoreSaysThatARouteNeedsNoScore(t *testing.T) {
	const own, marked = "POST /api/an-add-ons-own", "GET /api/profile"
	addon := func(min int) {
		onlyAddons(t, Addon{ID: "asks", ControllerMinimumScore: map[string]int{own: min, marked: min}})
	}
	addon(permission.NoMinimumScore)
	for _, route := range []string{own, marked} {
		if got := minimumScoreFor(route); got != 0 {
			t.Errorf("%s: an add-on set the minimum to %d", route, got)
		}
	}
	controllerNeedsScore(t, marked, permission.NoMinimumScore)
	for _, route := range []string{marked, marked + "/"} {
		if got := minimumScoreFor(route); got != permission.NoMinimumScore {
			t.Errorf("%s: the core's mark was read as %d", route, got)
		}
	}
	for asked, want := range map[int]int{0: permission.NoMinimumScore, 50: 50, 90: 90, -1: -1} {
		addon(asked)
		if got := minimumScoreFor(marked); got != want {
			t.Errorf("an add-on asking %d made the minimum %d, want %d", asked, got, want)
		}
	}
}
