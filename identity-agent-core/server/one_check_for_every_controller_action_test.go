package server

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
)

// The owner-only list is refused at any score, including the strongest a root
// device could vouch for.
func TestOwnerOnlyActionsAreRefusedAtAnyScore(t *testing.T) {
	s := newAuthTestServer(t)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	r := s.buildRouter()

	for i, route := range []struct{ method, path string }{
		{"POST", "/api/rotation"},
		{"DELETE", "/api/controllers/BSomeOtherMachine"},
		{"PUT", "/api/watcher/opt-out"},
		{"PUT", "/api/watcher/peers"},
	} {
		for j, vouched := range []int{0, 80, 100} {
			level := authprovider.Level("")
			if vouched > 0 {
				level = authprovider.LevelHigh
			}
			// Each request its own moment, so none is refused as a reused signature.
			at := time.Now().Add(-time.Duration(i*3+j) * time.Second)
			req := asThatMachineScored(t, "", aid, route.method, route.path, `{}`, seed, level, at, vouched)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s %s was allowed to a controller vouched at %d: %d %s",
					route.method, route.path, vouched, w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "owner's keys") {
				t.Errorf("%s %s was refused without saying it is done with the owner's keys: %s",
					route.method, route.path, w.Body.String())
			}
		}
	}
}

// An action whose minimum is set to 90 is refused at the placeholder 80, and
// opened by a fresh vouched statement of 95. A stale statement is not used,
// so it falls back to the placeholder and is refused again.
func TestAControllerActionNeedingNinetyIsRefusedAtThePlaceholder(t *testing.T) {
	const route = "GET /api/profile"
	controllerMinimumScore[route] = 90
	t.Cleanup(func() { delete(controllerMinimumScore, route) })

	s := newAuthTestServer(t)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	r := s.buildRouter()

	w := httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachine(t, aid, "GET", "/api/profile", "", seed, "", time.Time{}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("an action needing 90 was allowed at the placeholder 80: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "90") {
		t.Errorf("the refusal does not say what score was needed: %s", w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachineScored(t, "", aid, "GET", "/api/profile", "", seed,
		authprovider.LevelHigh, time.Now().Add(-time.Second), 95))
	if w.Code == http.StatusForbidden {
		t.Fatalf("a fresh vouched 95 was refused an action needing 90: %s", w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachineScored(t, "", aid, "GET", "/api/profile", "", seed,
		authprovider.LevelHigh, time.Now().Add(-2*controllerAuthenticationFreshness), 95))
	if w.Code != http.StatusForbidden {
		t.Fatalf("a vouched score from %s ago opened an action needing 90: %d",
			2*controllerAuthenticationFreshness, w.Code)
	}
}

// A vouched statement is judged by its own score, not by the placeholder.
//
// Not a protection yet: while the placeholder stands, a controller that sends
// no statement at all is judged at 80, so it can avoid a low vouched score by
// leaving the statement out. A vouched score means something only once real
// human authentication replaces the placeholder and a missing statement counts
// as nothing measured (ADR-050).
func TestAVouchedStatementIsJudgedByItsOwnScore(t *testing.T) {
	s := newAuthTestServer(t)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	r := s.buildRouter()

	w := httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachineScored(t, "", aid, "GET", "/api/profile", "", seed,
		authprovider.LevelHigh, time.Now(), 50))
	if w.Code != http.StatusForbidden {
		t.Fatalf("a vouched score of 50 cleared the default minimum of 80: %d", w.Code)
	}
}

// The decision compares scores, never named levels: a statement naming the
// strongest level with a low score is refused, and the badge shown for the
// placeholder is green.
func TestTheDecisionReadsTheScoreNotTheLevel(t *testing.T) {
	low := authprovider.Result{Level: authprovider.LevelHigh, Score: 10, Measured: true, At: time.Now().UTC()}
	if ok, _ := mayThisControllerDoThis("GET", "/api/profile", "EMachine", low); ok {
		t.Fatal("the strongest named level with a score of 10 was allowed")
	}
	ph := authprovider.UntilHumanAuthenticationIsBuilt(time.Now())
	if authprovider.BadgeForScore(ph.Score) != "green" {
		t.Fatal("the placeholder score is not shown green")
	}
}

// The owner-only list is exactly the one ADR-050 records: nothing more is
// closed, and nothing on it was dropped.
func TestTheOwnerOnlyListIsTheOneTheADRRecords(t *testing.T) {
	want := []string{
		"POST /api/controller/sign",
		"POST /api/controller/front-end-for",
		"DELETE /api/controller/front-end-for",
		"POST /api/machines/owner/sign",
		"POST /api/machines/owner-identity",
		"POST /api/pairing/adopt",
		// A founding's attempts are the owner's as the founding is: resuming
		// signs as the owner identity and anchors, abandoning gives it up.
		"GET /api/pairing/attempts",
		"POST /api/pairing/attempts/{id}/resume",
		"POST /api/pairing/attempts/{id}/abandon",
		// Asking a machine to replace an organisation's lost one signs as
		// the owner identity the organisation's log names.
		"POST /api/organisations/{aid}/replace-machine",
		"POST /api/store/event",
		"POST /api/contacts",
		"PUT /api/contacts/{aid}",
		"POST /api/contacts/resolve",
		"POST /api/scan/execute",
		"POST /api/ask/create",
		"DELETE /api/contacts/{aid}",
		"POST /api/controllers",
		"DELETE /api/controllers/{aid}",
		"POST /api/rotation",
		"POST /api/recovery/root-aid-rotation",
		"POST /api/keystore/root-seed",
		"PUT /api/keystore/recovery-phrase",
		"GET /api/keystore/recovery-phrase",
		"POST /api/keystore/recovery-phrase/open",
		"DELETE /api/keystore/recovery-phrase",
		"PUT /api/keystore/recovery-phrase/moving-to",
		"GET /api/keystore/recovery-phrase/moving-to",
		"POST /api/keystore/recovery-phrase/moving-to/open",
		"DELETE /api/keystore/recovery-phrase/moving-to",
		"POST /api/reset",
		"POST /api/inception",
		"POST /api/hybrid-inception",
		"POST /api/messaging-keys/prepare",
		"GET /api/events/witnesses-for-a-founding",
		"POST /api/owners/ceremony",
		"DELETE /api/owners/ceremony",
		"POST /api/interact",
		"POST /api/recovery/verify",
		"POST /api/recovery/start",
		"POST /api/recovery/sessions/{id}/activate",
		"POST /api/recovery/sessions/{id}/rotation",
		"POST /api/recovery/sessions/{id}/cancel",
		// Abandoning a restore removes the key material it wrote (ADR-029
		// Amendment 4).
		"POST /api/recovery/sessions/{id}/abandon",
		"PUT /api/recovery/who-holds-this",
		"PUT /api/recovery/duress-policy",
		"PUT /api/recovery/restore-wait",
		"POST /api/recovery/holdings",
		"POST /api/recovery/holdings/approve",
		"POST /api/recovery/holdings/stop",
		// The owner's device's side of a restore by an owner's approval (ADR-029
		// Amendment 6).
		"POST /api/restore/device/look",
		"POST /api/restore/device/approve",
		"POST /api/restore/device/decline",
		"POST /api/restore/device/outcome",
		"POST /api/signer/invites",
		"POST /api/signer/invites/{token}/redeem",
		// Asking the inviting app what it published for an invite this agent
		// redeemed: the same redeeming agent, signed with the redeem key (ADR-020).
		"POST /api/redeemed-invites/published",
		// Signing an ownership ceremony's rotation with the key this device derived
		// for the organisation: the owner's own act, from the device that holds it.
		"POST /api/redeemed-invites/ceremony-signature",
		// What this device makes of the owners a ceremony brings in, which its
		// owner agrees to sign on: asked from this device.
		"POST /api/redeemed-invites/ceremony-incoming-owners",
		"POST /api/recovery/retrieve",
		"POST /api/backup/export",
		"POST /api/backup/pull/{destID}",
		// Deleting the backups this machine holds for somebody else.
		"DELETE /api/backup/held/{identityAID}",
		"POST /api/sign",
		"POST /api/events/signature",
		// Key events, which ADR-050 lists under who the owner is, prepared and
		// committed signed (ADR-061).
		"POST /api/events/prepare",
		"POST /api/events/commit",
		// The break-glass root rotation's events, prepared before they are
		// committed signed with the rotation itself (ADR-061).
		"POST /api/recovery/root-aid-rotation/prepare",
		// Installing a key log, which decides what the identity is: the
		// root of trust (ADR-061).
		"POST /api/identity/restore",
		// The messaging keys an identity commits to, which ADR-050 lists
		// under the root of trust as preparing them is (ADR-061).
		"POST /api/keystore/messaging-seed",
		"POST /api/signing-requests/{id}/fulfil",
		"POST /api/signing-requests/{id}/refuse",
		"POST /api/signing-requests/sign-for-another",
		"POST /api/signing-requests/adopt",
		// Rewinding the key log to what the device that holds the key has, and
		// asking that device to approve an identity delegated from it: both
		// are the owner's, as the key events they stand in for are.
		"POST /api/key-log/unsigned-events/discard",
		"POST /api/assets/{id}/approval",
		"POST /api/didcomm/peers",
		"POST /api/providers",
		"POST /api/capability-registry/packs",
		"POST /api/capability-registry/{id}/enabled",
		"DELETE /api/capability-registry/{id}",
		"POST /api/sealed/send",
		"PUT /api/watcher/opt-out",
		"PUT /api/watcher/peers",
		"PUT /api/watcher/trusted",
		"PUT /api/watcher/hints",
		"POST /api/watcher/alerts/{id}/acknowledge",
		"POST /api/watcher/alerts/{id}/resolve",
		// Which front ends of a utility app people may sign in through, and the
		// once-only declaration for an app made before it could say.
		"PUT /api/assets/{id}/front-ends",
		"PUT /api/assets/{id}/front-ends/offered",
		"PUT /api/assets/{id}/relay-id",
		"PUT /api/assets/{id}/back-end",
		// Whether a utility app's installed front end must prove its key in
		// hardware (ADR-072 Amendment 17): either way it changes what the owner
		// required.
		"PUT /api/assets/{id}/require-hardware-key",
		"DELETE /api/assets/{id}/app-key-grants/{key}",
		// The lock of a logged-out identity (ADR-074): a peer never opens or
		// closes this device's identity.
		"GET /api/lock/state",
		"POST /api/lock/unlock",
		"POST /api/lock/lock",
		"PUT /api/lock/secret",
		"DELETE /api/lock/secret",
		// Declining what the owner was asked to approve on their own device
		// is the owner's answer (ADR-094).
		"POST /api/owner-consents/{id}/decline",
		// What waits for the owner, and what waits for the person at this
		// device, is theirs to read (ADR-094 Amendment 2).
		"GET /api/owner-consents",
		"GET /api/waiting-requests",
		"GET /api/grants/to-look-through",
		// Whose guardian the owner is, from making a guardianship to ending it
		// (Amendment 9).
		"POST /api/guardianship/",
		"PUT /api/guardianship/{id}",
		"DELETE /api/guardianship/{id}",
		"POST /api/guardianship/{id}/emancipate",
		// ADR-050 also records POST /api/sandbox/podman/setup. It is the
		// sandboxed-apps add-on's route, so that add-on closes it with its
		// own rule (Addon.ControllerOwnerOnly), tested with the add-on.
	}
	have := make([]string, 0, len(controllerOwnerOnly))
	for route, why := range controllerOwnerOnly {
		have = append(have, route)
		if strings.TrimSpace(why) == "" {
			t.Errorf("%s is owner-only without saying why", route)
		}
	}
	sort.Strings(want)
	sort.Strings(have)
	if strings.Join(want, "\n") != strings.Join(have, "\n") {
		t.Fatalf("the owner-only list is not the one ADR-050 records.\nwant:\n%s\nhave:\n%s",
			strings.Join(want, "\n"), strings.Join(have, "\n"))
	}
}

// A vouched statement's level is derived from its score, so the two cannot
// disagree: a statement naming the strongest level with a score of 50 is
// recorded at the level 50 falls in.
func TestAVouchedLevelIsDerivedFromItsScore(t *testing.T) {
	s := newAuthTestServer(t)
	aid, _ := anAuthorisedMachine(t, s, GradeEnrolled)
	at := time.Now().UTC()
	req := remote("GET", "/api/profile", "")
	req.Header.Set(headerControllerAuthLevel, string(authprovider.LevelHigh))
	req.Header.Set(headerControllerAuthAt, at.Format(time.RFC3339))
	req.Header.Set(headerControllerAuthScore, "50")
	req.Header.Set(headerAuthLevelVouchedBy, theRootDeviceVouches(t, aid, authprovider.LevelHigh, at, 50))

	got := s.theAuthenticationSomebodyVouchedFor(req, aid, at)
	if !got.Measured || got.Score != 50 {
		t.Fatalf("the vouched statement was not read: %+v", got)
	}
	if got.Level != authprovider.LevelForScore(50) {
		t.Fatalf("the statement's level %q disagrees with its score of 50", got.Level)
	}
}
