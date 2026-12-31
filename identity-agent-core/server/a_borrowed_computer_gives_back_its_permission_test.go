package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/authprovider"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
)

const givesBack = "/api/controller/give-back"

// approvedAs approves the computer of w again, as grade, a day ago.
func approvedAs(t *testing.T, w *controllerWorld, grade ControllerGrade) ControllerGrant {
	t.Helper()
	g, _, err := w.s.controllers().Get(w.ctlAID)
	if err != nil {
		t.Fatal(err)
	}
	g.Grade = grade
	if _, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	return grantedLongAgo(t, w)
}

// asComputer is a request of the computer aid, signed at the moment at.
func asComputer(t *testing.T, s *CoreServer, aid string, seed []byte, method, path, body string, at time.Time) *http.Request {
	t.Helper()
	target, stamp := s.thisIdentityAgentsIdentifier(), at.UTC().Format(time.RFC3339)
	sig, err := login.SignString(canonicalControllerRequest(aid, target, method, path, stamp,
		authprovider.Unmeasured(""), []byte(body)), seed)
	if err != nil {
		t.Fatal(err)
	}
	req := remote(method, path, body)
	req.Header.Set(headerControllerFor, target)
	req.Header.Set(headerControllerAID, aid)
	req.Header.Set(headerControllerSig, sig)
	req.Header.Set(headerControllerTimestamp, stamp)
	return req
}

func served(s *CoreServer, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

// stillLetIn is whether the computer's next request is served.
func stillLetIn(t *testing.T, s *CoreServer, aid string, seed []byte) bool {
	t.Helper()
	return asksSaying(t, s, aid, seed, "").Code == http.StatusOK
}

// gaveBack is the rows Activity holds of computers that gave back their
// permission.
func gaveBack(t *testing.T, s *CoreServer) []activitylog.InvocationEvent {
	t.Helper()
	rows, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: controllerGaveBack})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func answerCode(rec *httptest.ResponseRecorder) string {
	var out ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Code
}

// A borrowed computer ends its own permission: it is refused from then on
// though it still has its key, its grant is withdrawn in the key log, and the
// owner reads in Activity which computer it was. Asked again, because the
// answer was lost, it is refused like any computer without a permission.
func TestABorrowedComputerGivesBackItsPermission(t *testing.T) {
	w := newControllerWorld(t)
	g := approvedAs(t, w, GradeScoped)
	if !stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) {
		t.Fatal("the computer was not let in to begin with")
	}
	if rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now())); rec.Code != http.StatusOK {
		t.Fatalf("giving back was answered %d %s", rec.Code, rec.Body)
	}
	if stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) {
		t.Error("the computer is still let in")
	}
	if rec, err := w.s.DataStore.GetCredential(g.CredentialSAID); err != nil || rec == nil || rec.Status != "revoked" {
		t.Errorf("its grant is not withdrawn: %+v %v", rec, err)
	}
	if removal, err := w.s.removalOf(w.ctlAID); err != nil || removal.State != removalInTheLog {
		t.Errorf("the key log does not hold the end: %+v %v", removal, err)
	}
	if rows := w.s.waitingRows(); len(rows) != 0 {
		t.Errorf("%d rows are left of it", len(rows))
	}
	if rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now().Add(time.Second))); rec.Code != http.StatusForbidden {
		t.Errorf("asked again it was answered %d %s", rec.Code, rec.Body)
	}
	rows := gaveBack(t, w.s)
	if len(rows) != 1 || rows[0].CallerAID != w.ctlAID || !strings.Contains(rows[0].Reason, g.Label) {
		t.Errorf("Activity says %+v", rows)
	}
}

// A computer the owner keeps goes on until the owner ends it.
func TestAKeptComputerDoesNotGiveBackItsPermission(t *testing.T) {
	w := newControllerWorld(t)
	approvedAs(t, w, GradeEnrolled)
	rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now()))
	if rec.Code != http.StatusConflict || answerCode(rec) != "not_borrowed" {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if !stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) || len(gaveBack(t, w.s)) != 0 {
		t.Error("the kept computer lost its permission")
	}
}

// Whatever a request names, it ends the permission of the computer that signed
// it, and nobody else signs for that computer.
func TestAComputerEndsNoPermissionButItsOwn(t *testing.T) {
	w := newControllerWorld(t)
	approvedAs(t, w, GradeScoped)
	other := grantFor(7, GradeScoped)
	if _, err := w.s.grantController(other, time.Now().UTC().Add(-time.Hour), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	seed := seedForGrant(7)

	// The other computer in the first one's name.
	if rec := served(w.s, asComputer(t, w.s, w.ctlAID, seed, "POST", givesBack, "", time.Now())); rec.Code != http.StatusForbidden {
		t.Errorf("a computer signed for another: %d %s", rec.Code, rec.Body)
	}
	// The other computer in its own name, naming the first.
	body := `{"controller_aid":"` + w.ctlAID + `","aid":"` + w.ctlAID + `"}`
	req := asComputer(t, w.s, other.ControllerAID, seed, "POST", givesBack, body, time.Now())
	req.URL.RawQuery = "aid=" + w.ctlAID
	if rec := served(w.s, req); rec.Code != http.StatusOK {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if !stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) {
		t.Error("a computer ended another's permission")
	}
	if stillLetIn(t, w.s, other.ControllerAID, seed) {
		t.Error("it did not end its own")
	}
	// Nobody signed, and the owner, for whom this route is not.
	if rec := served(w.s, remote("POST", givesBack, "")); rec.Code != http.StatusForbidden {
		t.Errorf("a stranger was answered %d", rec.Code)
	}
	if rec := served(w.s, local("POST", givesBack, "")); rec.Code != http.StatusBadRequest {
		t.Errorf("the owner was answered %d", rec.Code)
	}
}

// A request signed before the owner approved the computer again ends nothing
// of the new approval, whether it was used before or arrives only now.
func TestAnEarlierRequestDoesNotEndANewApproval(t *testing.T) {
	for name, usedBefore := range map[string]bool{"used before": true, "held on its way": false} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			g := approvedAs(t, w, GradeScoped)
			at := time.Now().Add(-time.Second)
			if usedBefore {
				if rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", at)); rec.Code != http.StatusOK {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
			}
			if _, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
				t.Fatal(err)
			}
			resetSeenSignatures(t) // the Identity Agent was started again since
			rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", at))
			if rec.Code != http.StatusConflict || answerCode(rec) != "approved_again" {
				t.Errorf("answered %d %s", rec.Code, rec.Body)
			}
			if !stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) {
				t.Error("the new approval ended")
			}
		})
	}
}

// A computer approved again while its request is being answered keeps the new
// approval, and what waits for the device that holds the key goes on waiting.
func TestANewApprovalInBetweenStays(t *testing.T) {
	w := newControllerWorld(t)
	was := approvedAs(t, w, GradeScoped)
	if rec := moveTheKeyElsewhere(t, w.s).pairMachine(t, was); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if state := w.s.waitingStateOf(w.ctlAID); state != SigningStatusPending {
		t.Fatalf("the new approval does not wait: %q", state)
	}
	// Let in on the approval before, by a computer whose clock is ahead.
	req := asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now().Add(time.Minute))
	rec := httptest.NewRecorder()
	w.s.handleGiveBackMyPermission(rec, withController(req, was))
	if rec.Code != http.StatusConflict || answerCode(rec) != "approved_again" {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if _, had, _ := w.s.controllers().Get(w.ctlAID); !had {
		t.Error("the new approval is gone")
	}
	if state := w.s.waitingStateOf(w.ctlAID); state != SigningStatusPending {
		t.Errorf("the new approval waits no more: %q", state)
	}
}

// Asked several times at once, the permission ends once and nobody waits for
// ever.
func TestGivingBackTwiceAtOnceEndsItOnce(t *testing.T) {
	w := newControllerWorld(t)
	was := approvedAs(t, w, GradeScoped)
	var all sync.WaitGroup
	answers := make([]int, 6)
	for i := range answers {
		req := asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now().Add(time.Duration(i)*time.Second))
		all.Go(func() { answers[i] = served(w.s, req).Code })
	}
	done := make(chan struct{})
	go func() { all.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("giving back does not come to an end")
	}
	// One that was let in before another ended it finds nothing left to end.
	late := httptest.NewRecorder()
	w.s.handleGiveBackMyPermission(late, withController(
		asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now()), was))
	if late.Code != http.StatusOK {
		t.Errorf("one let in before it ended was answered %d %s", late.Code, late.Body)
	}
	ended := 0
	for _, code := range answers {
		switch code {
		case http.StatusOK:
			ended++
		case http.StatusForbidden: // it had ended before this one was let in
		default:
			t.Errorf("answered %v", answers)
		}
	}
	if ended == 0 || stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) || len(gaveBack(t, w.s)) != 1 {
		t.Errorf("answered %v, and Activity holds %d rows", answers, len(gaveBack(t, w.s)))
	}
}

// Leaving needs no score: whoever was measured low may still end it.
func TestGivingBackNeedsNoScore(t *testing.T) {
	w := newControllerWorld(t)
	approvedAs(t, w, GradeScoped)
	low := func(method, path string) int {
		return served(w.s, asThatMachineScored(t, w.s.thisIdentityAgentsIdentifier(), w.ctlAID, method, path, "", w.ctlSeed,
			authprovider.LevelHigh, time.Now().Add(-time.Second), 10)).Code
	}
	if code := low("GET", "/api/controllers"); code != http.StatusForbidden {
		t.Fatalf("a score of 10 is not low enough to show anything: %d", code)
	}
	if code := low("POST", givesBack); code != http.StatusOK {
		t.Errorf("answered %d", code)
	}
}

// Where the identity's key is on another device the computer is refused at
// once, and only the withdrawal of its grant waits for that device.
func TestGivingBackDoesNotWaitForTheDeviceThatHoldsTheKey(t *testing.T) {
	w := newControllerWorld(t)
	approvedAs(t, w, GradeScoped)
	moveTheKeyElsewhere(t, w.s)
	if rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now())); rec.Code != http.StatusOK {
		t.Fatalf("answered %d %s", rec.Code, rec.Body)
	}
	if stillLetIn(t, w.s, w.ctlAID, w.ctlSeed) {
		t.Error("the computer is still let in")
	}
	if removal, err := w.s.removalOf(w.ctlAID); err != nil || removal.State != removalWaitsForTheDevice {
		t.Errorf("the withdrawal does not wait for the device: %+v %v", removal, err)
	}
}

// borrowed is a computer let in for a while, a day ago, on both cores.
func (c *twoCores) borrowed(t *testing.T, n byte, label string) (ControllerGrant, string) {
	t.Helper()
	g := grantFor(n, GradeScoped)
	g.Label = label
	said := c.grantedOnBoth(t, g)
	g, _, _ = c.requester.s.controllers().Get(g.ControllerAID)
	g.GrantedAt = g.GrantedAt.Add(-24 * time.Hour)
	if err := c.requester.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	return g, said
}

const (
	itEndedItsOwn = "Your Identity Agent says that this machine, approved only for a while, ended its own authorisation, "
	itWasRemoved  = "Your Identity Agent says this was removed or replaced there. If you did not do that, refuse. "
)

// theOwnerReads checks what the owner is asked, and how its explanation begins.
func (c *twoCores) theOwnerReads(t *testing.T, when, what, begins string) {
	t.Helper()
	c.isAsked(t, what)
	detail := c.live(t)[0].Detail
	if !strings.HasPrefix(detail, begins) || begins == itEndedItsOwn && strings.Contains(detail, "refuse.") {
		t.Fatalf("%s the owner reads %q", when, detail)
	}
}

// The owner, asked on their device to withdraw the grant of a computer that gave
// it back, reads that the computer did it, and is not told to refuse because they
// did not: when first asked, and after a restart, no answer and a refusal.
func TestTheOwnerIsToldThatTheComputerGaveItBack(t *testing.T) {
	c := newTwoCores(t)
	g, said := c.borrowed(t, 5, "the library")
	if code := c.aMachineAsks(t, g, 5, givesBack, ""); code != http.StatusOK {
		t.Fatalf("answered %d", code)
	}
	c.theOwnerReads(t, "when first asked", "withdraw the library", itEndedItsOwn)
	c.restarted(t)
	c.unanswered(t)
	c.theOwnerReads(t, "asked again after no answer", "withdraw the library", itEndedItsOwn)
	c.refuses(t)
	if err := c.requester.s.askToWithdraw(said, true); err != nil {
		t.Fatal(err)
	}
	c.theOwnerReads(t, "asked again after a refusal", "withdraw the library", itEndedItsOwn)
	c.signsInOrder(t, "withdraw the library")
	if left := c.standing(t, said); len(left) != 0 {
		t.Errorf("still authorised in the published key log: %v", left)
	}
	if rows := c.requester.s.waitingRows(); len(rows) != 0 {
		t.Errorf("%d rows are left of it", len(rows))
	}
}

// A no takes nothing from what the computer did: asked again from a computer they
// keep, the owner still reads that the borrowed one ended its own.
func TestAskedAgainFromAKeptComputerTheOwnerStillReadsWhoEndedIt(t *testing.T) {
	c := newTwoCores(t)
	kept := newMachine(6, "the desk")
	c.grantedOnBoth(t, kept)
	g, said := c.borrowed(t, 5, "the library")
	if code := c.aMachineAsks(t, g, 5, givesBack, ""); code != http.StatusOK {
		t.Fatalf("answered %d", code)
	}
	c.refuses(t)
	c.endsAGrant(t, kept, 6, said)
	c.theOwnerReads(t, "asked again from a kept computer", "withdraw the library", itEndedItsOwn)
}

// Where a stop kept the computer's own request from being finished and the owner
// then approves the computer again, it is the owner who replaced the grant: when
// first asked, and after no answer.
func TestAGrantTheOwnerReplacesIsNotShownAsGivenBack(t *testing.T) {
	c := newTwoCores(t)
	g, said := c.borrowed(t, 5, "the library")
	c.requester.s.markGaveBack(said, true)
	g.Label = "the library again"
	c.authorises(t, g)
	c.theOwnerReads(t, "when first asked", "withdraw the library", itWasRemoved)
	c.unanswered(t)
	c.theOwnerReads(t, "asked again after no answer", "withdraw the library", itWasRemoved)
}

// Those words are only for a computer that ended its own: neither the owner's
// removal of a borrowed computer nor another computer ending its grant is shown
// so, not even where a stop kept the computer's own request from being finished.
func TestNoOtherRemovalIsShownAsGivenBack(t *testing.T) {
	for name, stopped := range map[string]bool{"never asked to": false, "stopped halfway": true} {
		t.Run(name, func(t *testing.T) {
			c := newTwoCores(t)
			kept := newMachine(6, "the desk")
			c.grantedOnBoth(t, kept)
			one, saidOne := c.borrowed(t, 5, "the library")
			_, saidTwo := c.borrowed(t, 7, "the hotel")
			if stopped {
				c.requester.s.markGaveBack(saidOne, true)
				c.requester.s.markGaveBack(saidTwo, true)
			}
			c.removes(t, one)
			c.theOwnerReads(t, "after their own removal", "withdraw the library", itWasRemoved)
			c.signsOne(t)
			c.endsAGrant(t, kept, 6, saidTwo)
			c.theOwnerReads(t, "after another computer ended it", "withdraw the hotel", itWasRemoved)
		})
	}
}

// A permission that ran out is refused as before, and the owner still sees
// that it ran out.
func TestAPermissionThatRanOutIsNotGivenBack(t *testing.T) {
	w := newControllerWorld(t)
	g := approvedAs(t, w, GradeScoped)
	g.ExpiresAt = time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := w.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	if rec := served(w.s, asComputer(t, w.s, w.ctlAID, w.ctlSeed, "POST", givesBack, "", time.Now())); rec.Code != http.StatusForbidden {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if row := listedAs(t, w.s, w.ctlAID); row == nil || row["live"] != false {
		t.Errorf("listed as %v", row)
	}
	if n := len(gaveBack(t, w.s)); n != 0 {
		t.Errorf("Activity holds %d rows", n)
	}
}
