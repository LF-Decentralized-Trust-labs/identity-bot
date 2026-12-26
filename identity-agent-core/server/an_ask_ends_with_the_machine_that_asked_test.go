package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/store"
)

// listed is whether the owner's device is told that rec waits.
func (cw *consentWorld) listed(t *testing.T, rec ownerConsentRecord) bool {
	t.Helper()
	code, out, raw := cw.serve(local("GET", "/api/owner-consents", ""))
	if code != http.StatusOK {
		t.Fatalf("what waits for the owner could not be listed: %d %s", code, raw)
	}
	waiting, _ := out["waiting"].([]any)
	return slices.Contains(waiting, any(rec.Token))
}

func (cw *consentWorld) approves(t *testing.T, rec ownerConsentRecord) (int, map[string]any, string) {
	t.Helper()
	return cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
}

// endedWithItsMachine holds rec to having ended because of the machine that
// asked: approving it runs nothing, the owner's list leaves it out, and what is
// said of it holds says, and nothing of the organisation's keys.
func (cw *consentWorld) endedWithItsMachine(t *testing.T, rec ownerConsentRecord, says string) {
	t.Helper()
	before := len(cw.runs())
	code, _, raw := cw.approves(t, rec)
	if code != http.StatusGone || !strings.Contains(raw, says) || strings.Contains(raw, "keys") {
		t.Errorf("an approval of a request whose machine is no longer let in: %d %s", code, raw)
	}
	if n := len(cw.runs()); n != before {
		t.Errorf("a request ran though the machine that asked is no longer let in (%d runs)", n-before)
	}
	if cw.listed(t, rec) {
		t.Error("the request is still listed for the owner")
	}
	code, st, raw := cw.serve(local("GET", "/api/owner-consents/"+rec.ID, ""))
	reason, _ := st["reason"].(string)
	if code != http.StatusOK || st["state"] != ownerConsentClosed || st["outcome"] != outcomeWithdrawn ||
		!strings.Contains(reason, says) || strings.Contains(reason, "keys") {
		t.Errorf("how the request ended is said to be %d %s", code, raw)
	}
}

func (cw *consentWorld) removesTheMachine(t *testing.T) ControllerGrant {
	t.Helper()
	g, had, err := cw.s.controllers().Get(cw.ctlAID)
	if err != nil || !had {
		t.Fatalf("the machine is not on the list: %v", err)
	}
	if err := cw.s.revokeController(cw.ctlAID); err != nil {
		t.Fatalf("the machine could not be removed: %v", err)
	}
	return g
}

// grantsAgain gives g's machine a new grant, ending at ends (never, for a zero
// time).
func (cw *consentWorld) grantsAgain(t *testing.T, g ControllerGrant, ends time.Time) {
	t.Helper()
	g.CredentialSAID = ""
	if !ends.IsZero() {
		g.Grade, g.ExpiresAt = GradeScoped, ends
	}
	if _, err := cw.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
}

// startsAgain drops what the process held of the Asks, as a restart does.
func (cw *consentWorld) startsAgain() {
	q := cw.s.ownerConsents()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.records, q.loaded = map[string]*ownerConsentRecord{}, false
}

func TestARemovedMachinesRequestEndsWithIt(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	if !cw.listed(t, rec) {
		t.Fatal("the request is not listed for the owner while its machine is let in")
	}
	cw.removesTheMachine(t)
	cw.endedWithItsMachine(t, rec, "the machine that asked was removed")
	cw.startsAgain()
	cw.endedWithItsMachine(t, rec, "the machine that asked was removed")
}

// The machine is removed after the owner's answer was checked and before the
// request runs.
func TestAMachineRemovedBetweenTheAnswersCheckAndTheRunRunsNothing(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	asked := 0
	cw.onState = func() {
		if asked++; asked == 2 { // under the lock the request would run under
			cw.removesTheMachine(t)
		}
	}
	code, _, raw := cw.approves(t, rec)
	if asked != 2 {
		t.Fatalf("the machine was not removed where the test meant it to be (%d)", asked)
	}
	if code != http.StatusGone || !strings.Contains(raw, "the machine that asked was removed") || len(cw.runs()) != 0 {
		t.Fatalf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
	cw.onState = nil
	cw.endedWithItsMachine(t, rec, "the machine that asked was removed")
}

// A request already running when its machine is removed finishes, and is said to
// have been done.
func TestARequestAlreadyRunningFinishesWhenItsMachineIsRemoved(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	inner := runConsented
	runConsented = func(s *CoreServer, r *ownerConsentRecord, p ownerConsentProof) (int, []byte, error) {
		cw.removesTheMachine(t)
		return inner(s, r, p)
	}
	code, out, raw := cw.approves(t, rec)
	if code != http.StatusOK || out["outcome"] != outcomeDone || len(cw.runs()) != 1 {
		t.Fatalf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
	if _, st, raw := cw.serve(local("GET", "/api/owner-consents/"+rec.ID, "")); st["outcome"] != outcomeDone {
		t.Fatalf("a request that was carried out is said to be %s", raw)
	}
}

func TestARequestEndsWhenItsMachinesGrantEndsByTime(t *testing.T) {
	cw := aConsentWorld(t)
	ends := time.Now().Add(4 * time.Second).Truncate(time.Second)
	cw.grantsAgain(t, cw.removesTheMachine(t), ends)
	rec := cw.askedForAThing(t, "kettle")
	if !cw.listed(t, rec) {
		t.Fatal("the request is not listed for the owner while its machine is let in")
	}
	time.Sleep(time.Until(ends) + 50*time.Millisecond)
	cw.endedWithItsMachine(t, rec, "it has expired")
}

func TestALaterGrantToARemovedMachineDoesNotBringItsRequestsBack(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	cw.grantsAgain(t, cw.removesTheMachine(t), time.Time{})
	cw.endedWithItsMachine(t, rec, "was removed, or authorised again")
	if st := cw.status(t, rec.ID); st["outcome"] != outcomeWithdrawn {
		t.Errorf("the machine is told its request is %v", st)
	}
	// Asked again under the new grant, the same request waits and runs.
	resetSeenSignatures(t) // the same request, signed within the same second
	again := cw.askedForAThing(t, "kettle")
	if !cw.listed(t, again) {
		t.Fatal("what the machine asked under its new grant is not listed")
	}
	if code, _, raw := cw.approves(t, again); code != http.StatusOK || len(cw.runs()) != 1 {
		t.Fatalf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
}

// The grant a request was made under is told from a later one by when each was
// given, whatever this computer's clock said meanwhile.
func TestAGrantGivenWithTheClockSetBackDoesNotBringARequestBack(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	g := cw.removesTheMachine(t)
	g.CredentialSAID = ""
	if _, err := cw.s.grantController(g, time.Now().UTC().Add(-time.Hour), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	cw.endedWithItsMachine(t, rec, "was removed, or authorised again")
}

// A machine's request that does not say under which grant it was made has
// ended, and the machine can ask again at once.
func TestAnAskThatDoesNotSayItsGrantHasEnded(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	path := cw.s.ownerConsentsPath()
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	from := strings.Index(string(kept), `"asker_granted":`)
	if from < 0 {
		t.Fatal("the grant the request was made under is not recorded")
	}
	to := from + strings.Index(string(kept)[from:], `",`) + 2
	if err := os.WriteFile(path, []byte(string(kept)[:from]+string(kept)[to:]), 0o600); err != nil {
		t.Fatal(err)
	}
	cw.startsAgain()
	if !cw.record(t, rec.ID).AskerGranted.IsZero() {
		t.Fatal("the request still says under which grant it was made")
	}
	cw.endedWithItsMachine(t, rec, "the authorisation the machine had when it asked is not known")
	resetSeenSignatures(t) // the same request, signed within the same second
	if again := cw.askedForAThing(t, "kettle"); !cw.listed(t, again) {
		t.Fatal("what the machine asked again is not listed")
	}
}

// served is whether whoever holds rec's code is still given the request.
func (cw *consentWorld) served(rec ownerConsentRecord) bool {
	code, _, _ := cw.serve(httptest.NewRequest("GET", "/i/"+rec.Token, nil))
	return code == http.StatusOK
}

func TestARequestIsServedOnlyWhileItWaits(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	if !cw.served(rec) {
		t.Fatal("a waiting request is not served")
	}
	cw.removesTheMachine(t)
	if cw.served(rec) {
		t.Error("a request that ended with its machine is still served")
	}
	if code, _, raw := cw.serve(local("POST", "/api/owner-consents/"+rec.ID+"/decline", "")); code != http.StatusConflict {
		t.Errorf("declining a request that ended: %d %s", code, raw)
	}
}

// aStoreThat is a store that does something as it is used, or cannot be read in
// one place.
type aStoreThat struct {
	store.Store
	onStatus      func()                          // after a credential's status is written
	onListPending func()                          // before what waits for the device is listed
	credential    func(nth int) error             // of the nth read of a credential since reads was set to 0
	reads         int                             //
	log           func() error                    // of a credential's transaction log
	damaged       bool                            // whether a credential's transaction log reads damaged
	request       func() error                    // of a signing request
	ever          func() []store.CredentialRecord // where set, every credential there is
}

func (s *aStoreThat) UpdateCredentialStatus(said, status string) error {
	err := s.Store.UpdateCredentialStatus(said, status)
	if do := s.onStatus; do != nil {
		s.onStatus = nil
		do()
	}
	return err
}

func (s *aStoreThat) ListPendingIssuances() (map[string]string, error) {
	if do := s.onListPending; do != nil {
		s.onListPending = nil
		do()
	}
	return s.Store.ListPendingIssuances()
}

func (s *aStoreThat) GetCredential(said string) (*store.CredentialRecord, error) {
	s.reads++
	if s.credential != nil {
		if err := s.credential(s.reads); err != nil {
			return nil, err
		}
	}
	return s.Store.GetCredential(said)
}

func (s *aStoreThat) GetCredentialTEL(registry, said string) ([]store.CredentialTELEvent, error) {
	if s.log != nil {
		if err := s.log(); err != nil {
			return nil, err
		}
	}
	events, err := s.Store.GetCredentialTEL(registry, said)
	if s.damaged {
		events = []store.CredentialTELEvent{{RawB64: "not base64"}}
	}
	return events, err
}

func (s *aStoreThat) GetSigningRequest(id string) (*store.SigningRequest, error) {
	if s.request != nil {
		if err := s.request(); err != nil {
			return nil, err
		}
	}
	return s.Store.GetSigningRequest(id)
}

func (s *aStoreThat) GetCredentials() ([]store.CredentialRecord, error) {
	if s.ever != nil {
		return s.ever(), nil
	}
	return s.Store.GetCredentials()
}

func (cw *consentWorld) usesAStoreThat(t *testing.T) *aStoreThat {
	t.Helper()
	with := &aStoreThat{Store: cw.s.DataStore}
	replaceStore(t, cw.s, with)
	return with
}

func (cw *consentWorld) stillWaitsAndWasNotRun(t *testing.T, rec ownerConsentRecord, code int, raw string) {
	t.Helper()
	if code != http.StatusServiceUnavailable || !strings.Contains(raw, "could not be read") || len(cw.runs()) != 0 {
		t.Errorf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
	if !cw.listed(t, rec) || !cw.served(rec) {
		t.Error("the request reads as ended")
	}
}

// While a machine's grant is issued again to name its signer, the earlier
// credential is withdrawn before the machine's row names the new one. The
// machine is authorised throughout, and so its request waits throughout.
func TestARequestWaitsWhileItsMachinesGrantIsIssuedAgain(t *testing.T) {
	cw := aConsentWorld(t)
	with := cw.usesAStoreThat(t)
	rec := cw.askedForAThing(t, "kettle")
	between := false
	with.onStatus = func() {
		between = true
		code, _, raw := cw.approves(t, rec)
		cw.stillWaitsAndWasNotRun(t, rec, code, raw)
		same := askBody("POST", "/api/test-consent/things/kettle", []byte(`{"colour":"green"}`))
		if code, _, raw := cw.serve(local("POST", "/api/owner-consents", same)); code != http.StatusConflict {
			t.Errorf("the same request was asked twice: %d %s", code, raw)
		}
	}
	if _, err := cw.s.bindSigner(cw.ctlAID, talkSigner); err != nil {
		t.Fatal(err)
	}
	if !between {
		t.Fatal("the earlier credential was not withdrawn")
	}
	if code, _, raw := cw.approves(t, rec); code != http.StatusOK || len(cw.runs()) != 1 {
		t.Fatalf("approved once the grant was issued again: %d %s, %d runs", code, raw, len(cw.runs()))
	}
}

// The machine's row is written between the reading of the row and of what the
// row is judged by.
func TestAGrantThatArrivesWhileItIsReadEndsNoRequest(t *testing.T) {
	cw := aConsentWorld(t)
	with := cw.usesAStoreThat(t)
	g, _, err := cw.s.controllers().Get(cw.ctlAID)
	if err != nil || g.CredentialSAID == "" {
		t.Fatalf("the machine has no grant: %v", err)
	}
	waits := g
	waits.CredentialSAID, waits.CredentialPending = "", true
	if err := cw.s.controllers().Put(waits); err != nil {
		t.Fatal(err)
	}
	arrived := false
	with.onListPending = func() {
		arrived = true
		if err := cw.s.controllers().Put(g); err != nil {
			t.Error(err)
		}
	}
	how := cw.s.howAnAskerStands(cw.ctlAID, time.Now())
	if !arrived || how.ended != "" || how.notRead != nil || !how.granted.Equal(g.GrantedAt) {
		t.Fatalf("arrived %v, and the machine reads as %+v", arrived, how)
	}
}

// Another machine's grant that is being changed, however long that takes, keeps
// nobody's approval waiting.
func TestAnApprovalDoesNotWaitForAnotherMachinesGrant(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	cw.s.grantsMu.Lock()
	defer cw.s.grantsMu.Unlock()
	defer cw.s.issuesTheGrantAgain("another machine")()
	if code, _, raw := cw.approves(t, rec); code != http.StatusOK || len(cw.runs()) != 1 {
		t.Fatalf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
}

// A machine's request runs only on a grant that was read whole. Whichever record
// of the grant cannot be read, nothing runs, and the request still waits.
func TestARequestRunsOnlyOnAGrantReadWhole(t *testing.T) {
	disk := errors.New("disk")
	// waitsForTheDevice leaves the machine with a grant that waits, and gives
	// back what has the device refuse it.
	waitsForTheDevice := func(t *testing.T, cw *consentWorld) (refuse func()) {
		t.Helper()
		g, _, err := cw.s.controllers().Get(cw.ctlAID)
		if err != nil {
			t.Fatal(err)
		}
		g.CredentialSAID, g.CredentialPending = "", true
		body, _ := json.Marshal(pendingIssuance{Kind: "grant", Spec: grantSpec{Holder: cw.ctlAID}})
		req := store.SigningRequest{ID: "SR1", Status: SigningStatusPending}
		for _, err := range []error{cw.s.controllers().Put(g), cw.s.DataStore.SaveSigningRequest(req),
			cw.s.DataStore.SavePendingIssuance(req.ID, string(body))} {
			if err != nil {
				t.Fatal(err)
			}
		}
		return func() {
			req.Status = SigningStatusRefused
			if err := cw.s.DataStore.SaveSigningRequest(req); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("the log of its grant", func(t *testing.T) {
		cw := aConsentWorld(t)
		with := cw.usesAStoreThat(t)
		rec := cw.askedForAThing(t, "kettle")
		with.log = func() error { return disk }
		code, _, raw := cw.approves(t, rec)
		cw.stillWaitsAndWasNotRun(t, rec, code, raw)
	})
	for name, everGranted := range map[string]bool{"what the device answered": false, "what the device answered, granted before": true} {
		t.Run(name, func(t *testing.T) {
			cw := aConsentWorld(t)
			with := cw.usesAStoreThat(t)
			if !everGranted {
				with.ever = func() []store.CredentialRecord { return nil }
			}
			refuse := waitsForTheDevice(t, cw)
			rec := cw.askedForAThing(t, "kettle")
			refuse()
			with.request = func() error { return disk }
			code, _, raw := cw.approves(t, rec)
			cw.stillWaitsAndWasNotRun(t, rec, code, raw)
			with.request = nil
			cw.endedWithItsRefusedGrant(t, rec)
		})
	}
	t.Run("the log of its grant, damaged", func(t *testing.T) {
		cw := aConsentWorld(t)
		with := cw.usesAStoreThat(t)
		rec := cw.askedForAThing(t, "kettle")
		with.damaged = true
		code, _, raw := cw.approves(t, rec)
		cw.stillWaitsAndWasNotRun(t, rec, code, raw)
	})
	t.Run("what waits for the device, damaged", func(t *testing.T) {
		cw := aConsentWorld(t)
		with := cw.usesAStoreThat(t)
		with.ever = func() []store.CredentialRecord { return nil }
		refuse := waitsForTheDevice(t, cw)
		rec := cw.askedForAThing(t, "kettle")
		refuse()
		if err := cw.s.DataStore.SavePendingIssuance("SR1", "{"); err != nil {
			t.Fatal(err)
		}
		code, _, raw := cw.approves(t, rec)
		cw.stillWaitsAndWasNotRun(t, rec, code, raw)
	})
	// Read the first time, and not the second.
	t.Run("its grant, the second time", func(t *testing.T) {
		cw := aConsentWorld(t)
		with := cw.usesAStoreThat(t)
		with.reads, with.credential = 0, func(nth int) error {
			if nth == 2 {
				return disk
			}
			return nil
		}
		if how := cw.s.howAnAskerStands(cw.ctlAID, time.Now()); how.ended != "" || !errors.As(how.notRead, new(aGrantNotRead)) {
			t.Fatalf("the machine reads as %+v", how)
		}
	})
}

func (cw *consentWorld) endedWithItsRefusedGrant(t *testing.T, rec ownerConsentRecord) {
	t.Helper()
	code, _, raw := cw.approves(t, rec)
	if code != http.StatusGone || !strings.Contains(raw, "refused on the device") || len(cw.runs()) != 0 || cw.listed(t, rec) {
		t.Errorf("once it can be read that the device refused the grant: %d %s, %d runs", code, raw, len(cw.runs()))
	}
}

// Where this Identity Agent's key state cannot be read, nothing runs, nobody is
// told that its keys changed, and the request still waits.
func TestAKeyStateThatCannotBeReadRunsNothingAndEndsNothing(t *testing.T) {
	before := readOwnKeyState
	t.Cleanup(func() { readOwnKeyState = before })
	unread := func(*CoreServer) (string, error) { return "", errors.New("disk") }
	for when, at := range map[string]int{"when the answer is checked": 0, "just before it runs": 2} {
		t.Run(when, func(t *testing.T) {
			cw := aConsentWorld(t)
			rec := cw.askedForAThing(t, "kettle")
			asked := 0
			cw.onState = func() {
				if asked++; asked == at {
					readOwnKeyState = unread
				}
			}
			if at == 0 {
				readOwnKeyState = unread
			}
			code, _, raw := cw.approves(t, rec)
			if code != http.StatusServiceUnavailable || !strings.Contains(raw, "could not be read") || len(cw.runs()) != 0 {
				t.Errorf("%d %s, %d runs", code, raw, len(cw.runs()))
			}
			if !cw.served(rec) {
				t.Error("the request is not served")
			}
			code, st, raw := cw.serve(local("GET", "/api/owner-consents/"+rec.ID, ""))
			if code != http.StatusOK || st["state"] != ownerConsentPending {
				t.Errorf("how the request stands is said to be %d %s", code, raw)
			}
			readOwnKeyState, cw.onState = before, nil
			later := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now().Add(time.Second))
			if code, _, raw := cw.answers(t, rec.Token, later); code != http.StatusOK || len(cw.runs()) != 1 {
				t.Errorf("approved once it could be read: %d %s, %d runs", code, raw, len(cw.runs()))
			}
		})
	}
}

// How a request ended with its machine can be read for a day after it ended,
// however long before that it was made.
func TestAFullStoreKeepsForADayHowARequestEndedWithItsMachine(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	now := time.Now().UTC()
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		q.records[rec.ID].Created = now.Add(-48 * time.Hour)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cw.keepAsks(t, maxOwnerConsentsKept-1, func(int) ownerConsentAskedBy { return ownerConsentAskedBy{Kind: "owner"} }, true)
	cw.removesTheMachine(t)
	another := ownerConsentAskedBy{Kind: "controller", AID: "another machine"}
	room := func(at time.Time) bool {
		var is bool
		if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) (err error) {
			for id, held := range q.records {
				if id != rec.ID {
					held.Expires = at.Add(time.Hour) // they wait throughout
				}
			}
			is, err = cw.s.makeRoomLocked(q, at, another)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return is
	}
	if room(now) || !cw.kept(t, rec.ID) {
		t.Fatal("how the request ended was forgotten at once")
	}
	if !room(now.Add(ownerConsentKeptAtLeast)) || cw.kept(t, rec.ID) {
		t.Fatal("the request was not forgotten a day after it was seen to have ended")
	}
}

// credentialsUnreadWhile is a store whose credentials cannot be read while
// unread is set.
type credentialsUnreadWhile struct {
	store.Store
	unread *atomic.Bool
}

func (s credentialsUnreadWhile) GetCredential(said string) (*store.CredentialRecord, error) {
	if s.unread.Load() {
		return nil, errors.New("disk")
	}
	return s.Store.GetCredential(said)
}

// Where it cannot be read whether the machine that asked is let in, nothing
// runs, and the request still waits: it runs once that can be read.
func TestWhatCannotBeReadOfTheMachineThatAskedRunsNothingAndEndsNothing(t *testing.T) {
	// Each makes something unreadable and gives back what puts it right.
	for name, breaks := range map[string]func(*testing.T, *consentWorld, *atomic.Bool) func(){
		"the list of machines": func(t *testing.T, cw *consentWorld, _ *atomic.Bool) func() {
			path := cw.s.controllers().path()
			was, err := os.ReadFile(path)
			if err == nil {
				err = os.WriteFile(path, []byte("{not a list"), 0o600)
			}
			if err != nil {
				t.Error(err)
			}
			return func() {
				if err := os.WriteFile(path, was, 0o600); err != nil {
					t.Error(err)
				}
			}
		},
		"the machine's grant": func(_ *testing.T, _ *consentWorld, unread *atomic.Bool) func() {
			unread.Store(true)
			return func() { unread.Store(false) }
		},
		"what the witnesses hold": func(_ *testing.T, cw *consentWorld, _ *atomic.Bool) func() {
			was := cw.s.witnessedBeyondFor
			notChecked := func() {
				cw.s.level.Lock()
				defer cw.s.level.Unlock()
				cw.s.level.at, cw.s.level.tried, cw.s.level.err = time.Time{}, time.Time{}, nil
			}
			cw.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
				return nil, errors.New("no witness answers")
			}
			notChecked()
			return func() { cw.s.witnessedBeyondFor = was; notChecked() }
		},
	} {
		for when, at := range map[string]int{"when the answer is checked": 0, "just before it runs": 2} {
			if name == "what the witnesses hold" && at != 0 {
				continue // asked once, before the approval is spent
			}
			t.Run(name+" "+when, func(t *testing.T) {
				cw := aConsentWorld(t)
				var unread atomic.Bool
				replaceStore(t, cw.s, credentialsUnreadWhile{cw.s.DataStore, &unread})
				rec := cw.askedForAThing(t, "kettle")
				var mend func()
				if at == 0 {
					mend = breaks(t, cw, &unread)
				}
				asked := 0
				cw.onState = func() {
					if asked++; asked == at {
						mend = breaks(t, cw, &unread)
					}
				}
				answer := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())
				code, _, raw := cw.answers(t, rec.Token, answer)
				if mend == nil {
					t.Fatal("nothing was made unreadable")
				}
				if code != http.StatusServiceUnavailable || !strings.Contains(raw, "could not be read") || len(cw.runs()) != 0 {
					t.Errorf("%d %s, %d runs", code, raw, len(cw.runs()))
				}
				if !cw.listed(t, rec) {
					t.Error("the request was ended by what could not be read")
				}
				mend()
				cw.onState = nil
				if at != 0 {
					// Spent by then. Refused when it was checked, it is not, and
					// the same answer is accepted.
					answer = cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now().Add(time.Second))
				}
				if code, _, raw := cw.answers(t, rec.Token, answer); code != http.StatusOK || len(cw.runs()) != 1 {
					t.Errorf("approved again once it could be read: %d %s, %d runs", code, raw, len(cw.runs()))
				}
			})
		}
	}
}

// A machine is removed also where nothing can be written of the requests, and
// they end with it all the same, after a restart too.
func TestAMachineIsRemovedWhereItsRequestsCannotBeWritten(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	path := cw.s.ownerConsentsPath()
	kept := filepath.Join(t.TempDir(), "kept")
	if err := os.Rename(path, kept); err != nil {
		t.Fatal(err)
	}
	// A folder that holds something, where the file was: no file can take its place.
	if err := os.MkdirAll(filepath.Join(path, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cw.s.withOwnerConsents(cw.s.saveOwnerConsentsLocked); err == nil {
		t.Fatal("the requests can still be written")
	}
	g := cw.removesTheMachine(t)
	if _, had, err := cw.s.controllers().Get(cw.ctlAID); had || err != nil {
		t.Fatalf("the machine is still on the list: %v", err)
	}
	cw.endedWithItsMachine(t, rec, "the machine that asked was removed")

	// The file as it was before the removal, read by a new start, and the
	// machine granted again.
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(kept, path); err != nil {
		t.Fatal(err)
	}
	cw.startsAgain()
	cw.grantsAgain(t, g, time.Time{})
	cw.endedWithItsMachine(t, rec, "was removed, or authorised again")
}

func TestTheOwnersOwnRequestOutlivesAnyMachine(t *testing.T) {
	cw := aConsentWorld(t)
	code, out, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/teapot", nil)))
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, raw)
	}
	rec := cw.record(t, out["id"].(string))
	cw.removesTheMachine(t)
	if !cw.listed(t, rec) {
		t.Fatal("the owner's own request is not listed once a machine is removed")
	}
	if code, _, raw := cw.approves(t, rec); code != http.StatusOK || len(cw.runs()) != 1 {
		t.Fatalf("%d %s, %d runs", code, raw, len(cw.runs()))
	}
}

// Machines removed and granted, requests listed and answered, and a restore
// holding the lists, all at once: none waits for another for good.
func TestRemovingAMachineNeverWaitsForTheRequests(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	answer := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())

	// Removed while the requests are held, as a restore holds them.
	q := cw.s.ownerConsents()
	q.mu.Lock()
	removed := make(chan ControllerGrant, 1)
	go func() { removed <- cw.removesTheMachine(t) }()
	var g ControllerGrant
	select {
	case g = <-removed:
		q.mu.Unlock()
	case <-time.After(30 * time.Second):
		q.mu.Unlock()
		t.Fatal("removing a machine waits for the requests")
	}

	var wg sync.WaitGroup
	each := func(do func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				do()
			}
		}()
	}
	each(func() { cw.grantsAgain(t, g, time.Time{}); _ = cw.s.revokeController(cw.ctlAID) })
	each(func() { _, _, _ = cw.answers(t, rec.Token, answer) })
	each(func() {
		_ = cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
			for _, held := range q.records {
				_ = cw.s.viewOf(held, time.Now())
			}
			return nil
		})
	})
	each(func() { cw.s.holdTheLists()() })
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Minute):
		t.Fatal("removing, answering, listing and restoring wait for one another")
	}
	if n := len(cw.runs()); n != 0 {
		t.Fatalf("a removed machine's request ran %d times", n)
	}
}
