package server

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/login"
	"identity-agent-core/store"
)

// signedAnswer is the answer the owner's device posts, signed by seed over
// the string this Identity Agent builds for rec, at the time given.
func (cw *consentWorld) signedAnswer(t *testing.T, rec ownerConsentRecord, owner string, seed []byte, at time.Time) map[string]any {
	t.Helper()
	stamp := at.UTC().Format(time.RFC3339)
	sig, err := login.SignString(canonicalOwnerConsentOver(cw.s.thisIdentityAgentsIdentifier(), rec.Method, rec.Path, stamp, rec.BodyDigest, rec.ID), seed)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"nonce": rec.Nonce, "owner_aid": owner, "timestamp": stamp, "signature": sig}
}

// answers posts to the open callback, as the owner's device or anybody who
// saw the code would.
func (cw *consentWorld) answers(t *testing.T, token string, answer map[string]any) (int, map[string]any, string) {
	t.Helper()
	js, _ := json.Marshal(answer)
	return cw.serve(remote("POST", "/api/owner-consents/callback?session="+token, string(js)))
}

func (cw *consentWorld) askedForAThing(t *testing.T, name string) ownerConsentRecord {
	t.Helper()
	out := cw.askForAThing(t, name)
	id, _ := out["id"].(string)
	return cw.record(t, id)
}

func (cw *consentWorld) stillWaits(t *testing.T, id string) {
	t.Helper()
	if st := cw.status(t, id); st["state"] != ownerConsentPending {
		t.Fatalf("the request no longer waits for the owner: %v", st)
	}
}

func TestTheOwnersApprovalRunsTheRequestOnceAndOnlyOnce(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	code, out, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusOK || out["outcome"] != outcomeDone || out["status"] != float64(200) {
		t.Fatalf("the owner's approval did not run the request: %d %s", code, raw)
	}
	if body, _ := out["body"].(map[string]any); body["made"] != "kettle" {
		t.Fatalf("the handler's answer was not handed back: %s", raw)
	}
	runs := cw.runs()
	if len(runs) != 1 || runs[0].Path != "/api/test-consent/things/kettle" {
		t.Fatalf("the request did not run once: %+v", runs)
	}
	p := runs[0].Proof
	if p.Owner != cw.owner || p.AskDigest != rec.ID || !strings.HasPrefix(p.Signed, ownerConsentForm+"\n") {
		t.Fatalf("the request did not run on the owner's consent to this Ask: %+v", p)
	}
	if st := cw.status(t, rec.ID); st["state"] != ownerConsentClosed || st["outcome"] != outcomeDone || st["result_status"] != float64(200) {
		t.Fatalf("the request is not said to be done: %v", st)
	}
	kept := cw.record(t, rec.ID)
	if kept.Consent == nil || kept.Consent.Signature != p.Signature {
		t.Fatalf("the owner's consent is not kept with the request: %+v", kept.Consent)
	}

	// R3: a second approval, freshly signed, after it is done, runs nothing;
	// nor does the first sent again.
	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now().Add(-time.Second))); code == http.StatusOK {
		t.Fatalf("a second approval was taken: %s", raw)
	}
	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())); code == http.StatusOK {
		t.Fatalf("an approval was taken twice: %s", raw)
	}
	if len(cw.runs()) != 1 {
		t.Fatal("a done request ran again")
	}
	// The Ask is no longer served once it is answered.
	if code, _, _ := cw.serve(httptest.NewRequest("GET", "/i/"+rec.Token, nil)); code == http.StatusOK {
		t.Fatal("an answered Ask is still served")
	}
}

// R1: only the named owner's key answers. Another key naming the owner, an
// identity the Ask is not for, and a wrong nonce each run nothing, and the
// Ask still waits.
func TestAConsentSignedByAnotherKeyRunsNothing(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	_, other, _ := ed25519.GenerateKey(nil)
	otherSeed := other.Seed()

	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, otherSeed, time.Now())); code != http.StatusUnauthorized {
		t.Fatalf("an answer signed by another key naming the owner was taken: %d %s", code, raw)
	}
	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, "ESOMEBODYTHEASKISNOTFOR", otherSeed, time.Now())); code != http.StatusUnauthorized {
		t.Fatalf("an answer from an identity the Ask is not for was taken: %d %s", code, raw)
	}
	// The owner's own key, over another request: the signed string is the
	// stored request's, so it does not verify.
	wrong := rec
	wrong.Path = "/api/test-consent/things/teapot"
	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, wrong, cw.owner, cw.ownerSeed, time.Now())); code != http.StatusUnauthorized {
		t.Fatalf("the owner's signature over another request was taken: %d %s", code, raw)
	}
	bad := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())
	bad["nonce"] = "not-this-asks-nonce"
	if code, _, raw := cw.answers(t, rec.Token, bad); code != http.StatusUnauthorized {
		t.Fatalf("an answer with another nonce was taken: %d %s", code, raw)
	}
	stale := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now().Add(-10*time.Minute))
	if code, _, raw := cw.answers(t, rec.Token, stale); code != http.StatusUnauthorized {
		t.Fatalf("an answer signed long ago was taken: %d %s", code, raw)
	}
	if len(cw.runs()) != 0 {
		t.Fatal("a request ran on an answer that is not the owner's")
	}
	st := cw.status(t, rec.ID)
	if st["state"] != ownerConsentPending || !strings.Contains(st["reason"].(string), "refused") {
		t.Fatalf("the request did not stay waiting, or the refusal was not said: %v", st)
	}
	// And the owner can still approve it.
	if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())); code != http.StatusOK {
		t.Fatalf("the owner could not approve after the refusals: %d %s", code, raw)
	}
}

// R2: a controller can ask, but its own signature on the callback runs
// nothing, whoever it names; and it cannot decline for the owner.
func TestAControllersOwnSignatureIsNotTheOwnersConsent(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	for _, as := range []string{cw.owner, cw.ctlAID} {
		if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, as, cw.ctlSeed, time.Now())); code != http.StatusUnauthorized {
			t.Fatalf("a controller's signature as %s was taken: %d %s", as, code, raw)
		}
	}
	if code, _, raw := cw.controllerSends(t, "POST", "/api/owner-consents/"+rec.ID+"/decline"); code != http.StatusForbidden {
		t.Fatalf("a controller declined for the owner: %d %s", code, raw)
	}
	if len(cw.runs()) != 0 {
		t.Fatal("a controller's signature ran a request")
	}
	cw.stillWaits(t, rec.ID)
}

// R3: two approvals at once, each signed by the owner, run the request once.
func TestTwoApprovalsAtOnceRunTheRequestOnce(t *testing.T) {
	cw := aConsentWorld(t)
	cw.slow = 100 * time.Millisecond
	rec := cw.askedForAThing(t, "kettle")
	answers := []map[string]any{
		cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()),
		cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now().Add(-time.Second)),
	}
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			js, _ := json.Marshal(answers[i])
			rr := httptest.NewRecorder()
			cw.s.router.ServeHTTP(rr, remote("POST", "/api/owner-consents/callback?session="+rec.Token, string(js)))
			codes[i] = rr.Code
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	if ok != 1 || len(cw.runs()) != 1 {
		t.Fatalf("two approvals at once ran the request %d times (answers %v)", len(cw.runs()), codes)
	}
}

// R3: a request left running when the Identity Agent stopped is unknown after
// it starts again, and an approval sent again runs nothing.
func TestARequestLeftRunningIsUnknownAfterARestart(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	answer := cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		q.records[rec.ID].State = ownerConsentExecuting
		return cw.s.saveOwnerConsentsLocked(q)
	}); err != nil {
		t.Fatal(err)
	}
	// The process stops: everything held in memory is gone, and the add-on
	// registers its acts again as it starts.
	cw.s.addonStates.m.Delete(ownerConsentQueueKey{})
	if err := cw.s.RegisterOwnerConsentAct(thingsAct, OwnerConsentAct{
		Wording: func(FrozenRequest) ([]string, error) { return []string{"Make a thing."}, nil },
		StateOf: func(FrozenRequest) (string, string, error) { return "state-1", "", nil },
	}); err != nil {
		t.Fatal(err)
	}
	st := cw.status(t, rec.ID)
	if st["state"] != ownerConsentClosed || st["outcome"] != outcomeUnknown || !strings.Contains(st["reason"].(string), "may or may not") {
		t.Fatalf("a request left running is not said to be unknown: %v", st)
	}
	resetSeenSignatures(t)
	if code, _, raw := cw.answers(t, rec.Token, answer); code == http.StatusOK {
		t.Fatalf("an approval sent again after the restart was taken: %s", raw)
	}
	if len(cw.runs()) != 0 {
		t.Fatal("a request whose outcome is unknown ran again")
	}
}

// R6: the organisation's key state moved between the ask and the answer: the
// Ask is void, and nothing runs.
func TestAnApprovalMadeUnderOlderKeysRunsNothing(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	// The organisation rotates: a newer establishment event after what it holds.
	agent := cw.s.thisIdentityAgentsIdentifier()
	held, err := cw.s.DataStore.GetEvents(agent)
	if err != nil || len(held) == 0 {
		t.Fatalf("no key log held: %v", err)
	}
	next := held[len(held)-1].SequenceNumber + 1
	if err := cw.s.DataStore.SaveEvent(store.EventRecord{AID: agent, SequenceNumber: next, EventType: "rot",
		EventJSON: fmt.Sprintf(`{"t":"rot","d":"ENEWERKEYSTATE000000000000000000000000000000","i":%q,"s":"%x"}`, agent, next)}); err != nil {
		t.Fatal(err)
	}
	if ks, _ := cw.s.ownKeyState(); ks != "ENEWERKEYSTATE000000000000000000000000000000" {
		t.Fatalf("the newer establishment event is not the key state: %q", ks)
	}
	code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusGone || !strings.Contains(raw, "changed") {
		t.Fatalf("an approval made under older keys was taken: %d %s", code, raw)
	}
	if len(cw.runs()) != 0 {
		t.Fatal("a request ran under keys that changed")
	}
	if st := cw.status(t, rec.ID); st["outcome"] != outcomeVoid {
		t.Fatalf("the request is not said to be void: %v", st)
	}
}

// R15: what the request changes moved since the owner was asked: 409, nothing
// runs, and the Ask still waits.
func TestAStaleApprovalRunsNothing(t *testing.T) {
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	cw.mu.Lock()
	cw.state = "state-2"
	cw.mu.Unlock()
	code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusConflict || !strings.Contains(raw, "this changed since you were asked") {
		t.Fatalf("a stale approval was not refused as one: %d %s", code, raw)
	}
	if len(cw.runs()) != 0 {
		t.Fatal("a stale approval ran the request")
	}
	cw.stillWaits(t, rec.ID)
}

// R14: each way an Ask ends is said apart from the others.
func TestEachWayAnAskEndsIsSaidApart(t *testing.T) {
	cw := aConsentWorld(t)

	done := cw.askedForAThing(t, "done")
	if code, _, raw := cw.answers(t, done.Token, cw.signedAnswer(t, done, cw.owner, cw.ownerSeed, time.Now())); code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}

	code, out, raw := cw.controllerAsks(t, "POST", "/api/test-consent/refuses", nil)
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, raw)
	}
	refused := cw.record(t, out["id"].(string))
	if refused.Precondition.None == "" {
		t.Fatalf("an act that needs no state check did not say why: %+v", refused.Precondition)
	}
	code, out, raw = cw.answers(t, refused.Token, cw.signedAnswer(t, refused, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusOK || out["outcome"] != outcomeNotCarriedOut || out["status"] != float64(422) {
		t.Fatalf("a request its handler refused was not said to be not carried out: %d %s", code, raw)
	}

	declined := cw.askedForAThing(t, "declined")
	if code, _, raw := cw.ownerSends(t, "POST", "/api/owner-consents/"+declined.ID+"/decline", ""); code != http.StatusOK {
		t.Fatalf("the owner could not decline: %d %s", code, raw)
	}

	withdrawn := cw.askedForAThing(t, "withdrawn")
	if code, _, raw := cw.controllerSends(t, "POST", "/api/owner-consents/"+withdrawn.ID+"/withdraw"); code != http.StatusOK {
		t.Fatalf("the controller that asked could not withdraw: %d %s", code, raw)
	}

	expired := cw.askedForAThing(t, "expired")
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		q.records[expired.ID].Expires = time.Now().Add(-time.Second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for id, want := range map[string]struct{ outcome, reason string }{
		done.ID:      {outcomeDone, ""},
		refused.ID:   {outcomeNotCarriedOut, "there is no such thing"},
		declined.ID:  {outcomeDeclined, "declined by the owner"},
		withdrawn.ID: {outcomeWithdrawn, "withdrawn by “the laptop in the study”"},
		expired.ID:   {outcomeExpired, "did not answer in time"},
	} {
		st := cw.status(t, id)
		reason, _ := st["reason"].(string)
		if st["state"] != ownerConsentClosed || st["outcome"] != want.outcome || !strings.Contains(reason, want.reason) {
			t.Fatalf("an Ask that ended %s is said to be %v", want.outcome, st)
		}
	}
	// None of the ended ones can be approved, withdrawn or declined now.
	for _, rec := range []ownerConsentRecord{declined, withdrawn, expired} {
		if code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now())); code == http.StatusOK {
			t.Fatalf("an Ask that ended was approved: %s", raw)
		}
	}
	if code, _, _ := cw.controllerSends(t, "POST", "/api/owner-consents/"+declined.ID+"/withdraw"); code != http.StatusConflict {
		t.Fatalf("an Ask that ended was withdrawn: %d", code)
	}
	if n := len(cw.runs()); n != 2 {
		t.Fatalf("%d requests ran, not the two approved", n)
	}
}

// A controller withdraws only what it asked; the owner withdraws any.
func TestOnlyTheOwnerOrTheControllerThatAskedWithdraws(t *testing.T) {
	cw := aConsentWorld(t)
	code, out, raw := cw.serve(local("POST", "/api/owner-consents", askBody("POST", "/api/test-consent/things/owners", nil)))
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, raw)
	}
	ownersID := out["id"].(string)
	if code, _, raw := cw.controllerSends(t, "POST", "/api/owner-consents/"+ownersID+"/withdraw"); code != http.StatusForbidden {
		t.Fatalf("a controller withdrew what the owner asked: %d %s", code, raw)
	}
	theirs := cw.askedForAThing(t, "theirs")
	if code, _, raw := cw.ownerSends(t, "POST", "/api/owner-consents/"+theirs.ID+"/withdraw", ""); code != http.StatusOK {
		t.Fatalf("the owner could not withdraw: %d %s", code, raw)
	}
}

// Two Asks over the same state, both approved, answered at once: one runs,
// and the other, checked again under the lock every consent runs under, finds
// the state its owner approved against has moved and runs nothing.
func TestTwoAsksOverOneStateAnsweredAtOnceRunOnlyOne(t *testing.T) {
	cw := aConsentWorld(t)
	inner := runConsented
	runConsented = func(s *CoreServer, rec *ownerConsentRecord, proof ownerConsentProof) (int, []byte, error) {
		code, body, err := inner(s, rec, proof)
		// What the act guards is changed by what ran.
		cw.mu.Lock()
		cw.state = "after " + rec.Path
		cw.mu.Unlock()
		return code, body, err
	}
	cw.slow = 300 * time.Millisecond
	a, b := cw.askedForAThing(t, "kettle"), cw.askedForAThing(t, "teapot")
	answers := []struct {
		token  string
		answer map[string]any
	}{
		{a.Token, cw.signedAnswer(t, a, cw.owner, cw.ownerSeed, time.Now())},
		{b.Token, cw.signedAnswer(t, b, cw.owner, cw.ownerSeed, time.Now())},
	}
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i, ans := range answers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			js, _ := json.Marshal(ans.answer)
			rr := httptest.NewRecorder()
			cw.s.router.ServeHTTP(rr, remote("POST", "/api/owner-consents/callback?session="+ans.token, string(js)))
			codes[i] = rr.Code
		}()
		time.Sleep(50 * time.Millisecond) // the first is running when the second is checked
	}
	wg.Wait()
	if len(cw.runs()) != 1 {
		t.Fatalf("two approvals given against one state both ran (%d runs, answers %v)", len(cw.runs()), codes)
	}
	if !slices.Contains(codes, http.StatusConflict) {
		t.Fatalf("the approval given against a state that moved was not refused as stale: %v", codes)
	}
}

// The router changed while the Ask waited (an add-on was updated, say) and
// the frozen path now routes to another handler than the act the owner was
// shown: nothing runs, through the gate's own replay.
func TestAFrozenPathThatNowRoutesToAnotherHandlerRunsNothing(t *testing.T) {
	cw := aConsentWorld(t)
	runConsented = (*CoreServer).runConsentedRequest
	rec := cw.askedForAThing(t, "kettle")
	ran := false
	cw.s.MountExtraRoutes(func(r chi.Router) {
		r.Post("/test-consent/things/kettle", func(w http.ResponseWriter, r *http.Request) {
			ran = true
			jsonResponse(w, map[string]string{"handler": "another"})
		})
	})
	rebuildRouter(cw.s)
	code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusConflict || !strings.Contains(raw, "no longer handled as it was") {
		t.Fatalf("an approval of %s was taken for another handler: %d %s", rec.Act, code, raw)
	}
	if ran {
		t.Fatal("a handler the owner was never shown ran on their consent")
	}
	cw.stillWaits(t, rec.ID)
}

// A name outside plain ASCII, or with a character a URL escapes ("café",
// "a|b"), is the same name to the act's wording and state as to the handler
// that runs it, through the gate's own replay: the owner reads the name as it
// is, and a change to that thing after the Ask stops the approval.
func TestANameARouterReadsRawIsTheSameNameToTheActAndToTheHandler(t *testing.T) {
	for _, name := range []string{"café", "a|b", "{x}^`<y>"} {
		t.Run(name, func(t *testing.T) {
			resetSeenSignatures(t)
			cw := aConsentWorld(t)
			runConsented = (*CoreServer).runConsentedRequest
			const act = "POST /api/test-consent/named/{name}"
			var mu sync.Mutex
			things := map[string]string{name: "as it was"}
			var wordingSaw, stateSaw, handlerSaw []string
			cw.s.MountExtraRoutes(func(r chi.Router) {
				r.Post("/test-consent/named/{name}", func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					handlerSaw = append(handlerSaw, chi.URLParam(r, "name"))
					things[chi.URLParam(r, "name")] = "changed by the consent"
					jsonResponse(w, map[string]string{"changed": chi.URLParam(r, "name")})
				})
			})
			rebuildRouter(cw.s)
			if err := cw.s.RegisterOwnerConsentAct(act, OwnerConsentAct{
				Wording: func(f FrozenRequest) ([]string, error) {
					wordingSaw = append(wordingSaw, f.Params["name"])
					return []string{"Change " + QuotedLabel(f.Params["name"]) + "."}, nil
				},
				StateOf: func(f FrozenRequest) (string, string, error) {
					mu.Lock()
					defer mu.Unlock()
					stateSaw = append(stateSaw, f.Params["name"])
					return "state:" + things[f.Params["name"]], "", nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			code, out, raw := cw.controllerAsks(t, "POST", "/api/test-consent/named/"+name, []byte(`{}`))
			if code != http.StatusCreated {
				t.Fatalf("a thing named %q could not be asked for: %d %s", name, code, raw)
			}
			if want := "Change " + QuotedLabel(name) + "."; fmt.Sprint(out["shown"]) != "["+want+"]" {
				t.Fatalf("the owner would read %v, not %q", out["shown"], want)
			}
			rec := cw.record(t, out["id"].(string))
			mu.Lock()
			things[name] = "changed after the owner was asked"
			mu.Unlock()
			code, _, raw = cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
			if code != http.StatusConflict || !strings.Contains(raw, "changed since you were asked") {
				t.Fatalf("an approval of %q ran though it changed after the owner was asked: %d %s (state read %q)", name, code, raw, stateSaw)
			}
			if len(handlerSaw) != 0 {
				t.Fatalf("the handler ran on a stale approval, for %q", handlerSaw)
			}
			for _, saw := range append(wordingSaw, stateSaw...) {
				if saw != name {
					t.Fatalf("the act read the name as %q, the router gives %q", saw, name)
				}
			}
			cw.stillWaits(t, rec.ID)
		})
	}
}

// An interaction event in the organisation's key log between asking and
// approving (a credential issued, say) changes no key and no owner: the Ask
// is not void, and the approval runs, once.
func TestAnInteractionEventAfterTheAskDoesNotVoidIt(t *testing.T) {
	resetSeenSignatures(t)
	cw := aConsentWorld(t)
	rec := cw.askedForAThing(t, "kettle")
	agent := cw.s.thisIdentityAgentsIdentifier()
	held, err := cw.s.DataStore.GetEvents(agent)
	if err != nil || len(held) == 0 {
		t.Fatalf("no key log held: %v", err)
	}
	next := held[len(held)-1].SequenceNumber + 1
	if err := cw.s.DataStore.SaveEvent(store.EventRecord{AID: agent, SequenceNumber: next, EventType: "ixn",
		EventJSON: fmt.Sprintf(`{"t":"ixn","d":"EANINTERACTIONEVENT0000000000000000000000000","i":%q,"s":"%x","a":[{"i":"ECREDENTIAL","s":"0","d":"ECREDENTIAL"}]}`, agent, next)}); err != nil {
		t.Fatal(err)
	}
	if ks, _ := cw.s.ownKeyState(); ks != rec.KeyState {
		t.Fatalf("an interaction event moved the key state from %q to %q", rec.KeyState, ks)
	}
	code, _, raw := cw.answers(t, rec.Token, cw.signedAnswer(t, rec, cw.owner, cw.ownerSeed, time.Now()))
	if code != http.StatusOK || !strings.Contains(raw, `"outcome":"done"`) {
		t.Fatalf("an approval after an interaction event was not carried out: %d %s", code, raw)
	}
	if n := len(cw.runs()); n != 1 {
		t.Fatalf("%d requests ran, not the one approved", n)
	}
}
