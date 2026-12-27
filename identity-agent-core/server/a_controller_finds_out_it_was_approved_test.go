package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/internal/coretypes"
)

// A machine finds out it was approved by asking, not by being told.
//
// There is no channel from an agent back to a machine it has never spoken to,
// and building one would mean a push path and a way for a stranger to be told
// things. It does not need one: a request signed by a machine nobody authorised
// is refused, and the same request after the owner approves is served. So the
// ceremony completes without anything being pushed anywhere.
func TestAMachineLearnsItWasApprovedByAsking(t *testing.T) {
	s := agentWithNoIdentity(t)
	ownerSeedForTest(t, s)
	r := s.buildRouter()

	// The machine as it is before anybody approves it: it has its own key and
	// nothing else.
	me := grantFor(42, GradeEnrolled)
	seed := seedForGrant(42)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachine(t, me.ControllerAID, "GET", "/api/controller/agent",
		"", seed, "", time.Time{}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("a machine nobody authorised was told about this identity: %d %s",
			w.Code, w.Body.String())
	}

	// The owner approves it, on the device holding the key.
	me.Label = "the laptop in the study"
	me.ApprovalNote = "locked for this machine"
	if _, err := s.controllers().Grant(me, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// The same question, asked again. This is the whole mechanism.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachine(t, me.ControllerAID, "GET", "/api/controller/agent",
		"", seed, "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("an approved machine could not find out: %d %s", w.Code, w.Body.String())
	}

	var got whoThisAgentIs
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.YourLabel != "the laptop in the study" {
		t.Errorf("it was not told what the owner called it: %+v", got)
	}
	if got.YourGrade != GradeEnrolled {
		t.Errorf("it was not told what it was approved as: %+v", got)
	}
	// Without the note the machine could not tell whose approval this is.
	if got.YourApprovalNote != "locked for this machine" {
		t.Errorf("it was not given the owner's note: %+v", got)
	}
}

// It is told WHICH identity it now acts for, and that is the point of the route.
//
// An address is not an identity: a relay allocation can be reassigned, and a
// machine answering where the agent used to be is not the agent. A controller
// that recorded only where to go would trust whatever answered there next time.
func TestAnApprovedMachineIsToldWhichIdentityItActsFor(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	ownerSeedForTest(t, s)

	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil || identity.AID == "" {
		t.Skip("this fixture has no identity to be told about")
	}

	me := grantFor(43, GradeScoped)
	me.Label = "a computer in the library"
	if _, gerr := s.controllers().Grant(me, time.Now().UTC()); gerr != nil {
		t.Fatal(gerr)
	}
	r := s.buildRouter()

	w := httptest.NewRecorder()
	r.ServeHTTP(w, asThatMachine(t, me.ControllerAID, "GET", "/api/controller/agent",
		"", seedForGrant(43), "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("approved machine refused: %d %s", w.Code, w.Body.String())
	}

	var got whoThisAgentIs
	if uerr := json.Unmarshal(w.Body.Bytes(), &got); uerr != nil {
		t.Fatal(uerr)
	}
	if got.AID != identity.AID {
		t.Fatalf("it was not told which identity it acts for: got %q, want %q",
			got.AID, identity.AID)
	}
	// A borrowed machine is told when its authorisation stops, so it can say so
	// rather than simply failing later.
	if got.YourAuthorisationEnds == nil {
		t.Error("a borrowed machine was not told when it stops")
	}
}

// A machine is told when what it asks can no longer rest on its grant, by the
// same check its requests are held to. It can still read, so without being
// told it would look healthy until the person tried to act and was refused.
func TestAMachineIsToldWhenItsGrantNoLongerStands(t *testing.T) {
	s, _ := grantWorld(t)
	r := s.buildRouter()
	me := grantFor(44, GradeScoped)
	if _, err := s.grantController(me, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	asked := 0
	askedAs := func() *httptest.ResponseRecorder {
		t.Helper()
		asked++ // each request is signed at its own moment, as a machine's are
		resetSeenSignatures(t)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, asThatMachineAt(t, me.ControllerAID, "GET", "/api/controller/agent",
			"", seedForGrant(44), time.Now().Add(-time.Duration(asked)*time.Second)))
		return w
	}
	ask := func() whoThisAgentIs {
		t.Helper()
		w := askedAs()
		if w.Code != http.StatusOK {
			t.Fatalf("the machine could not ask: %d %s", w.Code, w.Body.String())
		}
		var got whoThisAgentIs
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := ask(); !got.YourGrantStands || got.WhyYourGrantDoesNotStand != "" {
		t.Fatalf("a machine just granted was told its grant does not stand: %+v", got)
	}

	// Its grant cannot be shown to stand, though nothing shows it does not:
	// issued before its transaction log was kept. It may still read, and is
	// told.
	kept, _, _ := s.controllers().Get(me.ControllerAID)
	if _, err := recordDB(t, s).Exec(`DELETE FROM credential_tel_events WHERE acdc_said = ?`, kept.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	got := ask()
	if got.YourGrantStands || got.WhyYourGrantDoesNotStand == "" {
		t.Fatalf("a machine whose grant cannot be shown to stand was not told: %+v", got)
	}
	if err := s.aMachinesGrantStands(me.ControllerAID); err == nil {
		t.Fatal("the check its requests are held to admits what it was told does not stand")
	}

	// Its record is changed without its grant: lengthened, as a hand repair
	// of an expired borrowed machine would. That shows its grant does not
	// stand, and it is refused at the gate, saying why.
	kept.ExpiresAt = kept.ExpiresAt.Add(24 * time.Hour)
	if err := s.controllers().Put(kept); err != nil {
		t.Fatal(err)
	}
	if w := askedAs(); w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "when its grant ends") {
		t.Fatalf("a machine whose record no longer matches its grant was not refused so: %d %s", w.Code, w.Body.String())
	}
	if err := s.aMachinesGrantStands(me.ControllerAID); err == nil {
		t.Fatal("the check its requests are held to admits a record that is not its grant")
	}
}

// What a machine is told about its grant is what its requests are held to, in
// every state its record can be in.
func TestWhatAMachineIsToldIsWhatItsRequestsAreHeldTo(t *testing.T) {
	s, _ := grantWorld(t)
	resetSeenSignatures(t)
	r := s.buildRouter()
	me := grantFor(44, GradeScoped)
	kept, err := s.grantController(me, time.Now().UTC(), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	agree := func(state string) {
		t.Helper()
		asked += 2 // each request is signed at its own moment, as a machine's are
		w := httptest.NewRecorder()
		r.ServeHTTP(w, asThatMachineAt(t, me.ControllerAID, "GET", "/api/controller/agent",
			"", seedForGrant(44), time.Now().Add(-time.Duration(asked)*time.Second)))
		current, _, _ := s.controllers().Get(me.ControllerAID)
		req := withController(asThatMachineAt(t, me.ControllerAID, "POST", "/api/controllers", "{}",
			seedForGrant(44), time.Now().Add(-time.Duration(asked+1)*time.Second)), current)
		req.Header.Set(headerControllerFor, s.thisIdentityAgentsIdentifier())
		_, release, held := s.authorityOf(req)
		release()
		// Refused at the gate is told nothing more, and must be refused
		// wherever it would act too.
		if w.Code != http.StatusOK {
			if held == nil {
				t.Fatalf("%s: refused at the gate (%d %s), but its request is held to nothing", state, w.Code, w.Body.String())
			}
			return
		}
		var told whoThisAgentIs
		if err := json.Unmarshal(w.Body.Bytes(), &told); err != nil {
			t.Fatal(err)
		}
		if told.YourGrantStands != (held == nil) {
			t.Fatalf("%s: told its grant stands=%v, but its request is held to %v", state, told.YourGrantStands, held)
		}
		if held != nil && told.WhyYourGrantDoesNotStand != held.Error() {
			t.Fatalf("%s: told %q, but refused for %q", state, told.WhyYourGrantDoesNotStand, held)
		}
	}
	agree("just granted")
	x := kept
	x.Label = "another label"
	if err := s.controllers().Put(x); err != nil {
		t.Fatal(err)
	}
	agree("its record no longer its grant")
	x = kept
	x.CredentialSAID = ""
	if err := s.controllers().Put(x); err != nil {
		t.Fatal(err)
	}
	agree("paired before grants")
	x.CredentialPending = true
	if err := s.controllers().Put(x); err != nil {
		t.Fatal(err)
	}
	agree("marked as waiting for another device, with the key here")
	if err := s.controllers().Put(kept); err != nil {
		t.Fatal(err)
	}
	if err := s.withdrawControllerGrant(kept.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	agree("its grant withdrawn")
}
