package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/permission"
)

// aProvider is an authentication provider that answers as the test says.
type aProvider func() (authprovider.Result, error)

func (aProvider) Name() string                                 { return "test" }
func (p aProvider) Authenticate() (authprovider.Result, error) { return p() }

// sureOf has the device's provider answer with a score measured ago.
func (w *anOwnerConsentWorld) sureOf(score int, ago time.Duration) {
	w.phone.personAuthenticator = aProvider(func() (authprovider.Result, error) {
		return authprovider.Result{Score: score, Measured: true, At: time.Now().UTC().Add(-ago)}, nil
	})
}

func (w *anOwnerConsentWorld) sent() (answers, declines int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.answers), len(w.declines)
}

// An approval is signed only for a person whose score, measured now, meets the
// action's minimum. Through the route a front end uses, so it fails wherever
// Execute stops asking. Fails before: every approval was signed.
func TestAnApprovalNeedsThePersonsScoreAndADeclineDoesNot(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	pointer, _ := w.serve(t, w.anAsk(t))
	code, shown, raw := w.decode(t, pointer)
	if code != http.StatusOK {
		t.Fatalf("decode: %d %s", code, raw)
	}
	digest := shown.AskDigest
	refused := map[string]func(){
		"a score of 79":             func() { w.sureOf(79, 0) },
		"80 measured an hour ago":   func() { w.sureOf(80, time.Hour) },
		"80 measured in the future": func() { w.sureOf(80, -time.Hour) },
		"nothing measured": func() {
			w.phone.personAuthenticator = aProvider(func() (authprovider.Result, error) { return authprovider.Result{Score: 100}, nil })
		},
		"a provider that fails": func() {
			w.phone.personAuthenticator = aProvider(func() (authprovider.Result, error) {
				return authprovider.UntilHumanAuthenticationIsBuilt(time.Now()), errors.New("no answer")
			})
		},
	}
	// The owner's key cannot be read meanwhile: a refusal for the person's
	// score shows it was not needed.
	kept := w.phone.DataDir
	w.phone.DataDir = t.TempDir()
	for what, set := range refused {
		set()
		code, body := w.execute(t, pointer, digest, true)
		var said struct {
			Error  string `json:"error"`
			Reason string `json:"reason"`
			Needs  int    `json:"needs_score"`
		}
		if err := json.Unmarshal([]byte(body), &said); err != nil || code != http.StatusForbidden ||
			said.Reason != reasonPersonNotAuthenticated || said.Needs != 80 || said.Error == "" {
			t.Errorf("%s: %d %s", what, code, body)
		}
		if n, _ := w.sent(); n != 0 {
			t.Fatalf("%s: an approval reached the organisation", what)
		}
	}
	w.sureOf(80, 0)
	if code, body := w.execute(t, pointer, digest, true); code == http.StatusOK {
		t.Fatalf("the key could be read after all: %s", body)
	}
	w.phone.DataDir = kept
	// Authenticated since, the same request is approved.
	w.sureOf(80, time.Minute)
	if code, body := w.execute(t, pointer, digest, true); code != http.StatusOK {
		t.Fatalf("a score of 80: %d %s", code, body)
	}
	if n, _ := w.sent(); n != 1 {
		t.Fatalf("%d approvals reached the organisation, not one", n)
	}

	w.sureOf(0, 0)
	pointer, _ = w.serve(t, w.anAsk(t))
	_, shown, _ = w.decode(t, pointer)
	digest = shown.AskDigest
	if code, body := w.execute(t, pointer, digest, false); code != http.StatusOK {
		t.Fatalf("a decline with a score of 0: %d %s", code, body)
	}
	if _, n := w.sent(); n != 1 {
		t.Fatalf("%d declines reached the organisation, not one", n)
	}
}

// A provider that checks the person when it is asked, and says when, is
// believed. Fails before: the time was read first, so its answer came from the
// future.
func TestAPersonCheckedWhenAskedMayApprove(t *testing.T) {
	s := &CoreServer{personAuthenticator: aProvider(func() (authprovider.Result, error) {
		time.Sleep(5 * time.Millisecond)
		return authprovider.Result{Score: 80, Measured: true, At: time.Now().UTC()}, nil
	})}
	if err := s.thePersonMayApprove(permission.Action{Name: "POST /api/x"}, "EOwner"); err != nil {
		t.Fatal(err)
	}
}

// Until a provider is supplied, every person has the stand-in's score.
func TestWithNoProviderEveryPersonHasTheStandInsScore(t *testing.T) {
	got := (&CoreServer{}).howSureThisIsThePerson()
	if want := authprovider.UntilHumanAuthenticationIsBuilt(got.At); got != want {
		t.Fatalf("%+v", got)
	}
}
