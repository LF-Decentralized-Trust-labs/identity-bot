package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// Several machines can share one origin, each served under its own path, as a
// provider publishes them on one hostname. A restore exchange carries the
// machine's URL, path included, so the owner's device reaches the machine it
// was shown and not the bare origin, where no machine answers (ADR-034
// Amendment 4). Through the real routes: the machine is told its origin and
// path, the carrier begins, the device reads the code, approves at that URL,
// and asks the outcome there.
func TestACheckReachesAMachineServedUnderAPath(t *testing.T) {
	w := aCheckOfABackup(t)
	const path = "/a7Qm2xVb"
	shared := http.NewServeMux()
	shared.Handle(path+"/", http.StripPrefix(path, w.fresh.buildRouter()))
	srv := httptest.NewServer(shared)
	t.Cleanup(srv.Close)

	code, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID,
			"expect": store.ExchangeKindBackupCheck, "identifier": w.aid, "origin": srv.URL, "path": path}))))
	if code != http.StatusOK || out["expect"] != store.ExchangeKindBackupCheck {
		t.Fatalf("expect: %d %v", code, out)
	}
	shown, id := w.begun(t)
	if !strings.Contains(shown, "at="+url.QueryEscape(srv.URL+path)+"&") {
		t.Fatalf("the code does not name the machine's URL with its path: %s", shown)
	}
	st, consent := w.looked(t, shown)
	if st != http.StatusOK || consent["machine_url"] != srv.URL+path {
		t.Fatalf("the device did not reach the machine under its path: %d %v", st, consent)
	}
	st, out = callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
		jsonOf(map[string]string{"look_id": consent["look_id"].(string)})))
	if st != http.StatusAccepted {
		t.Fatalf("the approval did not reach the machine under its path: %d %v", st, out)
	}
	if state, c := w.settled(t, id); state != restoreStatePassed {
		t.Fatalf("the check ended %s (%s)", state, c)
	}
	st, out = callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome", jsonOf(map[string]string{"exchange_id": id})))
	if st != http.StatusOK || out["state"] != restoreStatePassed {
		t.Fatalf("the device asked the outcome somewhere else: %d %v", st, out)
	}
}

// What a machine is told it is served under is a path, and only with a
// restore. A founding told a path, or a restore told something that is not
// one, is refused and leaves the machine untold.
func TestAMachineIsToldAPathOnlyWithARestore(t *testing.T) {
	w := aCheckOfABackup(t)
	tell := func(body map[string]string) int {
		code, _ := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
			strings.NewReader(jsonOf(body))))
		return code
	}
	restore := func(path string) map[string]string {
		return map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID, "expect": store.ExchangeKindBackupCheck,
			"identifier": w.aid, "origin": w.freshSrv.URL, "path": path}
	}
	if code := tell(map[string]string{"claim_token": "tok", "owner_aid": w.ownerAID, "origin": w.freshSrv.URL, "path": "/a"}); code != http.StatusBadRequest {
		t.Fatalf("a founding told a path: %d", code)
	}
	for _, bad := range []string{"a", "/", "/a/", "/a//b", "/..", "/a/./b", "/a?b", "/a#b", "/a%2Fb", "/a b"} {
		if code := tell(restore(bad)); code != http.StatusBadRequest {
			t.Fatalf("a restore told the path %q: %d", bad, code)
		}
	}
	if anyExpectationHeld() {
		t.Fatal("a refused expectation was held")
	}
	if code := tell(restore("/box/7")); code != http.StatusOK {
		t.Fatalf("a restore told a path of two segments: %d", code)
	}
}

func TestAMachineURLIsAnOriginAndAPath(t *testing.T) {
	for s, want := range map[string]bool{
		"https://box.example":                true,
		"https://box.example:8443/a7Qm2xVb":  true,
		"http://127.0.0.1:8080/a/b-c_d.e~f":  true,
		"https://box.example/":               false,
		"https://box.example/a/":             false,
		"https://box.example/a?x=1":          false,
		"https://box.example/a#x":            false,
		"https://box.example/a%2Fb":          false,
		"https://box.example/../a":           false,
		"https://user@box.example/a":         false,
		"ftp://box.example/a":                false,
		"box.example/a":                      false,
		"https://box.example/a/b/../../evil": false,
	} {
		if got := isAMachineURL(s); got != want {
			t.Errorf("isAMachineURL(%q) = %v, want %v", s, got, want)
		}
	}
}

// A restore that goes live on a machine served under a path: the device
// approves at the machine's URL, the restored identity proves its key there
// for the origin the machine is served at, and the device records the URL,
// path included, as where the identity now runs. At every interval the
// device asks the outcome at, since it signs the recovery rotation when it
// asks (atEveryAskInterval).
func TestAnOwnerRestoresOntoAMachineServedUnderAPath(t *testing.T) {
	atEveryAskInterval(t, anOwnerRestoresOntoAMachineServedUnderAPath)
}

func anOwnerRestoresOntoAMachineServedUnderAPath(t *testing.T, w *aCheckWorld) {
	w.founded.srv.Close() // the old machine is lost
	const path = "/a7Qm2xVb"
	shared := http.NewServeMux()
	shared.Handle(path+"/", http.StripPrefix(path, w.fresh.buildRouter()))
	srv := httptest.NewServer(shared)
	t.Cleanup(srv.Close)

	if code, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID,
			"expect": store.ExchangeKindRestoreIdentity, "identifier": w.aid, "origin": srv.URL, "path": path})))); code != http.StatusOK ||
		out["expect"] != store.ExchangeKindRestoreIdentity {
		t.Fatalf("expect: %d %v", code, out)
	}
	shown, id := w.begun(t)
	st, consent := w.looked(t, shown)
	if st != http.StatusOK {
		t.Fatalf("the device refused the restore: %d %v", st, consent)
	}
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
		jsonOf(map[string]string{"look_id": consent["look_id"].(string)}))); st != http.StatusAccepted {
		t.Fatalf("approve: %d %v", st, out)
	}
	if state, c := w.settledLivePromptly(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome", jsonOf(map[string]string{"exchange_id": id})))
	if st != http.StatusOK || out["state"] != restoreStateLive {
		t.Fatalf("the device was not told the identity is live: %d %v", st, out)
	}
	if got := w.owner.recordedAddressOf(w.aid); got != srv.URL+path {
		t.Fatalf("the device's record of the identity is at %q, want %q", got, srv.URL+path)
	}
}

// whatLiveFound is a store that notes, at the moment a restore's exchange is
// ended live, whether the machine already proves its keys for origin.
type whatLiveFound struct {
	store.Store
	s      *CoreServer
	origin string
	ended  bool
	proves bool
}

func (w *whatLiveFound) EndRestoreExchange(id string, from []string, state, refusal string) error {
	if state == restoreStateLive {
		w.ended, w.proves = true, w.s.isOneOfThisAgentsOrigins(w.origin)
	}
	return w.Store.EndRestoreExchange(id, from, state, refusal)
}

// A machine restored under a path proves its keys at the origin the restore
// named before its exchange says live: an owner's device told live asks it
// for that proof straight away, and a machine that kept the origin only after
// saying live refused it in between (403, not one of its addresses).
func TestARestoredMachineProvesItsKeysAtItsOriginBeforeItSaysLive(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close() // the old machine is lost
	const path = "/a7Qm2xVb"
	shared := http.NewServeMux()
	shared.Handle(path+"/", http.StripPrefix(path, w.fresh.buildRouter()))
	srv := httptest.NewServer(shared)
	t.Cleanup(srv.Close)
	watch := &whatLiveFound{Store: w.fresh.DataStore, s: w.fresh, origin: srv.URL}
	endWhatNewStarted(t, w.fresh)
	replaceStore(t, w.fresh, watch)

	if code, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID,
			"expect": store.ExchangeKindRestoreIdentity, "identifier": w.aid, "origin": srv.URL, "path": path})))); code != http.StatusOK {
		t.Fatalf("expect: %d %v", code, out)
	}
	shown, id := w.begun(t)
	st, consent := w.looked(t, shown)
	if st != http.StatusOK {
		t.Fatalf("the device refused the restore: %d %v", st, consent)
	}
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
		jsonOf(map[string]string{"look_id": consent["look_id"].(string)}))); st != http.StatusAccepted {
		t.Fatalf("approve: %d %v", st, out)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if !watch.ended {
		t.Fatal("the exchange was never ended live")
	}
	if !watch.proves {
		t.Fatalf("the exchange said live before %s was one of the machine's own origins", srv.URL)
	}
}
