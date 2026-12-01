package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
)

// The wait is read and written where the other recovery settings are: off
// until the owner turns it on.
func TestTheWaitBeforeARestoreFinishesIsTheOwnersSetting(t *testing.T) {
	s := newAuthTestServer(t)
	r := s.buildRouter()
	read := func() recovery.RestoreWait {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, local("GET", "/api/recovery/restore-wait", ""))
		if w.Code != http.StatusOK {
			t.Fatalf("read: %d %s", w.Code, w.Body)
		}
		var got recovery.RestoreWait
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return got
	}
	if read().Wait {
		t.Fatal("a restore waits before anybody chose that it should")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, local("PUT", "/api/recovery/restore-wait", `{"wait":true}`))
	if w.Code != http.StatusOK {
		t.Fatalf("the owner could not turn the wait on: %d %s", w.Code, w.Body)
	}
	if !read().Wait {
		t.Fatal("the wait the owner turned on was not kept")
	}
}

// A controller cannot change the wait, at any score.
func TestAControllerCannotChangeTheWaitBeforeARestoreFinishes(t *testing.T) {
	s := newAuthTestServer(t)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	req := asThatMachineScored(t, "", aid, "PUT", "/api/recovery/restore-wait", `{"wait":false}`, seed, "", time.Now(), 100)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "owner's keys") {
		t.Fatalf("a controller changed the wait: %d %s", w.Code, w.Body)
	}
}

// By default an owned machine's backup restores on a fresh machine with no
// change to its clock: activated as soon as it is started and verified.
func TestARestoreIsActivatedAsSoonAsItIsStartedByDefault(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	archive := aScheduledArchive(t, machine, ownerSeed)
	restored := aFreshMachine(t)
	router := restored.buildRouter()
	call := func(method, path string, body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, local(method, path, string(b)))
		return w
	}
	writer := base64.StdEncoding.EncodeToString(writerOf(t, machine))
	opening := map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic": sealTestMnemonic, "expected_writer_key_b64": writer}
	if w := call("POST", "/api/recovery/verify", opening); w.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", w.Code, w.Body)
	}
	w := call("POST", "/api/recovery/start", opening)
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)
	if w.Code != http.StatusCreated || !sess.CanFinishNow {
		t.Fatalf("the started restore does not say it can finish now: %d %s", w.Code, w.Body)
	}
	w = call("POST", "/api/recovery/sessions/"+sess.ID+"/activate",
		map[string]any{"mnemonic": sealTestMnemonic, "expected_writer_key_b64": writer})
	if w.Code != http.StatusOK {
		t.Fatalf("a restore with no wait was not activated at once: %d %s", w.Code, w.Body)
	}
}
