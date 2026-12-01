package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// anOwnedMachinesArchive is an archive of an owned machine and the key its
// writer signs with, for a restore onto another machine.
func anOwnedMachinesArchive(t *testing.T) (archive, writer []byte) {
	t.Helper()
	src, ownerSeed := anOwnedMachine(t)
	return aScheduledArchive(t, src, ownerSeed), writerOf(t, src)
}

// A restore is refused, at its first call and before anything is written, on
// a machine whose founding is offered or prepared, or that was told which
// identity may claim it. Its root seed stays the one its founding derives
// from, so a prepared founding still commits.
func TestARestoreIsRefusedOnAMachineBeingFounded(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive, writer := anOwnedMachinesArchive(t)

	refusedAndUntouched := func(t *testing.T, m *foundingMachine, says string) {
		t.Helper()
		before, _ := secureenclave.LoadRootSeed(m.DataDir)
		w := restoreThrough(t, m.CoreServer, archive, sealTestMnemonic, writer)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), says) {
			t.Fatalf("the restore was not refused plainly: %d %s", w.Code, w.Body)
		}
		after, _ := secureenclave.LoadRootSeed(m.DataDir)
		if !bytes.Equal(before, after) {
			t.Fatal("the refused restore replaced the machine's root seed")
		}
		if id, _ := m.DataStore.GetIdentity(); id != nil {
			t.Fatalf("the refused restore wrote an identity: %+v", id)
		}
		if n := len(m.recoveryService().InProgress()); n != 0 {
			t.Fatalf("the refused restore left %d session(s)", n)
		}
	}

	t.Run("offered", func(t *testing.T) {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		if _, err := boxPairingBegin(m.srv.Client(), m.srv.URL); err != nil {
			t.Fatal(err)
		}
		refusedAndUntouched(t, m, "being founded")
	})
	t.Run("prepared, and it still commits", func(t *testing.T) {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		code := m.offeredFromItsScreen(t)
		owner := adoptingOwner(t)
		c := claimFor(t, owner, m, code, false)
		status, got, body := c.prepare(t, m)
		if status != http.StatusOK {
			t.Fatalf("prepare: %d %s", status, body)
		}
		refusedAndUntouched(t, m, "being founded")
		if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
			t.Fatalf("the founding did not commit after the refused restore: %d %s", status, body)
		}
	})
	t.Run("told whom to expect", func(t *testing.T) {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		if status, err := boxExpectOwner(m.srv.Client(), m.srv.URL, "provisioned-token", "EACLAIMER"); err != nil {
			t.Fatalf("expect: %d %v", status, err)
		}
		refusedAndUntouched(t, m, "only that identity may found it")
	})
}

// While a restore this machine holds is under way, it offers, expects and
// prepares no founding; once the restore is cancelled, it founds.
func TestAFoundingIsRefusedWhileARestoreIsUnderWay(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive, writer := anOwnedMachinesArchive(t)
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)

	body, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic": sealTestMnemonic, "expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer)})
	w := httptest.NewRecorder()
	m.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var sess recovery.Session
	_ = json.Unmarshal(w.Body.Bytes(), &sess)

	refused := func(what string, status int, out []byte) {
		t.Helper()
		if status != http.StatusConflict || !strings.Contains(string(out), "being restored") {
			t.Fatalf("%s during a restore was not refused: %d %s", what, status, out)
		}
	}
	status, out := post(t, m, "/api/pairing/begin", []byte("{}"))
	refused("an offer", status, out)
	status, out = post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{"claim_token": code, "owner_aid": "EACLAIMER"}))
	refused("an expectation", status, out)
	status, out = post(t, m, "/api/pairing/prepare", []byte("{}"))
	refused("a prepare", status, out)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/pairing/offer-this-computer", nil)
	req.RemoteAddr = "127.0.0.1:5050"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	m.handleOfferThisComputer(rec, req)
	refused("a code on its own screen", rec.Code, rec.Body.Bytes())
	if ex, err := m.DataStore.LiveFoundingExchange(); err == nil {
		t.Fatalf("an exchange was begun during the restore: %+v", ex)
	}

	w = httptest.NewRecorder()
	m.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/cancel", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	if rec, a := adopt(t, owner, m.srv.URL, code, ""); a.State != store.AttemptFounded {
		t.Fatalf("once the restore was cancelled the machine did not found: %d %s", rec.Code, rec.Body)
	}
}
