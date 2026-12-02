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

// refusedAndUntouched has a restore run on m and fails the test unless it was
// refused, saying says, having written nothing: the machine's root seed is
// still the one its founding derives from, no identity was written, and no
// recovery session was left.
func refusedAndUntouched(t *testing.T, m *foundingMachine, archive, writer []byte, says string) {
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

// A restore is refused, at its first call and before anything is written, on
// a machine whose founding is offered or prepared, or that was told which
// identity may claim it. Its root seed stays the one its founding derives
// from, so a prepared founding still commits.
func TestARestoreIsRefusedOnAMachineBeingFounded(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive, writer := anOwnedMachinesArchive(t)

	t.Run("offered", func(t *testing.T) {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		if _, err := boxPairingBegin(m.srv.Client(), m.srv.URL); err != nil {
			t.Fatal(err)
		}
		refusedAndUntouched(t, m, archive, writer, "being founded")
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
		refusedAndUntouched(t, m, archive, writer, "being founded")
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
		refusedAndUntouched(t, m, archive, writer, "only that identity may found it")
	})
}

// The act that replaces a machine's seed never ends a founding under way. A
// restore is refused on a machine being founded before it reaches that act
// (above), and the act holds the same line by itself: asked while a founding
// is offered, it refuses, sets nothing aside, and the founding is still the
// one under way.
func TestReplacingAMachinesSeedNeverEndsAFoundingUnderWay(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	if _, err := boxPairingBegin(m.srv.Client(), m.srv.URL); err != nil {
		t.Fatal(err)
	}
	before, err := m.DataStore.LiveFoundingExchange()
	if err != nil {
		t.Fatalf("no founding is under way: %v", err)
	}
	if err := m.setAsideWhatThisMachinesSeedMade("a-restore"); err == nil || !strings.Contains(err.Error(), "founding") {
		t.Fatalf("the seed's replacement went ahead over a founding under way: %v", err)
	}
	after, err := m.DataStore.LiveFoundingExchange()
	if err != nil || after.ID != before.ID || !bytes.Equal(after.Salt, before.Salt) {
		t.Fatalf("the founding under way is no longer there as it was (%v)", err)
	}
	if m.aRestoreSetSomethingAside() {
		t.Fatal("something was set aside")
	}
}

// The exclusion survives the Identity Agent restarting. A machine whose
// founding was offered or prepared, then restarted, still refuses a restore:
// the exchange it keeps is what the founding derives from, and a restore would
// give the machine somebody else's identity over it. A founding that was
// prepared still commits after the restart and the refused restore. A machine
// merely told whom to expect is untold by a restart (see
// TestAFoundingThatEndsLeavesTheMachineToldAsItWas), so it is the founding
// itself that carries the exclusion across one.
func TestARestoreIsRefusedOnARestartedMachineBeingFounded(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive, writer := anOwnedMachinesArchive(t)

	t.Run("offered", func(t *testing.T) {
		aMachineThatMayFound(t)
		m := aFoundingMachine(t)
		if _, err := boxPairingBegin(m.srv.Client(), m.srv.URL); err != nil {
			t.Fatal(err)
		}
		m.restart(t)
		refusedAndUntouched(t, m, archive, writer, "being founded")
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
		m.restart(t)
		refusedAndUntouched(t, m, archive, writer, "being founded")
		if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
			t.Fatalf("the founding did not commit after a restart and a refused restore: %d %s", status, body)
		}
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

// The exclusion survives a restart in the other direction too. A machine
// holding a restore in progress, then restarted, still offers, expects and
// prepares no founding: the session waits out its window on disk
// (a_session_outlives_the_wait_it_must_sit_out.go), so what excludes a
// founding excludes it after a restart as well. Once the restore is
// cancelled, the restarted machine founds.
func TestAFoundingIsRefusedOnARestartedMachineBeingRestored(t *testing.T) {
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

	m.restart(t)

	refused := func(what string, status int, out []byte) {
		t.Helper()
		if status != http.StatusConflict || !strings.Contains(string(out), "being restored") {
			t.Fatalf("%s after a restart was not refused: %d %s", what, status, out)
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

	// A restart spends the code this computer had on its screen: the offer is
	// held in memory only, and without it the machine answers as one somebody
	// else set up, which refuses a claim no witness corroborates. The person at
	// the desk shows a code again, and with one on its own screen the machine
	// founds.
	w = httptest.NewRecorder()
	m.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/cancel", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	code = m.offeredFromItsScreen(t)
	if rec, a := adopt(t, owner, m.srv.URL, code, ""); a.State != store.AttemptFounded {
		t.Fatalf("once the restore was cancelled the restarted machine did not found: %d %s", rec.Code, rec.Body)
	}
}
