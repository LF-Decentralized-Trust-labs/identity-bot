package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// stoppedAt runs a restore to the step the hook stops it at, and answers its
// exchange and where its import kept what it replaced.
func stoppedAt(t *testing.T, w *aCheckWorld, stopAtReceipts bool) (id, kept string) {
	t.Helper()
	svc := w.fresh.recoveryService()
	stopped := make(chan struct{})
	never := make(chan struct{})
	// The stopped goroutine never ends, as on a machine that stopped: the
	// test does not wait for it.
	w.patience = 0
	stop := func() {
		select {
		case <-stopped:
		default:
			close(stopped)
		}
		<-never // the machine stopped here
	}
	if stopAtReceipts {
		svc.RotationReceipted = func(string) (bool, string, error) { stop(); return false, "", nil }
	} else {
		svc.AdoptWitnessedLog = func(string) (*recovery.BeyondBackup, error) { stop(); return nil, nil }
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	select {
	case <-stopped:
	case <-time.After(60 * time.Second):
		t.Fatal("the restore did not reach the step it stops at")
	}
	return id, filepath.Join(w.fresh.DataDir, "recovery_sessions", recovery.SessionIDFor(id)+".before")
}

// putBackTheFiles does what a put-back does first, by hand: the files, the
// root seed among them.
func putBackTheFiles(t *testing.T, w *aCheckWorld, kept string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(kept, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Existed []string `json:"existed"`
		Created []string `json:"created"`
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	for _, rel := range record.Existed {
		body, err := os.ReadFile(filepath.Join(kept, "files", rel))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.fresh.DataDir, rel), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range record.Created {
		_ = os.Remove(filepath.Join(w.fresh.DataDir, rel))
	}
}

// afterTheRestart restarts the fresh machine and waits for the exchange to
// settle, then checks it is refused and the machine is as it began.
func (w *aCheckWorld) afterTheRestart(t *testing.T, id string, seed []byte) string {
	t.Helper()
	w.restartedFresh(t)
	state, code := w.settledLive(t, id)
	if state != restoreStateRefused {
		t.Fatalf("after the restart the restore ended %s (%s), not refused", state, code)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("after the restart the machine holds the identity")
	}
	if after, _ := secureenclave.LoadRootSeed(w.fresh.DataDir); !bytes.Equal(after, seed) {
		t.Fatal("after the restart the machine holds another root seed than its own")
	}
	if st := w.proofAnswers(t); st != http.StatusNotFound {
		t.Fatalf("after the restart a proof of the identity's key answers %d", st)
	}
	return code
}

// A machine that stopped after putting back a refused restore's files and
// before its database starts again refused, not live with its own seed.
func TestAStopBetweenTheFilesAndTheDatabaseIsNotLive(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	seed, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	id, kept := stoppedAt(t, w, false)
	putBackTheFiles(t, w, kept)
	w.afterTheRestart(t, id, seed)
}

// A machine that stopped after a refused restore's put-back finished and
// before its session was forgotten starts again refused, not live with no
// identity.
func TestAStopAfterThePutBackBeforeTheSessionIsForgottenIsNotLive(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	seed, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	id, kept := stoppedAt(t, w, true)
	putBackTheFiles(t, w, kept)
	if err := w.fresh.DataStore.(*store.SQLiteStore).PutBack(filepath.Join(kept, "identity.db")); err != nil {
		t.Fatal(err)
	}
	if e, ok := w.fresh.KeriDriver.(interface{ Forget(aid string) }); ok {
		e.Forget(w.aid) // a restart holds nothing in memory
	}
	w.afterTheRestart(t, id, seed)
}

// A refused restore whose database could not be put back leaves the store as
// it was, in one transaction: the exchange stays restoring with its code and
// the machine proves nothing as the identity. When the machine starts again
// the put-back is finished and the exchange ends refused with that code.
func TestAPutBackOfTheDatabaseThatFailsIsFinishedAtStart(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	seed, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	kept := func(id string) string {
		return filepath.Join(w.fresh.DataDir, "recovery_sessions", recovery.SessionIDFor(id)+".before", "identity.db")
	}
	var exchange atomic.Value
	w.fresh.recoveryService().RotateRestored = func(_ string, _ recovery.RotateWith) (*recovery.RotationResult, error) {
		if err := os.Chmod(kept(exchange.Load().(string)), 0); err != nil {
			t.Errorf("could not stand in for a failing disk: %v", err)
		}
		return nil, &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: 1, Why: "a rival event"}}
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	exchange.Store(id)
	w.approveRestore(t, code, false)
	afterAPass(t, "the put-back failed", func() bool {
		state, c := w.status(t, id)
		return state == restoreStateRestoring && c == "duplicity"
	})
	if st := w.proofAnswers(t); st != http.StatusServiceUnavailable {
		t.Fatalf("a machine part-way through a put-back answered %d to a proof", st)
	}
	// It is tried again here with nobody asking, so whoever asked waits.
	for _, path := range []string{"/api/identity", "/api/contacts"} {
		rec := httptest.NewRecorder()
		w.fresh.buildRouter().ServeHTTP(rec, local(http.MethodGet, path, ""))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("a machine part-way through a put-back answered %s with %d %s", path, rec.Code, rec.Body)
		}
	}
	if err := os.Chmod(kept(id), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := w.afterTheRestart(t, id, seed); got != "duplicity" {
		t.Fatalf("the put-back finished at start ended with %q, not the code it was refused with", got)
	}
}
