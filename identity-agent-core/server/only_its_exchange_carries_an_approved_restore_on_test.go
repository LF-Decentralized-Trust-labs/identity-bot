package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// waitingForReceipts runs a restore until it waits for its rotation's
// receipts, which arrive once arrived is set.
func waitingForReceipts(t *testing.T, w *aCheckWorld) (id string, arrived *atomic.Bool) {
	t.Helper()
	prev := restoreWitnessRetry
	restoreWitnessRetry = 300 * time.Millisecond
	t.Cleanup(func() { restoreWitnessRetry = prev })
	svc := w.fresh.recoveryService()
	real := svc.RotationReceipted
	arrived = &atomic.Bool{}
	svc.RotationReceipted = func(aid string) (bool, string, error) {
		if !arrived.Load() {
			return false, "not yet", nil
		}
		return real(aid)
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	afterAPass(t, "the restore waits for its receipts", func() bool {
		_, c := w.status(t, id)
		return c == "witnesses_unreachable"
	})
	return id, arrived
}

// ownerCalls sends a request signed by the identity's owner to the fresh
// machine.
func (w *aCheckWorld) ownerCalls(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	resetSeenSignatures(t)
	w.fresh.buildRouter().ServeHTTP(rec, signedFor(t, w.aid, method, path, "{}", w.ownerSeed, time.Now()))
	return rec
}

// The restored identity's owner cannot finish, cancel or record a rotation
// for an approved restore's session through the recovery routes: only its
// exchange carries it on, so what the exchange says is what the machine
// holds. The restore then goes live as its exchange carries it.
func TestTheRecoveryRoutesDoNotCarryOnAnApprovedRestore(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	id, arrived := waitingForReceipts(t, w)
	sessionID := recovery.SessionIDFor(id)
	arrived.Store(true)
	if rec := w.ownerCalls(t, "POST", "/api/recovery/sessions/"+sessionID+"/activate"); rec.Code != http.StatusConflict {
		t.Fatalf("activating an approved restore's session answered %d %s", rec.Code, rec.Body)
	}
	if rec := w.ownerCalls(t, "POST", "/api/recovery/sessions/"+sessionID+"/cancel"); rec.Code == http.StatusOK {
		t.Fatalf("cancelling an approved restore's session answered %d %s", rec.Code, rec.Body)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if st := w.proofAnswers(t); st != http.StatusOK {
		t.Fatalf("the live machine does not prove the identity's key: %d", st)
	}
}

// The owner, as the person at the machine, abandons an approved restore
// through the recovery route while it
// waits for its receipts: what it wrote is put back, and its exchange ends
// refused "abandoned", the machine as it began.
func TestAnOwnersAbandonEndsAnApprovedRestoreAbandoned(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	seed, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	id, _ := waitingForReceipts(t, w)
	afterAPass(t, "the owner's abandon is taken", func() bool {
		st, _ := callRestore(t, w.fresh.buildRouter(), local("POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon", ""))
		return st == http.StatusOK
	})
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != recovery.AbandonedByAnOwner {
		t.Fatalf("an abandoned restore ended %s (%s)", state, c)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("an abandoned restore left the identity")
	}
	if after, _ := secureenclave.LoadRootSeed(w.fresh.DataDir); !bytes.Equal(after, seed) {
		t.Fatal("an abandoned restore left another root seed than the machine's own")
	}
}
