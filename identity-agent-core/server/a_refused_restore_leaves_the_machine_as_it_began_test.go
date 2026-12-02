package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// proofAnswers is what the fresh machine answers when asked to prove the
// identity's key at its own origin.
func (w *aCheckWorld) proofAnswers(t *testing.T) int {
	t.Helper()
	rec := httptest.NewRecorder()
	w.fresh.buildRouter().ServeHTTP(rec, httptest.NewRequest("GET",
		"/api/identity/proof?aid="+w.aid+"&origin="+w.freshSrv.URL+"&challenge=a-challenge-of-some-length", nil))
	return rec.Code
}

// approveRestore has the owner's device look at a begun restore and approve
// it, with the content key it opened, or a wrong one where wrongKey.
func (w *aCheckWorld) approveRestore(t *testing.T, code string, wrongKey bool) {
	t.Helper()
	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("the device refused the restore: %d %v", st, consent)
	}
	if !wrongKey {
		if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
			jsonOf(map[string]string{"look_id": consent["look_id"].(string)}))); st != http.StatusAccepted {
			t.Fatalf("approve: %d %v", st, out)
		}
		return
	}
	look := w.owner.takeLook(consent["look_id"].(string))
	look.contentKey = make([]byte, 32)
	body, err := w.owner.sealAndSign(look)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("a correctly signed approval was not taken: %d %v", st, out)
	}
}

// restartedFresh is the fresh machine as a restart leaves it: nothing it
// held in memory, its recovery sessions read again from disk, and what it
// does with the exchanges a restart left.
func (w *aCheckWorld) restartedFresh(t *testing.T) {
	t.Helper()
	restoreRunsOf.Delete(w.fresh)
	recoveryMu.Lock()
	w.fresh.RecoveryService = nil
	recoveryMu.Unlock()
	w.fresh.endRestoreExchangesLeftByARestart()
}

// A restore that goes live and is refused at any step leaves the fresh
// machine as it began: no identity, the root seed it held before the restore
// and not the identity's, nothing proved as the identity at any point before
// its rotation is receipted, the offer's signing key erased, the machine not
// spent, and the expectation it was told kept, so the same carrier can begin
// again. The restore runs through the real routes. Three steps fail by
// replacing that step's hook with one that refuses (the witnessed log read,
// the rotation, the receipts); one wraps the hook to move the log first; one
// fails a real database write; one sends a wrong content key.
func TestARefusedRestoreLeavesTheMachineAsItBegan(t *testing.T) {
	duplicity := &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: 1, Why: "a rival event"}}
	cases := []struct {
		name     string
		wrongKey bool
		// rig makes the step fail; guarded is called where the identity's
		// key must not be proved.
		rig  func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func())
		code string
	}{
		{name: "before the checks pass", wrongKey: true, code: "content_key_mismatch"},
		{name: "before the import", code: "duplicity",
			rig: func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func()) {
				svc.CheckWitnessedLog = func(recovery.WitnessCheck) (*recovery.BeyondBackup, string, error) {
					guarded()
					return nil, "", duplicity
				}
			}},
		{name: "part-way through the import", code: "internal",
			rig: func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func()) {
				// An index whose expression cannot be computed: the identity's
				// row fails to write, after the root seed and the key events
				// are written, as a failing disk would.
				db := w.fresh.DataStore.(*store.SQLiteStore).DB()
				if _, err := db.Exec(`CREATE INDEX a_section_fails ON identity
					(abs(length(aid) - length(aid) - 9223372036854775807 - 1))`); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "after the import, before the rotation", code: "duplicity",
			rig: func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func()) {
				svc.RotateRestored = func(string) (*recovery.RotationResult, error) {
					guarded()
					return nil, duplicity
				}
			}},
		{name: "the log moved after the approval", code: "log_not_as_approved",
			rig: func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func()) {
				// The old machine's rotation sets off a backup there, written
				// into its data directory: done before the directory goes.
				if sch := w.machine.backupService().Scheduler; sch != nil {
					t.Cleanup(func() { sch.Stop(); sch.Wait() })
				}
				adopt := svc.AdoptWitnessedLog
				svc.AdoptWitnessedLog = func(aid string) (*recovery.BeyondBackup, error) {
					guarded()
					if _, err := w.machine.rotateTheRestoredIdentity(aid); err != nil {
						t.Errorf("the old machine could not rotate: %v", err)
					}
					if held, why, err := w.machine.restoredRotationIsReceipted(aid); !held {
						t.Errorf("the old machine's rotation did not reach the witness: %s %v", why, err)
					}
					return adopt(aid)
				}
			}},
		{name: "the receipts never come", code: "witnesses_unreachable",
			rig: func(t *testing.T, w *aCheckWorld, svc *recovery.Service, guarded func()) {
				prev := restoreReceiptsWait
				restoreReceiptsWait = 300 * time.Millisecond
				t.Cleanup(func() { restoreReceiptsWait = prev })
				svc.RotationReceipted = func(string) (bool, string, error) {
					guarded()
					return false, "the witness has not receipted the rotation", nil
				}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.founded.srv.Close()
			before, err := secureenclave.LoadRootSeed(w.fresh.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusOK {
				t.Fatalf("expect: %d", code)
			}
			var proved atomic.Int32
			guarded := func() {
				if st := w.proofAnswers(t); st != http.StatusServiceUnavailable {
					proved.Store(int32(st))
				}
			}
			if c.rig != nil {
				c.rig(t, w, w.fresh.recoveryService(), guarded)
			}
			code, id := w.begun(t)
			w.approveRestore(t, code, c.wrongKey)
			if state, got := w.settledLive(t, id); state != restoreStateRefused || got != c.code {
				t.Fatalf("the restore ended %s (%s), want refused (%s)", state, got, c.code)
			}
			if st := proved.Load(); st != 0 {
				t.Fatalf("the machine answered %d, not 503, to a proof before the rotation was receipted", st)
			}
			if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
				t.Fatalf("a refused restore left %s on the machine", held.AID)
			}
			if events, _ := w.fresh.DataStore.GetEvents(w.aid); len(events) != 0 {
				t.Fatalf("a refused restore left %d events of the identity's log", len(events))
			}
			if after, err := secureenclave.LoadRootSeed(w.fresh.DataDir); err != nil || !bytes.Equal(after, before) {
				t.Fatalf("a refused restore left another root seed than the machine's own (%v)", err)
			}
			if st := w.proofAnswers(t); st != http.StatusNotFound {
				t.Fatalf("after a refused restore a proof of the identity's key answers %d, not 404", st)
			}
			if in := w.fresh.recoveryService().InProgress(); len(in) != 0 {
				t.Fatalf("a refused restore left %d recovery sessions", len(in))
			}
			if _, err := w.fresh.DataStore.LiveExchange(); err == nil {
				t.Fatal("a refused restore is still live")
			}
			if ex, err := w.fresh.DataStore.FoundingExchange(id); err != nil || len(ex.StatusKey) != 0 {
				t.Fatalf("a refused restore kept the key its offer was signed with (%v)", err)
			}
			if _, err := os.Stat(filepath.Join(w.fresh.DataDir, checkSpentMarker)); err == nil {
				t.Fatal("a refused restore spent the machine")
			}
			if db, ok := w.fresh.DataStore.(*store.SQLiteStore); ok {
				_, _ = db.DB().Exec(`DROP INDEX IF EXISTS a_section_fails`)
			}
			w.begun(t) // the expectation is as it was
		})
	}
}

// A refused restore whose put-back fails stays restoring, with its code, so
// the machine still proves nothing as the identity and takes no other
// exchange; a restart puts back what the import wrote and ends it refused.
func TestARefusedRestoreThatCannotBePutBackYetStaysRestoring(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	before, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	var exchange atomic.Value
	exchange.Store("")
	record := func() string {
		return filepath.Join(w.fresh.DataDir, "recovery_sessions",
			recovery.SessionIDFor(exchange.Load().(string))+".before", "record.json")
	}
	svc := w.fresh.recoveryService()
	svc.RotateRestored = func(string) (*recovery.RotationResult, error) {
		if err := os.Chmod(record(), 0); err != nil {
			t.Errorf("could not stand in for a failing disk: %v", err)
		}
		return nil, &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: 1, Why: "a rival event"}}
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	exchange.Store(id)
	w.approveRestore(t, code, false)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if _, c := w.status(t, id); c == "duplicity" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if state, c := w.status(t, id); state != restoreStateRestoring || c != "duplicity" {
		t.Fatalf("a restore that could not be put back answers %s (%s)", state, c)
	}
	if st := w.proofAnswers(t); st != http.StatusServiceUnavailable {
		t.Fatalf("a machine still holding a refused restore's identity answered %d to a proof", st)
	}
	req := httptest.NewRequest("POST", "/api/restore/begin", bytes.NewReader(w.archive))
	req.Header.Set(restoreClaimTokenHeader, "tok-check")
	if st, _ := callRestore(t, w.fresh.buildRouter(), req); st == http.StatusCreated {
		t.Fatal("a machine still holding a refused restore's identity began another")
	}
	if err := os.Chmod(record(), 0o600); err != nil {
		t.Fatal(err)
	}
	w.restartedFresh(t)
	if state, c := w.status(t, id); state != restoreStateRefused || c != "duplicity" {
		t.Fatalf("after a restart the restore answers %s (%s)", state, c)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("the restart did not put back what the refused restore wrote")
	}
	if after, _ := secureenclave.LoadRootSeed(w.fresh.DataDir); !bytes.Equal(after, before) {
		t.Fatal("the restart left another root seed than the machine's own")
	}
}

// A machine that stopped after its restore finished and before it marked the
// exchange live finishes going live when it starts again: it keeps the
// identity, answers as it, and the exchange ends live, not interrupted.
func TestARestartAfterARestoreFinishedGoesLive(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	var stopped atomic.Bool
	prev := aRestoreStopsBeforeItIsMarkedLive
	aRestoreStopsBeforeItIsMarkedLive = func() bool { stopped.Store(true); return true }
	t.Cleanup(func() { aRestoreStopsBeforeItIsMarkedLive = prev })
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	deadline := time.Now().Add(60 * time.Second)
	for !stopped.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !stopped.Load() {
		t.Fatal("the restore did not finish")
	}
	aRestoreStopsBeforeItIsMarkedLive = prev
	w.restartedFresh(t)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("after a restart the finished restore ended %s (%s)", state, c)
	}
	if got := w.fresh.thisIdentityAgentsIdentifier(); got != w.aid {
		t.Fatalf("the fresh machine holds %q, want %q", got, w.aid)
	}
	if st := w.proofAnswers(t); st != http.StatusOK {
		t.Fatalf("the live machine does not prove the identity's key: %d", st)
	}
	if ex, _ := w.fresh.DataStore.FoundingExchange(id); ex == nil || len(ex.StatusKey) != 32 {
		t.Fatal("a restore that went live did not keep the key its answers are signed with")
	}
}

// A machine that stopped part-way through a restore's import ends the
// exchange interrupted when it starts again, and puts back what the import
// wrote. The session as it is on disk at that moment is made by stopping the
// restore after the import and writing its session back as it stood before
// the import was recorded.
func TestARestartPartWayThroughTheImportEndsItInterrupted(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	before, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	svc := w.fresh.recoveryService()
	stopped := make(chan struct{})
	never := make(chan struct{})
	// The stopped goroutine never ends, as on a machine that stopped: the
	// test does not wait for it.
	w.patience = 0
	svc.AdoptWitnessedLog = func(string) (*recovery.BeyondBackup, error) {
		close(stopped)
		<-never // the machine stopped here
		return nil, nil
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	select {
	case <-stopped:
	case <-time.After(60 * time.Second):
		t.Fatal("the import did not finish")
	}
	dir := filepath.Join(w.fresh.DataDir, "recovery_sessions")
	entries, _ := os.ReadDir(dir)
	rewrote := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var whole map[string]any
		if err := json.Unmarshal(raw, &whole); err != nil {
			t.Fatal(err)
		}
		sess := whole["session"].(map[string]any)
		sess["state"], sess["stage"] = "activating", ""
		whole["session"] = sess
		out, _ := json.Marshal(whole)
		if err := os.WriteFile(filepath.Join(dir, e.Name()), out, 0o600); err != nil {
			t.Fatal(err)
		}
		rewrote++
	}
	if rewrote != 1 {
		t.Fatalf("%d sessions on disk, want 1", rewrote)
	}
	w.restartedFresh(t)
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != "interrupted" {
		t.Fatalf("after a restart part-way through the import the restore ended %s (%s)", state, c)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("an interrupted import left the identity on the machine")
	}
	if after, _ := secureenclave.LoadRootSeed(w.fresh.DataDir); !bytes.Equal(after, before) {
		t.Fatal("an interrupted import left another root seed than the machine's own")
	}
}

// Once a restored identity is live the owner's device records where it now
// runs and what the hardware there reported, replacing what it held for the
// lost machine; that the hardware proved itself is what sealed records.
func TestTheDeviceRecordsTheNewMachinesMeasurement(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	db := w.owner.DataStore.(*store.SQLiteStore).DB()
	if _, err := db.Exec(`UPDATE adopted_agents SET measurement = 'the lost machine', sealed = 0 WHERE aid = ?`, w.aid); err != nil {
		t.Fatal(err)
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
		jsonOf(map[string]string{"exchange_id": id}))); st != http.StatusOK {
		t.Fatalf("outcome: %d %v", st, out)
	}
	agents, _ := w.owner.DataStore.ListAdoptedAgents()
	for _, a := range agents {
		if a.AID != w.aid {
			continue
		}
		if a.Measurement == "the lost machine" || a.Measurement == "" || !a.Sealed {
			t.Fatalf("the device's record says measurement %q, sealed %v", a.Measurement, a.Sealed)
		}
		return
	}
	t.Fatal("the device holds no record of the identity")
}
