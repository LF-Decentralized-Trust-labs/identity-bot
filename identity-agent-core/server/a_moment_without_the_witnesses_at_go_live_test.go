package server

import (
	"bytes"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A finished restore whose witnesses cannot be reached for a moment when it
// checks what live would announce waits for them and goes live once they
// answer: in process, across a restart, and on a machine an earlier version
// had already held restoring for it.
func TestAMomentWithoutTheWitnessesAtGoLiveDoesNotHoldItForGood(t *testing.T) {
	for _, mode := range []string{"in process", "at a restart", "already held"} {
		t.Run(mode, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.founded.srv.Close()
			var reached atomic.Bool
			prev := aRestoreStopsBeforeItIsMarkedLive
			aRestoreStopsBeforeItIsMarkedLive = func() bool {
				w.wit.goesDown()
				reached.Store(true)
				return mode != "in process"
			}
			t.Cleanup(func() { aRestoreStopsBeforeItIsMarkedLive = prev })
			w.told(t, store.ExchangeKindRestoreIdentity)
			code, id := w.begun(t)
			w.approveRestore(t, code, false)
			afterAPass(t, "the restore finished", reached.Load)
			aRestoreStopsBeforeItIsMarkedLive = prev
			switch mode {
			case "in process":
				afterAPass(t, "the restore waits for its witnesses", func() bool {
					state, c := w.status(t, id)
					return state == restoreStateRestoring && c == "witnesses_unreachable"
				})
			case "at a restart":
				w.restartedFresh(t)
				time.Sleep(time.Second) // the restart's check meets no witness
			case "already held":
				if err := w.fresh.DataStore.RefuseRestoreStillPuttingBack(id, "internal"); err != nil {
					t.Fatal(err)
				}
				w.restartedFresh(t)
			}
			if st := w.proofAnswers(t); st != http.StatusServiceUnavailable {
				t.Fatalf("a proof before the witnesses answered: %d", st)
			}
			w.wit.down.Store(false) // the witnesses answer again
			if mode != "in process" {
				w.restartedFresh(t)
			}
			if state, c := w.settledLive(t, id); state != restoreStateLive {
				t.Fatalf("a restored, rotated, receipted identity ended %s (%s)", state, c)
			}
			if st := w.proofAnswers(t); st != http.StatusOK {
				t.Fatalf("the live machine answered %d to a proof", st)
			}
		})
	}
}

// The owner abandons an approved restore by signature, not as a person at
// the machine (a rented machine has none), while it waits for the owner's
// signature on its recovery rotation: what it wrote is put back, and its
// exchange ends refused "abandoned", the machine as it began. Once that
// rotation is made, while it waits for its receipts, the same abandon is
// refused and the restore goes on.
func TestAnOwnerAbandonsAnApprovedRestoreBySignature(t *testing.T) {
	waiting := aCheckOfABackup(t)
	waiting.founded.srv.Close()
	id, _ := waitingForReceipts(t, waiting)
	if rec := waiting.ownerCalls(t, "POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon"); rec.Code != http.StatusConflict {
		t.Fatalf("an owner-signed abandon of a restore whose rotation is made answered %d %s", rec.Code, rec.Body)
	}

	w := aCheckOfABackup(t)
	seed, _ := secureenclave.LoadRootSeed(w.fresh.DataDir)
	id = w.aRestoreAwaitingItsOwner(t)
	rec := w.ownerCalls(t, "POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon")
	for i := 0; i < 200 && rec.Code == http.StatusConflict && strings.Contains(rec.Body.String(), "being activated"); i++ {
		time.Sleep(50 * time.Millisecond)
		rec = w.ownerCalls(t, "POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("an owner-signed abandon answered %d %s", rec.Code, rec.Body)
	}
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != recovery.AbandonedByAnOwner {
		t.Fatalf("the abandoned restore ended %s (%s)", state, c)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("an abandoned restore left the identity")
	}
	if after, _ := secureenclave.LoadRootSeed(w.fresh.DataDir); !bytes.Equal(after, seed) {
		t.Fatal("an abandoned restore left another root seed than the machine's own")
	}
}
