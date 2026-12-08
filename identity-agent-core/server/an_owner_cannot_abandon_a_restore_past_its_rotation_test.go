package server

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// An owner's abandon of a restore by one owner's approval is refused once the
// restore's recovery rotation is published: the witness holds a key only the
// salt of this machine's new key makes, so a put-back would leave the
// organisation with no machine and an archive that no longer restores. The
// salt is kept, and the restore goes live once its receipts come.
func TestAnOwnerCannotAbandonARestoreOnceItsRotationIsPublished(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	prev := restoreReceiptsWait
	restoreReceiptsWait = 20 * time.Second
	t.Cleanup(func() { restoreReceiptsWait = prev })
	svc := w.fresh.recoveryService()
	real := svc.RotationReceipted
	var receipted atomic.Bool
	svc.RotationReceipted = func(aid string) (bool, string, error) {
		held, why, err := real(aid) // the rotation reaches the witness
		if receipted.Load() {
			return held, why, err
		}
		return false, "not yet", nil
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	deadline := time.Now().Add(15 * time.Second)
	for len(w.wit.holds(t, w.aid)) < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(w.wit.holds(t, w.aid)); n < 2 {
		t.Fatalf("the restore's rotation never reached the witness (it holds %d events)", n)
	}

	rec := abandonsOnceItWaits(t, w.fresh, recovery.SessionIDFor(id))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "rotation") {
		t.Fatalf("an owner abandoned a restore whose rotation the witness holds: %d %s", rec.Code, rec.Body)
	}
	if _, err := svc.GetSession(recovery.SessionIDFor(id)); err != nil {
		t.Fatalf("the refused abandon put the restore back: %v", err)
	}
	if _, ok := listing(w.fresh.DataDir)[restoredKeySaltFile]; !ok {
		t.Fatal("the refused abandon forgot the salt of the key the published rotation names")
	}

	receipted.Store(true)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore whose abandon was refused ended %s (%s), not live", state, c)
	}
}

// An abandon the restore refuses leaves the owners' ceremony the restore
// opened as it was: still open, so its owners can finish it.
func TestARefusedAbandonLeavesTheRestoresCeremonyAsItWas(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	id, c := w.aRestoresCeremonyOpened(t)
	session := recovery.SessionIDFor(id)
	svc := w.fresh.recoveryService()

	// The restore being carried on now, which refuses an abandon.
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	real := svc.AdoptWitnessedLog
	svc.AdoptWitnessedLog = func(aid string) (*recovery.BeyondBackup, error) {
		once.Do(func() { close(entered) })
		<-release
		return real(aid)
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	resumed := make(chan struct{})
	go func() { defer close(resumed); _, _ = svc.Resume(session) }()
	select {
	case <-entered:
	case <-time.After(15 * time.Second):
		t.Fatal("the restore was never carried on")
	}

	if rec := abandons(t, w.fresh, session, local); rec.Code != http.StatusConflict {
		t.Fatalf("an abandon of a restore being carried on was not refused: %d %s", rec.Code, rec.Body)
	}
	ceremonyMu.Lock()
	held, err := w.fresh.loadCeremony()
	ceremonyMu.Unlock()
	if err != nil || held == nil || held.ID != c.ID {
		t.Fatalf("the restore's ceremony is gone after a refused abandon: %v", err)
	}
	if held.Status != c.Status {
		t.Fatalf("a refused abandon left the restore's ceremony %s, want %s as it was", held.Status, c.Status)
	}

	// Asked again once it waits, the abandon is made, and the ceremony with it.
	close(release)
	<-resumed
	if rec := abandonsOnceItWaits(t, w.fresh, session); rec.Code != http.StatusOK {
		t.Fatalf("the restore was not abandoned once it waited: %d %s", rec.Code, rec.Body)
	}
	ceremonyMu.Lock()
	held, _ = w.fresh.loadCeremony()
	ceremonyMu.Unlock()
	if held != nil && held.Status != ceremonyAbandoned {
		t.Fatalf("the abandoned restore's ceremony is %s, not abandoned", held.Status)
	}
}
