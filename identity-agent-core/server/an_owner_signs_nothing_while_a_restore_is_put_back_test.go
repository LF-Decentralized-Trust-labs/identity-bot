package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/recovery"
)

// While a restore is put back its owner's signature is refused and records
// nothing: the machine ends as it began and no witness holds the rotation.
func TestAnOwnersSignatureIsRefusedWhileTheRestoreIsPutBack(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	approved := w.whatTheDeviceApproved(t, id)
	witnessed := len(w.wit.holds(t, w.aid))
	svc := w.fresh.recoveryService()
	real := svc.HoldTheLists
	asked, signed, recorded := false, error(nil), 0
	svc.HoldTheLists = func() func() {
		if !asked {
			asked = true
			signed = w.owner.signTheRestoresRotation(approved, false)
			events, _ := w.fresh.DataStore.GetEvents(w.aid)
			for _, ev := range events {
				if ev.EventType == "rot" {
					recorded++
				}
			}
		}
		return real()
	}
	before, _ := w.fresh.DataStore.GetEvents(w.aid)
	for _, ev := range before {
		if ev.EventType == "rot" {
			recorded--
		}
	}
	if rec := abandonsOnceItWaits(t, w.fresh, recovery.SessionIDFor(id)); rec.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", rec.Code, rec.Body)
	}
	if !asked {
		t.Fatal("the owner's device was not asked while the restore was put back")
	}
	isRefusedAsBeingPutBack(t, signed)
	if recorded != 0 {
		t.Fatalf("%d rotations recorded while the restore was put back", recorded)
	}
	if now := len(w.wit.holds(t, w.aid)); now != witnessed {
		t.Fatalf("a witness holds %d events, and held %d", now, witnessed)
	}
	theStoreIsEmpty(t, w.fresh)
}

func isRefusedAsBeingPutBack(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "409") || !strings.Contains(err.Error(), "being put back") {
		t.Fatalf("the signature was answered %v, want 409 and that the restore is being put back", err)
	}
}

// A put-back that stopped part way takes no signature either, with no step of
// the restore running, and nothing of the identity stays in memory. The start that finishes it leaves no salt of the key the
// restore named for this machine, as an abandon that finishes at once.
func TestAnOwnersSignatureIsRefusedAfterAPutBackStopped(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	approved := w.whatTheDeviceApproved(t, id)
	salt := filepath.Join(w.fresh.DataDir, restoredKeySaltFile)
	if _, err := os.Stat(salt); err != nil {
		t.Fatalf("no salt is held, so this proves nothing: %v", err)
	}
	held := func() bool {
		_, held, err := w.fresh.KeriDriver.(interface {
			NameHolding(aid string) (string, bool, error)
		}).NameHolding(w.aid)
		return held || err != nil
	}
	if !held() {
		t.Fatal("the engine does not hold the restored identity, so this proves nothing")
	}
	inTheDatabase(t, w.fresh, `CREATE TRIGGER stops BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
	if rec := abandonsOnceItWaits(t, w.fresh, recovery.SessionIDFor(id)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("the put-back did not stop: %d %s", rec.Code, rec.Body)
	}
	if held() {
		t.Fatal("the engine still serves and signs for the identity that is being put back")
	}
	asked := time.Now()
	isRefusedAsBeingPutBack(t, w.owner.signTheRestoresRotation(approved, false))
	if took := time.Since(asked); took > 10*time.Second {
		t.Fatalf("refused only after %s, as a restore that is moved now", took)
	}
	inTheDatabase(t, w.fresh, `DROP TRIGGER stops`)
	w.fresh.finishPuttingBack()
	theStoreIsEmpty(t, w.fresh)
	if _, err := os.Stat(salt); !os.IsNotExist(err) {
		t.Fatalf("the salt is left: %v", err)
	}
}

// An owner who signs as the wait for them ends is not told yes for a restore
// that is then put back: it goes live.
func TestARestoreItsOwnerSignedAsTheWaitEndedGoesLive(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	approved := w.whatTheDeviceApproved(t, id)
	signed := errors.New("not asked")
	setFor(t, aRefusedRestoreIsAboutToBePutBack, func() { signed = w.owner.signTheRestoresRotation(approved, false) })
	w.fresh.endTheRestore(id, nil, refusedAs(codeOwnerDidNotSign, "the wait ended"))
	if signed != nil {
		t.Fatal(signed)
	}
	if state, code := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, code)
	}
}

// While an owner's signature is being recorded the restore is not abandoned;
// once it is recorded, the rotation is made and the restore goes live.
func TestARestoreIsNotPutBackWhileItsOwnersSignatureIsRecorded(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	svc := w.fresh.recoveryService()
	code, err := 0, error(nil)
	err = svc.RecordTheOwnersSignature(recovery.SessionIDFor(id), func(recovery.AwaitingOwners) error {
		code = abandons(t, w.fresh, recovery.SessionIDFor(id), local).Code
		return nil
	})
	if err != nil || code != http.StatusConflict {
		t.Fatalf("abandoned while its owner's signature was recorded: %d (%v)", code, err)
	}
	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatal(err)
	}
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
}
