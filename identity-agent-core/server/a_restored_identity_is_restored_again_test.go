package server

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// An identity restored by approval is restored again, onto a third machine,
// from the first archive the second machine made once it was live. The third
// machine ends its own exchange live and holds no exchange of the second
// machine's; and while the second machine was restoring it took no backup.
func TestARestoredIdentityIsRestoredAgainFromItsFirstArchive(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	var mu sync.Mutex
	var first []byte
	prevArchive := aRestoredIdentityMadeItsFirstArchive
	aRestoredIdentityMadeItsFirstArchive = func(r *backup.ExportResult) {
		mu.Lock()
		first = append([]byte(nil), r.Bytes...)
		mu.Unlock()
	}
	t.Cleanup(func() { aRestoredIdentityMadeItsFirstArchive = prevArchive })
	var backupWhileRestoring error
	prevStop := aRestoreStopsBeforeItIsMarkedLive
	aRestoreStopsBeforeItIsMarkedLive = func() bool {
		_, err := w.fresh.backupService().ExportWithReason("", "", "", nil, backup.ReasonAskedFor)
		mu.Lock()
		backupWhileRestoring = err
		mu.Unlock()
		return false
	}
	t.Cleanup(func() { aRestoreStopsBeforeItIsMarkedLive = prevStop })

	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the first restore ended %s (%s)", state, c)
	}
	mu.Lock()
	refusedWhileRestoring := errors.Is(backupWhileRestoring, backup.ErrBeingFounded)
	mu.Unlock()
	if !refusedWhileRestoring {
		t.Fatalf("a backup taken while the restore was going live answered %v, not a refusal", backupWhileRestoring)
	}
	afterAPass(t, "the restored identity made its first archive", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return first != nil
	})
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
		jsonOf(map[string]string{"exchange_id": id}))); st != http.StatusOK || out["state"] != restoreStateLive {
		t.Fatalf("outcome: %d %v", st, out)
	}

	// The second machine is lost; a third is set up.
	w.freshSrv.Close()
	resetExpectedClaimForTest()
	third := aFreshMachineKeepingThePool(t)
	if _, err := secureenclave.MakeThisMachinesOwnSeed(third.DataDir); err != nil {
		t.Fatal(err)
	}
	thirdSrv := httptest.NewServer(third.buildRouter())
	t.Cleanup(thirdSrv.Close)
	(&foundingMachine{CoreServer: third, srv: thirdSrv}).knowsItsAddress(t)
	waitsForItsWork(t, third, &w.patience)
	if st, out := callRestore(t, third.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID,
			"expect": store.ExchangeKindRestoreIdentity, "identifier": w.aid, "origin": thirdSrv.URL})))); st != http.StatusOK {
		t.Fatalf("expect: %d %v", st, out)
	}
	mu.Lock()
	archive := first
	mu.Unlock()
	req := httptest.NewRequest("POST", "/api/restore/begin", bytes.NewReader(archive))
	req.Header.Set(restoreClaimTokenHeader, "tok-check")
	st, out := callRestore(t, third.buildRouter(), req)
	if st != http.StatusCreated {
		t.Fatalf("begin on the third machine: %d %v", st, out)
	}
	code2, id2 := out["code"].(string), out["offer"].(map[string]any)["exchange_id"].(string)
	w.fresh, w.freshSrv = third, thirdSrv
	w.approveRestore(t, code2, false)
	if state, c := w.settledLive(t, id2); state != restoreStateLive {
		t.Fatalf("the restore onto the third machine ended %s (%s)", state, c)
	}
	if live, err := third.DataStore.LiveExchange(); err == nil {
		t.Fatalf("the third machine holds a live exchange %s (%s)", live.ID, live.State)
	}
	if _, err := third.DataStore.FoundingExchange(id); err == nil {
		if ex, _ := third.DataStore.FoundingExchange(id); ex.State == restoreStateRestoring {
			t.Fatal("the third machine holds the second machine's exchange as restoring")
		}
	}
	if st := w.proofAnswers(t); st != http.StatusOK {
		t.Fatalf("the third machine does not prove the identity's key: %d", st)
	}
}
