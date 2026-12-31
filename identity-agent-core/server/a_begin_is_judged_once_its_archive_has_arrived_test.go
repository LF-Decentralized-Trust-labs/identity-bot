package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/store"
)

// arrivesWhile is an archive during whose arrival something else happens: act
// runs once, after its last byte and before the body ends.
type arrivesWhile struct {
	archive *bytes.Reader
	act     func()
}

func (a *arrivesWhile) Read(p []byte) (int, error) {
	n, err := a.archive.Read(p)
	if err == io.EOF && a.act != nil {
		act := a.act
		a.act = nil
		act()
	}
	return n, err
}

// A begin is judged by what the machine holds once its archive has arrived: one
// that came to hold an identity meanwhile, or answered a check, begins nothing.
func TestABeginIsJudgedByWhatTheMachineHoldsOnceItsArchiveHasArrived(t *testing.T) {
	for _, c := range []struct {
		name, kind, code string
		meanwhile        func(t *testing.T, w *aCheckWorld)
	}{
		{"it holds an identity", store.ExchangeKindRestoreIdentity, "machine_holds_an_identity", func(t *testing.T, w *aCheckWorld) {
			w.founded.srv.Close() // the old machine is lost
			code, id := w.begun(t)
			w.approveRestore(t, code, false)
			if state, why := w.settledLive(t, id); state != restoreStateLive {
				t.Fatalf("setup: the first restore ended %s (%s)", state, why)
			}
		}},
		{"it answered a check", store.ExchangeKindBackupCheck, "check_machine_spent", func(t *testing.T, w *aCheckWorld) {
			if state, why := w.approveAndSettle(t); state != restoreStatePassed {
				t.Fatalf("setup: the first check ended %s (%s)", state, why)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.told(t, c.kind)
			body := &arrivesWhile{archive: bytes.NewReader(w.archive), act: func() { c.meanwhile(t, w) }}
			req := httptest.NewRequest("POST", "/api/restore/begin", body)
			req.Header.Set(restoreClaimTokenHeader, "tok-check")
			if st, out := callRestore(t, w.fresh.buildRouter(), req); st != http.StatusConflict || out["code"] != c.code {
				t.Errorf("the begin was answered %d %v, want %s", st, out, c.code)
			}
			if body.act != nil {
				t.Fatal("setup: nothing happened while the archive arrived")
			}
			if live, err := w.fresh.DataStore.LiveExchange(); err == nil {
				t.Errorf("the machine holds the exchange %+v", live)
			}
		})
	}
}

// A check that ends just before a begin is kept leaves the machine spent, and the
// begin is refused with nothing held.
func TestABeginKeptJustAfterACheckEndedIsRefused(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	expect, _ := expectedRestore()
	if state, why := w.approveAndSettle(t); state != restoreStatePassed {
		t.Fatalf("setup: the first check ended %s (%s)", state, why)
	}
	if _, rerr := w.fresh.beginRestore(expect, w.archive); rerr == nil || rerr.Code != "check_machine_spent" {
		t.Errorf("the begin was answered %v", rerr)
	}
	if live, err := w.fresh.DataStore.LiveExchange(); err == nil {
		t.Errorf("the machine holds the exchange %+v", live)
	}
}
