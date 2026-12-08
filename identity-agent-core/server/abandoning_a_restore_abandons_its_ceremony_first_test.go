package server

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/recovery"

	keri "github.com/grapeid/keri-go"
)

// Abandoning a restore abandons the owners' ceremony it opened first, under
// the ceremony's lock, before anything of the restore is put back, so the
// last owner's signature cannot complete the rotation of a restore that is
// being put back. Where the rotation is already made, the abandon is refused
// and the restore goes live.
func TestAbandoningARestoreAbandonsItsCeremonyFirst(t *testing.T) {
	w, org := aTwoOfThreeBackup(t)
	id, c := w.aRestoresCeremonyOpened(t)
	session := recovery.SessionIDFor(id)
	before := len(w.wit.holds(t, w.aid))
	f := org.onTheRestoredMachine(w.fresh)
	founder, them := tokenOf(t, c, w.ownerAID), tokenOf(t, c, deviceC)
	f.founderAccepts(t, founder)
	if _, ready := f.personAccepts(t, deviceC, them); !ready {
		t.Fatal("two owners accepted and the restore's ceremony is not ready")
	}
	f.m.completeCeremonyIfReady(f.ceremony(t))
	if code, out := f.personSigns(t, deviceC, them, 2); code != http.StatusAccepted {
		t.Fatalf("deviceC's signature: %d %v", code, out)
	}
	setStatus := func(status string) {
		t.Helper()
		ceremonyMu.Lock()
		defer ceremonyMu.Unlock()
		held, err := w.fresh.loadCeremony()
		if err != nil || held == nil {
			t.Fatalf("no ceremony: %v", err)
		}
		held.Status = status
		if err := w.fresh.saveCeremony(held); err != nil {
			t.Fatal(err)
		}
	}

	// The rotation made: the restore is not abandoned.
	setStatus(ceremonyApplied)
	if rec := abandonsOnceItWaits(t, w.fresh, session); rec.Code != http.StatusConflict {
		t.Fatalf("a restore whose rotation is made was abandoned: %d %s", rec.Code, rec.Body)
	}
	if _, err := w.fresh.recoveryService().GetSession(session); err != nil {
		t.Fatalf("the refused abandon put the restore back: %v", err)
	}

	// The last owner's signature still to come: the abandon takes the
	// ceremony with it first, and that signature then makes nothing.
	setStatus(ceremonySigning)
	key, pub, _, _ := f.theFoundersKeys(t, f.founderNext)
	raw, ev := f.pending(t, founder)
	at := slices.Index(ev.Keys, pub)
	if at < 0 {
		t.Fatalf("the rotation does not list the founding owner's key")
	}
	if rec := abandonsOnceItWaits(t, w.fresh, session); rec.Code != http.StatusOK {
		t.Fatalf("the restore was not abandoned: %d %s", rec.Code, rec.Body)
	}
	// The abandon puts the machine back as it was before the restore, so the
	// ceremony is gone, or at most held abandoned.
	if held, _ := w.fresh.loadCeremony(); held != nil && held.Status != ceremonyAbandoned {
		t.Fatalf("the restore's ceremony is %+v, not abandoned", held)
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), keri.SignaturePlace{Index: at})
	if err != nil {
		t.Fatal(err)
	}
	signed := httptest.NewRecorder()
	f.r.ServeHTTP(signed, httptest.NewRequest(http.MethodPost, "/api/signer/invites/"+founder+"/ceremony-signature",
		strings.NewReader(string(mustJSON(t, map[string]any{"d": ev.SAID, "sigs": []string{sig}})))))
	if code, out := signed.Code, signed.Body.String(); code == http.StatusCreated {
		t.Fatalf("the last owner's signature made the rotation of an abandoned restore: %v", out)
	}
	if held := w.wit.holds(t, w.aid); len(held) != before {
		t.Fatalf("the witness holds %d events, want the %d it held before the restore", len(held), before)
	}
}
