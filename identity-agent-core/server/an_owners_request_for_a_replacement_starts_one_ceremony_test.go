package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An owner's request that a waiting machine replace the organisation's
// starts one ceremony, from the establishment event it names, while it has
// not expired. The waiting machine refuses a request used already, one that
// follows another place in the log, one that has expired, and one that
// claims to count for longer than a replacement may run.
func TestAnOwnersRequestForAReplacementStartsOneCeremony(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	founder := o.theFoundingOwnerClaims(t)
	if _, err := boxExpectOwner(http.DefaultClient, w.m.srv.URL, code, founder.aid); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, change func(map[string]any)) {
		t.Helper()
		status, _, body := o.sendTheReplace(t, w, offer, code, founder, change)
		if status != http.StatusConflict || !strings.Contains(body, codeNotThisReplacement) {
			t.Errorf("%s: %d %s", what, status, body)
		}
	}
	refused("a request that follows another establishment event", func(b map[string]any) {
		b["from"] = "E" + strings.Repeat("A", 43)
	})
	refused("a request that has expired", func(b map[string]any) {
		b["expires_at"] = ceremonyNow().Add(-time.Minute).UTC().Format(time.RFC3339)
	})
	refused("a request that claims to count for longer than a replacement runs", func(b map[string]any) {
		b["expires_at"] = ceremonyNow().Add(replacementRequestLifetime + time.Hour).UTC().Format(time.RFC3339)
	})

	// The request as the owner signed it starts the ceremony it names.
	ceremony := genInviteToken()
	expires := ceremonyNow().Add(time.Hour).UTC().Format(time.RFC3339)
	same := func(b map[string]any) { b["ceremony_id"], b["expires_at"] = ceremony, expires }
	status, c, body := o.sendTheReplace(t, w, offer, code, founder, same)
	if status != http.StatusOK || c == nil || c.ID != ceremony || c.Replacement == nil || c.Replacement.ExpiresAt != expires {
		t.Fatalf("the request did not start the ceremony it names: %d %s", status, body)
	}
	// That ceremony over, the same request, sent again, starts nothing.
	ceremonyMu.Lock()
	held, err := w.m.loadCeremony()
	if err == nil && held != nil {
		held.Status = ceremonyFailed
		err = w.m.saveCeremony(held)
	}
	ceremonyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	refused("the same request sent again", same)
}

// An owner's device signs for a waiting machine's key only on a request
// signed for this ceremony, from the establishment event the rotation
// follows, that has not expired: a request from an earlier ceremony, put in
// a later one, is refused, and so is one that has expired.
func TestAnOwnersDeviceSignsAReplacementOnlyOnARequestForThisCeremony(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)
	claimer := o.theFoundingOwnerClaims(t)
	status, c, body := o.askToReplace(t, w, offer, code, claimer, nil)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	founder := tokenOf(t, c, o.a.OwnerAID)
	if _, ready := w.founderAccepts(t, founder); !ready {
		t.Fatal("the only owner accepted and the ceremony is not ready")
	}
	w.m.completeCeremonyIfReady(w.ceremony(t))
	raw, _ := w.pending(t, founder)
	_, terms := w.terms(t, founder)
	asked := terms["replacement"].(map[string]any)
	given, _ := json.Marshal(asked["offer"])
	var termsOffer pairingBeginResponse
	if err := json.Unmarshal(given, &termsOffer); err != nil {
		t.Fatal(err)
	}
	device := o.theFoundersDeviceIn(t, founder, c.ID)
	askWith := func(replacement map[string]any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"invite_token": founder, "raw_b64": base64.StdEncoding.EncodeToString(raw),
			"threshold": 1, "machine_offer": termsOffer, "replacement": replacement})
		rec := httptest.NewRecorder()
		device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
		return rec.Code, rec.Body.String()
	}
	// The owner's own signature over a request that differs from this one
	// only where named.
	resigned := func(ceremony, expiresAt string) map[string]any {
		out := map[string]any{}
		for k, v := range asked {
			out[k] = v
		}
		out["expires_at"] = expiresAt
		out["owner_signature"] = claimer.sign(theReplacementText(t, replacementSigned{ExchangeID: offer.ExchangeID,
			Challenge: offer.Challenge, Organisation: o.a.MachineAID, MachineKey: offer.PublicKey,
			Ceremony: ceremony, From: c.From, ExpiresAt: expiresAt,
			BackupSealPublicKeysB64: c.Replacement.BackupSealPublicKeysB64,
			BackupSealOwnerBytesB64: c.Replacement.BackupSealOwnerBytesB64}))
		return out
	}
	soon := ceremonyNow().Add(time.Hour).UTC().Format(time.RFC3339)
	if code, out := askWith(resigned(genInviteToken(), soon)); code != http.StatusConflict ||
		!strings.Contains(out, "this ceremony") {
		t.Errorf("the device signed on a request the owner signed for another ceremony: %d %s", code, out)
	}
	if code, out := askWith(resigned(c.ID, ceremonyNow().Add(-time.Minute).UTC().Format(time.RFC3339))); code != http.StatusConflict ||
		!strings.Contains(out, "expired") {
		t.Errorf("the device signed on a request that has expired: %d %s", code, out)
	}
	// The request as given, for this ceremony: the device signs.
	if code, out := askWith(asked); code != http.StatusOK {
		t.Fatalf("the device would not sign on the owner's request for this ceremony: %d %s", code, out)
	}
}
