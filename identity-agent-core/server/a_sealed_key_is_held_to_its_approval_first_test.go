package server

import (
	"encoding/base64"
	"net/http"
	"testing"

	"identity-agent-core/store"
)

// The sealed key is held to the approval that names it before anything moves:
// another one is refused, the exchange stays offered and the machine unspent,
// and the approval as it was signed is then taken.
func TestAnotherSealedKeyThanTheApprovalNamesMovesNothing(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	id, body := w.lookedAndSigned(t)
	signed := body.Approvals[0].SealedKeyB64
	other, err := base64.StdEncoding.DecodeString(signed)
	if err != nil {
		t.Fatal(err)
	}
	other[len(other)-1] ^= 1
	for name, sealed := range map[string]string{
		"one byte differs": base64.StdEncoding.EncodeToString(other),
		"none":             "",
		"unreadable":       "not base64",
	} {
		body.Approvals[0].SealedKeyB64 = sealed
		if st, out := w.approve(t, body); st != http.StatusUnprocessableEntity || out["code"] != "sealed_key_mismatch" {
			t.Fatalf("%s: answered %d %v", name, st, out)
		}
		if state, code := w.status(t, id); state != restoreStateOffered {
			t.Fatalf("%s: the exchange is %s (%s)", name, state, code)
		}
		if w.fresh.aCheckIsSpent() {
			t.Fatalf("%s: the machine is spent", name)
		}
	}
	body.Approvals[0].SealedKeyB64 = signed
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("the approval as signed: %d %v", st, out)
	}
	if state, code := w.settled(t, id); state != restoreStatePassed {
		t.Fatalf("the check ended %s (%s)", state, code)
	}
}
