package server

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// Reading a restore's code, approving it, declining it and asking what became
// of it are done from the owner's own device. A machine authorised to act for
// the owner is refused each of them, with the reason, and its request changes
// nothing: the exchange stays as it was, and the owner then reads the code,
// approves and learns the outcome from their device.
func TestOnlyTheOwnersDeviceAnswersARestore(t *testing.T) {
	w := aCheckOfABackup(t)
	owner := w.owner
	seed := make([]byte, ed25519.SeedSize)
	seed[3] = 7
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	controller := iacrypto.NonTransferableAIDQB64(pub)
	if _, err := owner.controllers().Grant(ControllerGrant{ControllerAID: controller, PublicKey: iacrypto.VerkeyQB64(pub),
		Label: "laptop", Grade: GradeEnrolled}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	asController := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return callRestore(t, owner.buildRouter(), aRequestSignedBy(t, owner.thisIdentityAgentsIdentifier(), "",
			controller, method, path, body, seed, true))
	}
	refused := func(path, body string) {
		t.Helper()
		if st, out := asController("POST", path, body); st != http.StatusForbidden || out["reason"] != reasonOwnerOnly {
			t.Fatalf("%s answered a controller %d %v, want %d with the reason %q", path, st, out, http.StatusForbidden, reasonOwnerOnly)
		}
	}
	// The controller's authorisation stands and its requests are signed as they
	// should be, so what refuses it below is the owner-only list.
	if st, out := asController("GET", "/api/contacts", ""); st != http.StatusOK {
		t.Fatalf("the controller is not authorised, so this proves nothing: %d %v", st, out)
	}

	if st := w.told(t, store.ExchangeKindBackupCheck); st != http.StatusOK {
		t.Fatalf("expect: %d", st)
	}
	code, id := w.begun(t)
	refused("/api/restore/device/look", jsonOf(map[string]string{"code": code}))

	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("the owner's device was refused: %d %v", st, consent)
	}
	look := jsonOf(map[string]any{"look_id": consent["look_id"]})
	refused("/api/restore/device/approve", look)
	refused("/api/restore/device/decline", look)
	if state, c := w.status(t, id); state != restoreStateOffered {
		t.Fatalf("a refused request moved the exchange to %s (%s)", state, c)
	}

	// What the owner's device looked at is still there for the owner.
	if st, out := callRestore(t, owner.buildRouter(), local("POST", "/api/restore/device/approve", look)); st != http.StatusAccepted {
		t.Fatalf("the owner's approval was not taken: %d %v", st, out)
	}
	if state, c := w.settled(t, id); state != restoreStatePassed {
		t.Fatalf("the check ended %s (%s)", state, c)
	}
	exchange := jsonOf(map[string]string{"exchange_id": id})
	refused("/api/restore/device/outcome", exchange)
	if owner.newestArchiveSeen(w.aid) != "" {
		t.Fatal("a refused request recorded the archive's date")
	}
	if st, out := callRestore(t, owner.buildRouter(), local("POST", "/api/restore/device/outcome", exchange)); st != http.StatusOK || out["state"] != restoreStatePassed {
		t.Fatalf("the owner's device was not told the check passed: %d %v", st, out)
	}
}
