package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"
)

// An owner's device asked, through its own route, to sign the rotation of a
// restore the owners' ceremony makes signs for the restored machine's new key
// only as the approving owner's opening names it: with the opening the terms
// gave, it signs; with none, it does not take the key on the machine's word;
// with an opening signed by a key that is not the approving owner's, or one
// the owner signed for another ceremony, it refuses as not the approver's
// opening, nor on the approving owner's own opening once the restore's bound
// has passed.
func TestAnOwnersDeviceSignsARestoresRotationOnlyAsTheOpeningNamesIt(t *testing.T) {
	w, org := aTwoOfThreeBackup(t)
	_, c := w.aRestoresCeremonyOpened(t)
	f := org.onTheRestoredMachine(w.fresh)
	founder, them := tokenOf(t, c, w.ownerAID), tokenOf(t, c, deviceC)
	f.founderAccepts(t, founder)
	if _, ready := f.personAccepts(t, deviceC, them); !ready {
		t.Fatal("two owners of a two-of-three organisation accepted and the restore's ceremony is not ready")
	}
	f.m.completeCeremonyIfReady(f.ceremony(t))
	if code, out := f.personSigns(t, deviceC, them, 2); code != http.StatusAccepted {
		t.Fatalf("deviceC's signature: %d %v", code, out)
	}
	raw, _ := f.pending(t, founder)
	_, terms := f.terms(t, founder)
	given, _ := json.Marshal(terms["restore_opening"])
	var opening aRestoreOpening
	if err := json.Unmarshal(given, &opening); err != nil || opening.Text == "" {
		t.Fatalf("the terms do not carry the approving owner's opening: %s", given)
	}
	opened, err := readRestoreOpening(opening.Text)
	if err != nil {
		t.Fatal(err)
	}

	// deviceC, the other owner named now who takes part, binds the key it
	// reveals and the pair the rotation lists for it, as its own device does.
	var cPair []string
	for _, o := range terms["owners"].([]any) {
		if o := o.(map[string]any); o["aid"] == deviceC {
			for _, d := range o["next"].([]any) {
				cPair = append(cPair, d.(string))
			}
		}
	}
	revealed := []aRevealingOwner{aRevealingOwnersStatement(t, deviceC, f.people[deviceC][f.next[deviceC]], cPair,
		f.thePlaceTheCeremonyStartsFrom(t))}

	device := f.theFoundersDevice(t, founder)
	ask := func(o any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"invite_token": founder, "raw_b64": base64.StdEncoding.EncodeToString(raw),
			"threshold": terms["threshold"], "removed": terms["removed"], "revealed": revealed,
			"machine_offer": terms["machine_offer"], "restore_opening": o})
		rec := httptest.NewRecorder()
		device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
		return rec
	}
	refusedAs := func(what string, o any, code string) {
		t.Helper()
		if rec := ask(o); rec.Code != http.StatusConflict || rec.Header().Get("Refusal-Code") != code {
			t.Errorf("%s was answered %d %s %s", what, rec.Code, rec.Header().Get("Refusal-Code"), rec.Body)
		}
	}

	// No opening: the new key is nobody's proposal as far as the device can
	// tell.
	refusedAs("a restore's rotation with no opening", nil, codeMachineKeyNotProposed)

	// The same opening, signed by a key that is not the approving owner's.
	_, other, _ := ed25519.GenerateKey(nil)
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(other, []byte(opening.Text)), keri.SignaturePlace{Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := opening
	wrongKey.Signatures = []string{sig}
	refusedAs("an opening signed by another key", wrongKey, codeNotTheApproversOpening)

	// An opening the approving owner signed, for another ceremony.
	owner, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	opened.Ceremony = "another ceremony"
	text, err := restoreOpeningText(opened)
	if err != nil {
		t.Fatal(err)
	}
	ownersSig, err := w.owner.signIndexedAsOwnerIdentity(owner, text)
	if err != nil {
		t.Fatal(err)
	}
	refusedAs("the approving owner's opening of another ceremony", aRestoreOpening{Text: string(text),
		Signatures: []string{ownersSig}, OwnerKEL: opening.OwnerKEL}, codeNotTheApproversOpening)

	// The opening the terms gave, once the restore's bound has passed: it
	// counts no longer.
	was := ceremonyClock.get()
	hookFor(t, ceremonyClock, func() time.Time { return was().Add(restoreReceiptsWait.get() + time.Minute) })
	refusedAs("the approving owner's opening, expired", opening, codeNotTheApproversOpening)
	ceremonyClock.set(was)

	// The opening the terms gave: signed.
	if rec := ask(opening); rec.Code != http.StatusOK {
		t.Fatalf("the device did not sign the restore's rotation its owner opened: %d %s", rec.Code, rec.Body)
	}
}
