package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/recovery"
)

// An owner the organisation's log names, whose identity is real and whose
// opening is signed by its own key, but who did not approve this restore,
// opens no ceremony: the restored machine takes only the approving owner's
// opening.
func TestARestoresCeremonyIsNotOpenedByAnOwnerWhoDidNotApproveIt(t *testing.T) {
	var other aPairwiseIdentity
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) {
		a := o.aProvenPerson(t, 91, 30)
		other = o.ids[a]
		o.aPerson(deviceC, 40)
		o.bringIn(t, a, 1)
		o.bringIn(t, deviceC, 2)
	})
	id := w.aRestoreAwaitingItsOwner(t)
	fields, err := theMachinesSignedAnswer(w.whatTheDeviceApproved(t, id), "/rotation", restoreRoleRotation)
	if err != nil || fields["ceremony_id"] == "" {
		t.Fatalf("the machine does not name the ceremony: %v %v", fields, err)
	}
	text, err := restoreOpeningText(whatARestoreOpens{ExchangeID: id, Identifier: w.aid, From: fields["from"],
		Ceremony: fields["ceremony_id"], MachineKey: fields["machine_key"], MachineOffer: fields["machine_offer"],
		OwnerAID: other.aid, ExpiresAt: anOpeningsBound()})
	if err != nil {
		t.Fatal(err)
	}
	opening := &aRestoreOpening{Text: string(text), Signatures: []string{signedAt0(t, other.seed, text)}, OwnerKEL: other.kel}
	st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/exchanges/"+id+"/rotation-signature",
		strings.NewReader(jsonOf(map[string]any{"opening": opening}))))
	if st != http.StatusForbidden || out["code"] != codeNotTheApproversOpening {
		t.Fatalf("an owner who did not approve the restore opened its ceremony: %d %v", st, out)
	}
	ceremonyMu.Lock()
	c, _ := w.fresh.loadCeremony()
	ceremonyMu.Unlock()
	if c != nil && c.Restore != nil {
		t.Fatalf("a ceremony was opened on another owner's opening: %+v", c)
	}
}

// The restored machine opens the ceremony only from the establishment event
// the restore named it at. Where the organisation's log has moved since, an
// opening the approving owner signed for the newest event opens nothing.
func TestARestoresCeremonyIsNotOpenedOnceTheLogHasMoved(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	fields, err := theMachinesSignedAnswer(w.whatTheDeviceApproved(t, id), "/rotation", restoreRoleRotation)
	if err != nil || fields["ceremony_id"] == "" {
		t.Fatalf("the machine does not name the ceremony: %v %v", fields, err)
	}
	owner, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	text, err := restoreOpeningText(whatARestoreOpens{ExchangeID: id, Identifier: w.aid, From: fields["from"],
		Ceremony: fields["ceremony_id"], MachineKey: fields["machine_key"], MachineOffer: fields["machine_offer"],
		OwnerAID: owner.AID, ExpiresAt: anOpeningsBound()})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := w.owner.signIndexedAsOwnerIdentity(owner, text)
	if err != nil {
		t.Fatal(err)
	}
	opening := &aRestoreOpening{Text: string(text), Signatures: []string{sig}, OwnerKEL: w.owner.ownerRecords(owner.AID)}
	// The restore named its ceremony at an event the log has since moved past.
	held := &recovery.AwaitingOwners{Ceremony: fields["ceremony_id"], From: "EAnEventTheLogHasMovedPast00000000000000000",
		MachineKey: fields["machine_key"]}
	c, refusal, st := w.fresh.openTheRestoresCeremony(httptest.NewRequest("POST", "/", nil), id, held, opening)
	if c != nil || refusal == nil || refusal.Code != "log_not_as_approved" || st != http.StatusConflict {
		t.Fatalf("the ceremony was opened from an event the restore did not name: %+v %+v %d", c, refusal, st)
	}
}

// A restore that ends refused abandons the owners' ceremony it opened before
// anything it wrote is put back, so no owner's signature completes that
// ceremony's rotation in between.
func TestARefusedRestoreAbandonsItsCeremonyBeforeItIsPutBack(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	id, c := w.aRestoresCeremonyOpened(t)
	if c.Status != ceremonyCollecting && c.Status != ceremonySigning {
		t.Fatalf("the restore's ceremony is %s", c.Status)
	}
	was := aRefusedRestoreIsAboutToBePutBack
	t.Cleanup(func() { aRefusedRestoreIsAboutToBePutBack = was })
	var seen *OwnerCeremony
	aRefusedRestoreIsAboutToBePutBack = func() {
		ceremonyMu.Lock()
		seen, _ = w.fresh.loadCeremony()
		ceremonyMu.Unlock()
	}
	w.fresh.endTheRestore(id, nil, refusedAs("internal", "refused for the test"))
	if seen == nil || seen.ID != c.ID || seen.Status != ceremonyAbandoned {
		t.Fatalf("the refused restore's ceremony, before it was put back, is %+v, not abandoned", seen)
	}
}

// An opening counts only within the restore's own bound: the restored machine
// opens no ceremony on the approving owner's opening once it has expired, or
// on one that claims to count for longer than the restore may wait.
func TestARestoresCeremonyIsNotOpenedOnAnOpeningOutsideItsBound(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	fields, err := theMachinesSignedAnswer(w.whatTheDeviceApproved(t, id), "/rotation", restoreRoleRotation)
	if err != nil || fields["ceremony_id"] == "" {
		t.Fatalf("the machine does not name the ceremony: %v %v", fields, err)
	}
	owner, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	expiringAt := func(at time.Time) *aRestoreOpening {
		text, err := restoreOpeningText(whatARestoreOpens{ExchangeID: id, Identifier: w.aid, From: fields["from"],
			Ceremony: fields["ceremony_id"], MachineKey: fields["machine_key"], MachineOffer: fields["machine_offer"],
			OwnerAID: owner.AID, ExpiresAt: at.UTC().Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := w.owner.signIndexedAsOwnerIdentity(owner, text)
		if err != nil {
			t.Fatal(err)
		}
		return &aRestoreOpening{Text: string(text), Signatures: []string{sig}, OwnerKEL: w.owner.ownerRecords(owner.AID)}
	}
	for name, o := range map[string]*aRestoreOpening{
		"an opening that has expired":         expiringAt(time.Now().Add(-time.Minute)),
		"an opening that counts for two days": expiringAt(time.Now().Add(2 * restoreReceiptsWait.get())),
	} {
		st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/exchanges/"+id+"/rotation-signature",
			strings.NewReader(jsonOf(map[string]any{"opening": o}))))
		if st != http.StatusForbidden || out["code"] != codeNotTheApproversOpening {
			t.Errorf("%s: %d %v, want 403 %s", name, st, out, codeNotTheApproversOpening)
		}
	}
	// Within its bound, the same owner's opening opens the ceremony.
	st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/exchanges/"+id+"/rotation-signature",
		strings.NewReader(jsonOf(map[string]any{"opening": expiringAt(time.Now().Add(restoreReceiptsWait.get()))}))))
	if st != http.StatusOK {
		t.Fatalf("the approving owner's opening within its bound did not open the ceremony: %d %v", st, out)
	}
}
