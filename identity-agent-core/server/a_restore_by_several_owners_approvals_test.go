package server

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	keri "github.com/grapeid/keri-go"
)

// aTwoOfThreeBackup is a check world whose archive was made of an
// organisation of three owners, any two of whom act: the founding owner,
// deviceA and deviceC. It answers the organisation as its owners' keys
// stood, to take part in the restore's ceremony.
func aTwoOfThreeBackup(t *testing.T) (*aCheckWorld, *anOrganisation) {
	t.Helper()
	var org *anOrganisation
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) {
		o.aPerson(deviceA, 30)
		o.aPerson(deviceC, 40)
		o.bringIn(t, deviceA, 1)
		o.bringIn(t, deviceC, 2)
		org = o
	})
	return w, org
}

// onTheRestoredMachine is o's owners as they take part in a ceremony on the
// restored machine fresh, through its ceremony routes.
func (o *anOrganisation) onTheRestoredMachine(fresh *CoreServer) *anOrganisation {
	r := chi.NewRouter()
	r.Get("/api/signer/invites/{token}/ceremony-event", fresh.handleCeremonyEvent)
	r.Post("/api/signer/invites/{token}/ceremony-signature", fresh.handleCeremonySignature)
	r.Get("/api/signer/invites/{token}/ceremony-terms", fresh.handleCeremonyTerms)
	on := *o
	on.m, on.r = &foundingMachine{CoreServer: fresh}, r
	return &on
}

// aRestoresCeremonyOpened approves the restore as the founding owner, who
// does not meet the threshold alone, and has the founding owner's device open
// the owners' ceremony the machine names. It answers the restore and the
// ceremony.
func (w *aCheckWorld) aRestoresCeremonyOpened(t *testing.T) (string, *OwnerCeremony) {
	t.Helper()
	id := w.aRestoreAwaitingItsOwner(t)
	c, err := w.owner.takePartInTheRestoresRotation(w.whatTheDeviceApproved(t, id), false)
	if err != nil || c == nil {
		t.Fatalf("the founding owner's device did not open the restore's ceremony: %v", err)
	}
	return id, c
}

// An organisation of three owners, any two of whom act, is restored by two
// owners' approvals: the founding owner approves the restore, and at the
// rotation step opens the owners' ceremony the restored machine names, with
// its new key attested; the founding owner and deviceC accept and sign it
// through the ceremony routes, deviceA is carried, and the machine signs
// last. The restore then goes live, with the new machine key the opening
// named and the three owners the log named.
func TestATwoOfThreeOrganisationIsRestoredByTwoOwnersApprovals(t *testing.T) {
	w, org := aTwoOfThreeBackup(t)
	id, c := w.aRestoresCeremonyOpened(t)
	if !c.NewMachineKey || c.Restore == nil || c.Restore.ExchangeID != id || len(c.Invited) != 3 {
		t.Fatalf("the ceremony opened is not the restore's, inviting every owner: %+v", c)
	}
	opened, err := readRestoreOpening(c.Restore.Opening.Text)
	if err != nil || opened.Ceremony != c.ID || opened.OwnerAID != w.ownerAID {
		t.Fatalf("the ceremony does not hold the founding owner's opening of it: %+v %v", opened, err)
	}
	// Opening it again answers the same ceremony.
	if again, err := w.owner.takePartInTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil || again.ID != c.ID {
		t.Fatalf("a second opening did not answer the same ceremony: %v", err)
	}

	f := org.onTheRestoredMachine(w.fresh)
	founder, them := tokenOf(t, c, w.ownerAID), tokenOf(t, c, deviceC)
	f.founderAccepts(t, founder)
	if _, ready := f.personAccepts(t, deviceC, them); !ready {
		t.Fatal("two owners of a two-of-three organisation accepted and the restore's ceremony is not ready")
	}
	f.m.completeCeremonyIfReady(f.ceremony(t))
	_, ev := f.pending(t, founder)
	if ev.Keys[0] != opened.MachineKey {
		t.Fatalf("the rotation names the machine key %s, and the opening named %s", ev.Keys[0], opened.MachineKey)
	}
	if code, out := f.personSigns(t, deviceC, them, 2); code != http.StatusAccepted {
		t.Fatalf("deviceC's signature: %d %v", code, out)
	}
	if code, out := f.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature, the last, did not make the rotation: %d %v", code, out)
	}
	if state, code := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, code)
	}
	kel, err := w.fresh.KeriDriver.GetKel(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel.KEL)
	if !ok || len(owners) != 3 || owners[0].AID != w.ownerAID || owners[1].AID != deviceA || owners[2].AID != deviceC {
		t.Fatalf("after the restore the log names %+v", owners)
	}
	_, _, newest, err := theLogOf(ownLogForVerificationOf(t, w.fresh, w.aid))
	if err != nil || newest.Keys[0] != opened.MachineKey {
		t.Fatalf("the key in force is not the one the opening named: %v", err)
	}
	theOldMachineCannotMake(t, w.machine, newest.Keys[0])
	theRestoredMachineSignsWith(t, w.fresh, newest.Keys[0])
}

// The restored machine opens the ceremony only on the approving owner's
// opening of exactly what it holds. An opening signed by an identity the
// organisation's log does not name, or naming the approving owner and signed
// by another key, or naming another machine key, opens nothing.
func TestARestoresCeremonyIsOpenedOnlyByTheApprovingOwner(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	fields, err := theMachinesSignedAnswer(w.whatTheDeviceApproved(t, id), "/rotation", restoreRoleRotation)
	if err != nil || fields["ceremony_id"] == "" || fields["machine_key"] == "" {
		t.Fatalf("the machine does not name the ceremony and its new key: %v %v", fields, err)
	}
	what := whatARestoreOpens{ExchangeID: id, Identifier: w.aid, From: fields["from"], Ceremony: fields["ceremony_id"],
		MachineKey: fields["machine_key"], MachineOffer: fields["machine_offer"], ExpiresAt: anOpeningsBound()}
	signedBy := func(x aPairwiseIdentity, o whatARestoreOpens) *aRestoreOpening {
		o.OwnerAID = x.aid
		text, err := restoreOpeningText(o)
		if err != nil {
			t.Fatal(err)
		}
		return &aRestoreOpening{Text: string(text), Signatures: []string{signedAt0(t, x.seed, text)}, OwnerKEL: x.kel}
	}
	sends := func(o *aRestoreOpening) (int, map[string]any) {
		return callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/exchanges/"+id+"/rotation-signature",
			strings.NewReader(jsonOf(map[string]any{"opening": o}))))
	}
	somebody := aPairwiseIdentityFrom(t, 77)
	forged := what
	forged.OwnerAID = w.ownerAID
	forgedText, err := restoreOpeningText(forged)
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]*aRestoreOpening{
		"an identity the log does not name": signedBy(somebody, what),
		"no opening at all":                 nil,
		"the approving owner's opening signed by another key": {Text: string(forgedText),
			Signatures: []string{signedAt0(t, somebody.seed, forgedText)}, OwnerKEL: w.owner.ownerRecords(w.ownerAID)},
	} {
		if st, out := sends(o); st != http.StatusForbidden || out["code"] != codeNotTheApproversOpening {
			t.Errorf("%s: %d %v, want 403 %s", name, st, out, codeNotTheApproversOpening)
		}
	}
	// The founding owner's own opening, naming another machine key.
	other := what
	other.MachineKey = somebody.key
	owner, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	other.OwnerAID = owner.AID
	text, _ := restoreOpeningText(other)
	sig, err := w.owner.signIndexedAsOwnerIdentity(owner, text)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := sends(&aRestoreOpening{Text: string(text), Signatures: []string{sig}, OwnerKEL: w.owner.ownerRecords(owner.AID)}); st != http.StatusForbidden {
		t.Errorf("an opening naming another machine key: %d %v, want 403", st, out)
	}
	ceremonyMu.Lock()
	c, _ := w.fresh.loadCeremony()
	ceremonyMu.Unlock()
	if c != nil && (c.Restore != nil || c.ID == what.Ceremony) {
		t.Fatalf("a ceremony was opened without the approving owner's opening of it: %+v", c)
	}
}

// Every owner's device checks the new machine key of a restore's ceremony
// against the approving owner's opening: the key, the attestation, the
// ceremony and the organisation must be the ones it names, and it must be
// signed by an owner the organisation's log names.
func TestEveryOwnersDeviceChecksTheNewMachineKeyAgainstTheOpening(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	_, c := w.aRestoresCeremonyOpened(t)
	records := w.fresh.kelToPresent(w.aid)
	_, _, newest, err := theLogOf(records)
	if err != nil {
		t.Fatal(err)
	}
	opening := c.Restore.Opening
	opened, _ := readRestoreOpening(opening.Text)
	offer := theOpeningsOffer(c)
	ev := &keri.Event{Identifier: w.aid, Keys: []string{opened.MachineKey}}
	from := establishmentOf(newest)
	if why := w.owner.theMachineKeyIsTheOpenings(&opening, records, ev, from, c.ID, opened.MachineKey, offer); why != "" {
		t.Fatalf("the device refused the opening of the ceremony it is in: %s", why)
	}
	somebody := aPairwiseIdentityFrom(t, 78)
	otherOffer := *offer
	otherOffer.PublicKey = somebody.key
	notAnOwners := func() *aRestoreOpening {
		text, _ := restoreOpeningText(whatARestoreOpens{ExchangeID: opened.ExchangeID, Identifier: w.aid, From: from.SAID,
			Ceremony: c.ID, MachineKey: opened.MachineKey, MachineOffer: opened.MachineOffer, OwnerAID: somebody.aid,
			ExpiresAt: opened.ExpiresAt})
		return &aRestoreOpening{Text: string(text), Signatures: []string{signedAt0(t, somebody.seed, text)}, OwnerKEL: somebody.kel}
	}()
	for name, tc := range map[string]struct {
		o        *aRestoreOpening
		ceremony string
		key      string
		offer    *pairingBeginResponse
	}{
		"another machine key in the rotation": {&opening, c.ID, somebody.key, offer},
		"another attestation in the terms":    {&opening, c.ID, opened.MachineKey, &otherOffer},
		"another ceremony":                    {&opening, "another", opened.MachineKey, offer},
		"an opening by a non-owner":           {notAnOwners, c.ID, opened.MachineKey, offer},
	} {
		if why := w.owner.theMachineKeyIsTheOpenings(tc.o, records, ev, from, tc.ceremony, tc.key, tc.offer); why == "" {
			t.Errorf("%s: the device would sign", name)
		}
	}
}

// Somebody the organisation's log does not name cannot take an owner's
// place in a restore's ceremony: accepting deviceC's invitation as another
// identity is refused, and nothing is recorded for it.
func TestANonOwnerCannotAcceptARestoresCeremonyInvitation(t *testing.T) {
	w, org := aTwoOfThreeBackup(t)
	_, c := w.aRestoresCeremonyOpened(t)
	f := org.onTheRestoredMachine(w.fresh)
	them := tokenOf(t, c, deviceC)
	somebody := aPairwiseIdentityFrom(t, 79)
	k := signerSeeds(2, 90)
	if _, _, err := f.m.recordAcceptance(them, somebody.aid, k[0].key(), k[1].key(),
		CeremonyExtras{NextPostQuantumDigest: postQuantumOf(t, k[1])}); err == nil {
		t.Fatal("an identity the log does not name accepted deviceC's invitation")
	}
	for _, inv := range f.ceremony(t).Invited {
		if inv.Accepted() {
			t.Fatalf("an acceptance was recorded: %+v", inv)
		}
	}
}

// signedAt0 is seed's signature over text at place 0.
func signedAt0(t *testing.T, seed, text []byte) string {
	t.Helper()
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(seed), text), keri.SamePlace(0))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// anOpeningsBound is when an opening made now expires: the restore's own
// bound from now, as the approving owner's device writes it.
func anOpeningsBound() string {
	return ceremonyNow().Add(restoreReceiptsWait.get()).UTC().Format(time.RFC3339)
}
