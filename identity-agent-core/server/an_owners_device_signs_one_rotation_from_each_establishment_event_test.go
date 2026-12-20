package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
)

// An owner's device signs at most one rotation of an organisation at each
// place of its key history, whichever request asks: two invitations into two
// ownership changes under way at once (a routine change on the organisation's
// machine and a replacement on a waiting one, say) each get the device's
// signature at the same place only if they ask for the same event. Two
// different events signed there would give the organisation two histories,
// and witnesses shown them in different orders would disagree.
func TestAnOwnersDeviceSignsOneRotationAcrossInvitations(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 91, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	routine := o.theFoundersDevice(t, "routine")
	replacement := o.theFoundersDevice(t, "replacement")
	again := o.theFoundersDevice(t, "again")
	change := o.bringingIn(t, c)
	raw := o.aRotation(t, change)
	first := askTheDeviceToAdd(t, routine, "routine", raw, 1, cs)
	if first.code != http.StatusOK {
		t.Fatalf("the first rotation was not signed: %d %s", first.code, first.body)
	}
	change.nt = `[["1","1"],["1","1"]]`
	other := o.aRotation(t, change)
	if a := askTheDeviceToAdd(t, replacement, "replacement", other, 2, cs); a.code != http.StatusConflict {
		t.Fatalf("a different rotation at the same place, through a second invitation, was answered %d (%s), want 409", a.code, a.body)
	}
	// Nor after the Identity Agent restarts.
	o.owner.redeemedInvites = redeemedInviteBook{}
	if a := askTheDeviceToAdd(t, replacement, "replacement", other, 2, cs); a.code != http.StatusConflict {
		t.Fatalf("after a restart, a different rotation at the same place was answered %d (%s), want 409", a.code, a.body)
	}
	// The event already signed there is signed again, through any invitation,
	// with the same key at the same place: it is the one this device signed.
	if a := askTheDeviceToAdd(t, again, "again", raw, 1, cs); a.code != http.StatusOK || string(a.sig) != string(first.sig) || a.at != first.at {
		t.Fatalf("the rotation already signed, asked for through a third invitation, was not signed again the same way: %d %s", a.code, a.body)
	}
}

// A restore the owner approved is refused the owner's signature where the
// owner's device already signed a different rotation from the same
// establishment event, through an invitation into an ownership change, even
// at another place of the log: the restore keeps waiting, and ends refused as
// one its owner never signed. Fails with the device keeping one rotation per
// sequence number and event before it: a rotation recorded at another
// place from the same establishment event does not stop the restore's.
func TestARestoresRotationIsNotSignedWhereTheDeviceSignedAnotherFromTheSameEvent(t *testing.T) {
	w := aCheckOfABackup(t)
	prev := restoreReceiptsWait
	restoreReceiptsWait = 500 * time.Millisecond
	t.Cleanup(func() { restoreReceiptsWait = prev })
	id := w.aRestoreAwaitingItsOwner(t)
	held, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil {
		t.Fatal(err)
	}
	// What the device signed from the same establishment event through a
	// ceremony invitation, after an interaction the restore's rotation
	// supersedes.
	from := theNewestEstablishmentEventOf(t, w.machine, w.aid)
	other := &keri.Event{Identifier: held.Identifier, SN: from.SN + 2, PriorSAID: "E" + strings.Repeat("I", 43),
		SAID: "E" + strings.Repeat("A", 43)}
	if other.SN == held.SN && other.PriorSAID == held.PriorSAID {
		t.Fatal("the other rotation is at the restore's place, so this would not test another place")
	}
	if _, err := w.owner.keepTheRotationSigned(w.ownerAID, other, from, anOwnersSignaturePlace{Generation: 1, Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	err = w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false)
	if err == nil || !strings.Contains(err.Error(), "already signed a different rotation") {
		t.Fatalf("the recovery rotation was signed from an establishment event the device signed another from: %v", err)
	}
	eventually(t, "the restore ends", func() bool {
		state, _ := w.status(t, id)
		return state == restoreStateRefused
	})
	if _, code := w.status(t, id); code != codeOwnerDidNotSign {
		t.Fatalf("refused %s, want %s", code, codeOwnerDidNotSign)
	}
}

// Where nothing else was signed from its establishment event, the recovery
// rotation is signed and recorded, and the device then refuses a different
// rotation from that event.
func TestARestoresRotationIsRecordedAsTheOneSignedFromItsEstablishmentEvent(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	held, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.owner.signTheRestoresRotation(w.whatTheDeviceApproved(t, id), false); err != nil {
		t.Fatalf("the owner's device did not sign the rotation: %v", err)
	}
	place, _, from, err := w.owner.whatThisDeviceSignedAt(w.ownerAID, held)
	if err != nil || place != placeSignedAlready || from != theNewestEstablishmentEventOf(t, w.machine, w.aid) {
		t.Fatalf("the signed recovery rotation is not recorded from its establishment event: %d %+v %v", place, from, err)
	}
	other := &keri.Event{Identifier: held.Identifier, SN: held.SN, PriorSAID: held.PriorSAID,
		SAID: "E" + strings.Repeat("B", 43)}
	if another, err := w.owner.anotherSignedFrom(other, from); err != nil || !another {
		t.Fatalf("a different rotation from the recovery rotation's establishment event is not refused: %v %v", another, err)
	}
}

// theNewestEstablishmentEventOf is the newest establishment event of aid's
// log as s holds it.
func theNewestEstablishmentEventOf(t *testing.T, s *CoreServer, aid string) anEstablishmentEvent {
	t.Helper()
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	var from anEstablishmentEvent
	for _, e := range events {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Establishment() {
			from = establishmentOf(ev)
		}
	}
	return from
}

// A rotation can go in two places of an organisation's log: after its end, or
// straight after its newest establishment event, superseding the interactions
// after it. Once the machine has signed an interaction after that event, the
// two differ. An owner's device signs one rotation from each establishment
// event, so a second rotation from the same one is refused whichever of the
// two places it takes: both would open the same committed owner keys, and
// witnesses holding the interaction would accept either. Fails with the
// device keeping one rotation per sequence number and event before it: it
// signs a rotation after the interaction and then a recovery rotation from
// the establishment event.
func TestAnOwnersDeviceSignsOneRotationFromEachEstablishmentEvent(t *testing.T) {
	var owner *CoreServer
	m, wit, _ := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	aid := m.thisIdentityAgentsIdentifier()
	x, err := owner.ownerIdentityOf(aid)
	if err != nil {
		t.Fatal(err)
	}
	o := &anOrganisation{m: m, owner: owner, a: store.FoundingAttempt{MachineAID: aid, OwnerAID: x.AID},
		founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
	interacts(t, m.CoreServer, "daily work")
	afterAPass(t, "the witness holds the interaction", func() bool { m.witnessOwnLog(); return len(wit.holds(t, aid)) == 2 })
	c := o.aProvenPerson(t, 93, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	change := o.bringingIn(t, c)
	afterTheEnd := o.aRotation(t, change)
	_, founder, _, _ := o.theFoundersKeys(t, 1)
	if a := askTheDeviceToAdd(t, o.theFoundersDevice(t, "end"), "end", afterTheEnd, 1, cs); !a.signedWith(founder, afterTheEnd) {
		t.Fatalf("the rotation after the end of the log was not signed: %d %s", a.code, a.body)
	}
	recovery := theSameChangeStraightAfterTheEstablishmentEvent(t, o, change)
	if a := askTheDeviceToAdd(t, o.theFoundersDevice(t, "recovery"), "recovery", recovery, 1, cs); a.code != http.StatusConflict {
		t.Fatalf("a second rotation from the same establishment event was answered %d (%s), want 409", a.code, a.body)
	}
}

// theSameChangeStraightAfterTheEstablishmentEvent is change as a rotation
// straight after the newest establishment event of o's log, superseding the
// interactions after it.
func theSameChangeStraightAfterTheEstablishmentEvent(t *testing.T, o *anOrganisation, change aChange) []byte {
	t.Helper()
	aid := o.m.thisIdentityAgentsIdentifier()
	events, err := o.m.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	var est, icp *keri.Event
	for _, e := range events {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		if icp == nil {
			icp = ev
		}
		if ev.Establishment() {
			est = ev
		}
	}
	var seals []json.RawMessage
	for _, owner := range change.owners {
		seal, err := drivers.OwnerSeal(owner)
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, seal)
	}
	toad := 1
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: aid, Keys: change.keys, PriorSAID: est.SAID, SN: int(est.SN) + 1,
		NextDigests: change.next, Isith: json.RawMessage(change.kt), Nsith: json.RawMessage(change.nt),
		PriorWitnesses: icp.Witnesses, Toad: &toad, Data: seals})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
