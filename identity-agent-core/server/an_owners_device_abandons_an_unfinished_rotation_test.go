package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// askTheDeviceToAbandon is askTheDeviceToAdd with the person's confirmation
// that the rotation this device signed earlier from the same establishment
// event is abandoned, or without it, and the Refusal-Code the device answered.
func askTheDeviceToAbandon(t *testing.T, r http.Handler, token string, raw []byte, threshold int, added []anIncomingOwner, confirmed bool) (aDevicesAnswer, string) {
	t.Helper()
	return askTheDeviceToAbandonAsTheTermsSay(t, r, token, raw, threshold, added, nil, confirmed)
}

// askTheDeviceToAbandonAsTheTermsSay is askTheDeviceToAbandon with revealed
// as the statements of the other owners named now who take part.
func askTheDeviceToAbandonAsTheTermsSay(t *testing.T, r http.Handler, token string, raw []byte, threshold int, added []anIncomingOwner,
	revealed []aRevealingOwner, confirmed bool) (aDevicesAnswer, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"invite_token": token, "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": threshold, "added": theyHaveSigned(t, raw, added), "revealed": revealed, "abandon_earlier": confirmed})
	w := theDeviceAnswers(r, b)
	a := aDevicesAnswer{code: w.Code, body: w.Body.String()}
	var out struct {
		Sig string `json:"signature_b64"`
		anOwnersSignaturePlace
	}
	if json.Unmarshal(w.Body.Bytes(), &out) == nil {
		a.sig, _ = base64.StdEncoding.DecodeString(out.Sig)
		a.at = out.anOwnersSignaturePlace
	}
	return a, w.Header().Get("Refusal-Code")
}

// theBoundIs sets how long after it was signed an earlier rotation may be
// abandoned, for the rest of the test.
func theBoundIs(t *testing.T, d time.Duration) {
	t.Helper()
	prev := anEarlierRotationIsAbandonedAfter
	anEarlierRotationIsAbandonedAfter = d
	t.Cleanup(func() { anEarlierRotationIsAbandonedAfter = prev })
}

// An organisation's machine that keeps back its own signature from a
// rotation an owner's device signed leaves the log at that establishment
// event, and the device signs no other rotation from it. It signs a
// different one only when all three hold: the earlier one is past its bound,
// the organisation's witnesses hold no rotation after the event, and the
// person confirms the earlier one is abandoned. The earlier one is then
// recorded as abandoned and never signed again. Fails where the device
// cannot abandon a rotation: the different one is refused for good.
func TestAnOwnersDeviceAbandonsARotationItsMachineNeverFinished(t *testing.T) {
	var owner *CoreServer
	m, wit, _ := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	aid := m.thisIdentityAgentsIdentifier()
	x, err := owner.ownerIdentityOf(aid)
	if err != nil {
		t.Fatal(err)
	}
	o := &anOrganisation{m: m, owner: owner, a: store.FoundingAttempt{MachineAID: aid, OwnerAID: x.AID},
		founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
	c := o.aProvenPerson(t, 94, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	change := o.bringingIn(t, c)
	withheld := o.aRotation(t, change)
	_, founder, _, _ := o.theFoundersKeys(t, 1)
	first := o.theFoundersDevice(t, "first")
	if a := askTheDeviceToAdd(t, first, "first", withheld, 1, cs); !a.signedWith(founder, withheld) {
		t.Fatalf("the first rotation was not signed: %d %s", a.code, a.body)
	}
	// The machine never adds its signature; the owners start again.
	change.nt = `[["1","1"],["1","1"]]`
	replacement := o.aRotation(t, change)
	again := o.theFoundersDevice(t, "again")

	// Without the person's confirmation: refused, and the front end is told
	// it may offer one.
	if a, code := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, false); a.code != http.StatusConflict ||
		code != refusedAsAnotherRotationSigned || !strings.Contains(a.body, "abandoned") {
		t.Fatalf("a different rotation without the confirmation was answered %d %q (%s), want 409 offering to abandon", a.code, code, a.body)
	}
	// Confirmed, but inside the bound: refused, nothing abandoned.
	if a, _ := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, true); a.code != http.StatusConflict ||
		!strings.Contains(a.body, "less than") {
		t.Fatalf("abandoning inside the bound was answered %d (%s), want 409", a.code, a.body)
	}
	theEarlierIsAbandoned := func() bool {
		ev, _ := keri.ParseEvent(withheld)
		signed, err := owner.DataStore.RotationSigned(aid, ev.SAID, x.AID)
		if err != nil || signed == nil {
			t.Fatalf("the earlier rotation is not recorded: %v", err)
		}
		return signed.Abandoned
	}
	if theEarlierIsAbandoned() {
		t.Fatal("a refused request abandoned the earlier rotation")
	}
	theBoundIs(t, 0)
	// Past the bound, still without the confirmation: refused.
	if a, _ := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, false); a.code != http.StatusConflict {
		t.Fatalf("past the bound, without the confirmation, the different rotation was answered %d (%s), want 409", a.code, a.body)
	}
	// Past the bound and confirmed, with the witness unreachable: nobody
	// but the machine could say no rotation after the event is in force.
	wit.goesDown()
	if a, _ := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, true); a.code == http.StatusOK || !strings.Contains(a.body, "witnesses") {
		t.Fatalf("abandoning with the witness unreachable was answered %d (%s), want refused by the witnesses", a.code, a.body)
	}
	if theEarlierIsAbandoned() {
		t.Fatal("the earlier rotation was abandoned with the witness unreachable")
	}
	wit.down.Store(false)
	// All three: signed, and the earlier one recorded as abandoned.
	if a, _ := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, true); !a.signedWith(founder, replacement) {
		t.Fatalf("past the bound, confirmed, with the witness holding no later rotation, the rotation was not signed: %d %s", a.code, a.body)
	}
	if !theEarlierIsAbandoned() {
		t.Fatal("the earlier rotation is not recorded as abandoned")
	}
	// The abandoned rotation is never signed again, through any invitation.
	if a := askTheDeviceToAdd(t, first, "first", withheld, 1, cs); a.code != http.StatusConflict || !strings.Contains(a.body, "abandoned") {
		t.Fatalf("the abandoned rotation asked for again was answered %d (%s), want 409", a.code, a.body)
	}
}

// Where a witness the organisation's log names holds a rotation after the
// establishment event and the organisation shows its owner's device the log
// without it, the device does not abandon the rotation it signed from that
// event, whatever the person confirms: the witness's copy is read, never the
// machine's word.
func TestAnOwnersDeviceDoesNotAbandonARotationAWitnessHoldsALaterOneTo(t *testing.T) {
	d := aCeremonyDeviceOf(t)
	in, _ := d.s.recallRedeemedInvite("tok")
	in.redeemer = d.owner
	d.s.redeemedInvites.remember("tok", in)
	theBoundIs(t, 0)
	icp, err := keri.ParseEvent(mustDecode(t, d.served[0]["raw_bytes_b64"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	earlier := &keri.Event{Identifier: d.org.aid, SN: 1, PriorSAID: icp.SAID, SAID: "E" + strings.Repeat("W", 43)}
	if _, err := d.s.keepTheRotationSigned(d.owner, earlier, establishmentOf(icp), anOwnersSignaturePlace{Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	p1, _ := d.org.signers[1].PublicKey()
	p2, _ := d.org.signers[2].PublicKey()
	rot, err := d.org.eng.Rotate(drivers.RotationRequest{Name: d.org.name, NewPublicKey: p1, NewNextPublicKey: p2})
	if err != nil {
		t.Fatal(err)
	}
	held, _ := base64.StdEncoding.DecodeString(rot.RawBytesB64)
	if err := d.witness.takes(t, d.org.aid, held, sign(t, d.org.signers[1], held)); err != nil {
		t.Fatal(err)
	}
	// The organisation's address still serves only the inception.
	raw, _ := d.rotation(t, d.org.aid, 1, d.org.icpSAID, d.pub(t, 0))
	b, _ := json.Marshal(map[string]any{"invite_token": "tok", "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": 1, "abandon_earlier": true})
	w := theDeviceAnswers(d.r, b)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "witnesses") {
		t.Fatalf("abandoning with a witness holding a later rotation was answered %d (%s), want 409 from the witness", w.Code, w.Body.String())
	}
	if signed, err := d.s.DataStore.RotationSigned(d.org.aid, earlier.SAID, d.owner); err != nil || signed == nil || signed.Abandoned {
		t.Fatalf("the earlier rotation was abandoned: %+v %v", signed, err)
	}
}

// A restore its owner approved asks the owner's device to sign its recovery
// rotation, which the device refuses where it signed a different rotation
// from the same establishment event. With the person's confirmation, asked
// through the outcome, and past the bound, it signs the recovery rotation and
// records the earlier one as abandoned; inside the bound it does not.
func TestARestoresRotationIsSignedOnceTheEarlierOneIsAbandoned(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	held, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil {
		t.Fatal(err)
	}
	from := theNewestEstablishmentEventOf(t, w.machine, w.aid)
	earlier := &keri.Event{Identifier: held.Identifier, SN: held.SN, PriorSAID: held.PriorSAID, SAID: "E" + strings.Repeat("U", 43)}
	if _, err := w.owner.keepTheRotationSigned(w.ownerAID, earlier, from, anOwnersSignaturePlace{Generation: 1, Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	approved := w.whatTheDeviceApproved(t, id)
	err = w.owner.signTheRestoresRotation(approved, false)
	if _, ok := err.(*anotherRotationSigned); !ok {
		t.Fatalf("without the confirmation the recovery rotation was answered %v, want refused as another rotation signed", err)
	}
	if err := w.owner.signTheRestoresRotation(approved, true); err == nil || !strings.Contains(err.Error(), "less than") {
		t.Fatalf("inside the bound the recovery rotation was answered %v, want refused", err)
	}
	theBoundIs(t, 0)
	if err := w.owner.signTheRestoresRotation(approved, true); err != nil {
		t.Fatalf("past the bound and confirmed, the recovery rotation was not signed: %v", err)
	}
	if signed, err := w.owner.DataStore.RotationSigned(held.Identifier, earlier.SAID, w.ownerAID); err != nil || signed == nil || !signed.Abandoned {
		t.Fatalf("the earlier rotation is not recorded as abandoned: %+v %v", signed, err)
	}
}

// Of n witnesses with a threshold of t, the device abandons an earlier
// rotation only where n-t+1 answer holding the organisation's log with no
// establishment event after the one the rotations follow, so
// that at least one of any t that receipted a later rotation is among them.
// Three witnesses with a threshold of one: two answering place the rotation
// (the threshold is met), and are still too few to show that no rotation after
// the event is in force; all three are enough. Weakened to one witness, or to
// the threshold, the two would abandon it. With a threshold of two, n-t+1 is
// two: one answering is too few, and two of the three are enough, fewer than
// all of them. Made to need every witness, the two would not abandon it.
func TestAnEarlierRotationIsAbandonedOnlyWhereEnoughOfSeveralWitnessesHoldTheLog(t *testing.T) {
	t.Run("a threshold of one", func(t *testing.T) { enoughOfSeveralWitnesses(t, 1) })
	t.Run("a threshold of two", func(t *testing.T) { enoughOfSeveralWitnesses(t, 2) })
}

func enoughOfSeveralWitnesses(t *testing.T, toad int) {
	a, b, c := startPeer(t, "a"), startPeer(t, "b"), startPeer(t, "c")
	urls := map[string]string{}
	answering := func(ps ...*peerAgent) {
		var pool []witness.BootstrapWitness
		for i, p := range []*peerAgent{a, b, c} {
			url := unreachable(t)
			if slices.Contains(ps, p) {
				url = urls[p.witnessKey]
			}
			pool = append(pool, witness.BootstrapWitness{AID: "E" + string(rune('A'+i)), WitnessKey: p.witnessKey, URL: url, Operator: "tests"})
		}
		withThePool(t, pool...)
	}
	var org *rotatingController
	d := aCeremonyDeviceFor(t, func() *rotatingController {
		org = newRotatingControllerWitnessedByToad(t, "subject", toad, a.witnessKey, b.witnessKey, c.witnessKey)
		for _, p := range []*peerAgent{a, b, c} {
			p.willWitnessFor(t, org.aid)
			if err := p.takes(t, org.aid, org.icpRaw, org.icpSig); err != nil {
				t.Fatalf("a witness would not take the inception: %v", err)
			}
			urls[p.witnessKey] = servedThroughTheRealRouter(t, p)
		}
		answering(a, b, c)
		return org
	})
	in, _ := d.s.recallRedeemedInvite("tok")
	in.redeemer = d.owner
	d.s.redeemedInvites.remember("tok", in)
	theBoundIs(t, 0)
	icp, err := keri.ParseEvent(org.icpRaw)
	if err != nil {
		t.Fatal(err)
	}
	earlier := &keri.Event{Identifier: org.aid, SN: 1, PriorSAID: icp.SAID, SAID: "E" + strings.Repeat("V", 43)}
	if _, err := d.s.keepTheRotationSigned(d.owner, earlier, establishmentOf(icp), anOwnersSignaturePlace{Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	raw, _ := d.rotation(t, org.aid, 1, org.icpSAID, d.pub(t, 0))
	ev, _ := keri.ParseEvent(raw)
	ask := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"invite_token": "tok", "raw_b64": base64.StdEncoding.EncodeToString(raw),
			"threshold": 1, "abandon_earlier": true})
		return theDeviceAnswers(d.r, body)
	}
	stillHeld := func(when string) {
		t.Helper()
		if signed, err := d.s.DataStore.RotationSigned(org.aid, earlier.SAID, d.owner); err != nil || signed == nil || signed.Abandoned {
			t.Fatalf("%s: the earlier rotation was abandoned: %+v %v", when, signed, err)
		}
	}

	// n-t answer: the log is placed, and the earlier rotation is not
	// abandoned.
	few, enough := []*peerAgent{a, b}, []*peerAgent{a, b, c}
	if toad == 2 {
		few, enough = []*peerAgent{a}, []*peerAgent{a, b}
	}
	answering(few...)
	shown := func() (string, string) {
		t.Helper()
		records, _, why, _ := d.s.theOrganisationsLogAndItsWitnesses(in, ev)
		if why != "" {
			return why, ""
		}
		refused, _ := d.s.noLaterEstablishmentWitnessed(org.aid, records, establishmentOf(icp))
		return "", refused
	}
	if why, refused := shown(); refused == "" && why == "" {
		t.Fatalf("%d of three witnesses at a threshold of %d were taken as showing no later rotation", len(few), toad)
	}
	if w := ask(); w.Code == http.StatusOK || !(strings.Contains(w.Body.String(), "too few") || strings.Contains(w.Body.String(), "witness")) {
		t.Fatalf("abandoning with %d of three witnesses answering was answered %d (%s), want refused", len(few), w.Code, w.Body.String())
	}
	stillHeld("too few")

	// n-t+1 answer: enough. The rest of the rotation is then checked as
	// any other is (this organisation's log is not an owners' log, so rule 6
	// refuses it), and the witnesses are no longer the reason.
	answering(enough...)
	if why, refused := shown(); why != "" || refused != "" {
		t.Fatalf("%d of three witnesses at a threshold of %d were not taken as showing no later rotation (placed: %q, refused: %q)", len(enough), toad, why, refused)
	}
	if w := ask(); strings.Contains(w.Body.String(), "too few") || strings.Contains(w.Body.String(), "witnesses") {
		t.Fatalf("with every witness answering, abandoning was still refused by the witnesses: %d (%s)", w.Code, w.Body.String())
	}
}

// Abandoning a rotation frees this device only: it does not withdraw the
// signature already given. A machine that kept the abandoned rotation back can
// publish it after the device signed another from the same establishment
// event, and the witnesses keep whichever they see first. Either way the
// owners can rotate again, since every rotation this device signs from an
// event at its owner key's generation g commits it to the keys of generation
// g+1, so the next keys of each rotation it signed from that event are its
// own. Here the abandoned rotation is the one published, and the device signs
// the next rotation from it with the key it committed to. Fails if the device
// refuses a rotation that follows one it abandoned, or commits the rotation it
// signed after abandoning to keys other than the abandoned one's.
func TestTheOwnersRotateAgainFromTheAbandonedRotationWhereTheMachinePublishesIt(t *testing.T) {
	var owner *CoreServer
	m, _, _ := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	aid := m.thisIdentityAgentsIdentifier()
	x, err := owner.ownerIdentityOf(aid)
	if err != nil {
		t.Fatal(err)
	}
	o := &anOrganisation{m: m, owner: owner, a: store.FoundingAttempt{MachineAID: aid, OwnerAID: x.AID},
		founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
	c := o.aProvenPerson(t, 95, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	change := o.bringingIn(t, c)
	withheld := o.aRotation(t, change)
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	first := o.theFoundersDevice(t, "first")
	signedFirst := askTheDeviceToAdd(t, first, "first", withheld, 1, cs)
	if !signedFirst.signedWith(founder1, withheld) {
		t.Fatalf("the first rotation was not signed: %d %s", signedFirst.code, signedFirst.body)
	}
	change.nt = `[["1","1"],["1","1"]]`
	replacement := o.aRotation(t, change)
	theBoundIs(t, 0)
	again := o.theFoundersDevice(t, "again")
	if a, _ := askTheDeviceToAbandon(t, again, "again", replacement, 2, cs, true); !a.signedWith(founder1, replacement) {
		t.Fatalf("the replacement was not signed once the earlier rotation was abandoned: %d %s", a.code, a.body)
	}
	w, _ := keri.ParseEvent(withheld)
	r, _ := keri.ParseEvent(replacement)
	if !slices.Equal(w.NextDigest[:2], r.NextDigest[:2]) {
		t.Fatalf("the two rotations commit this device to different next keys: %v and %v", w.NextDigest[:2], r.NextDigest[:2])
	}

	// The machine publishes the abandoned rotation, with the founder's
	// signature it kept, the incoming owner's, and its own.
	founderSig, err := keri.EncodeIndexedSignature(signedFirst.sig, keri.SignaturePlace{Index: signedFirst.at.Index,
		Ondex: signedFirst.at.Ondex, CurrentOnly: signedFirst.at.CurrentOnly})
	if err != nil {
		t.Fatal(err)
	}
	sigs := []string{founderSig}
	for _, in := range theyHaveSigned(t, withheld, cs) {
		sigs = append(sigs, in.RotationSignature)
	}
	machineSig, err := keri.EncodeIndexedSignature(ed25519.Sign(o.theMachinesSigningKey(t), withheld),
		keri.SignaturePlace{Index: 0, CurrentOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := o.m.commitAndNote(o.m.KeriDriver.(eventCommitter), aid, withheld, w, append(sigs, machineSig))
	if err != nil || res == nil || res.Status != "recorded" {
		t.Fatalf("the machine could not publish the abandoned rotation: %+v %v", res, err)
	}

	// The owners rotate again from it: the founder reveals the key the
	// abandoned rotation committed them to.
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	next := aChange{keys: []string{o.theMachinesKey(t), founder2, o.people[c][0].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 3), o.pairOf(t, c, 1)...), nt: nested1Of2,
		owners: []string{o.a.OwnerAID, c}}
	third := o.theFoundersDevice(t, "third")
	if a := askTheDevice(t, third, "third", o.aRotation(t, next), 1); !a.signedWith(founder2, o.aRotation(t, next)) {
		t.Fatalf("after the abandoned rotation was published, the device did not sign the next one: %d %s", a.code, a.body)
	}
}

// A log that names no witnesses abandons nothing: nobody but the
// organisation's machine can say that no rotation after the establishment
// event is in force. Asked through the ceremony route, past the bound and
// confirmed, the device refuses and the earlier rotation stays recorded.
// Fails when the shared rule answers for a log with no witnesses.
func TestNothingIsAbandonedFromALogThatNamesNoWitnesses(t *testing.T) {
	d := aCeremonyDeviceFor(t, func() *rotatingController {
		return newRotatingControllerWitnessedByToad(t, "subject", 0)
	})
	in, _ := d.s.recallRedeemedInvite("tok")
	in.redeemer = d.owner
	d.s.redeemedInvites.remember("tok", in)
	theBoundIs(t, 0)
	icp, err := keri.ParseEvent(d.org.icpRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(icp.Witnesses) != 0 {
		t.Fatalf("the organisation names witnesses: %v", icp.Witnesses)
	}
	earlier := &keri.Event{Identifier: d.org.aid, SN: 1, PriorSAID: icp.SAID, SAID: "E" + strings.Repeat("T", 43)}
	if _, err := d.s.keepTheRotationSigned(d.owner, earlier, establishmentOf(icp), anOwnersSignaturePlace{Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	raw, _ := d.rotation(t, d.org.aid, 1, d.org.icpSAID, d.pub(t, 0))
	body, _ := json.Marshal(map[string]any{"invite_token": "tok", "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": 1, "abandon_earlier": true})
	w := theDeviceAnswers(d.r, body)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "names no witnesses") {
		t.Fatalf("abandoning from a log with no witnesses was answered %d (%s), want 409, names no witnesses", w.Code, w.Body.String())
	}
	if signed, err := d.s.DataStore.RotationSigned(d.org.aid, earlier.SAID, d.owner); err != nil || signed == nil || signed.Abandoned {
		t.Fatalf("the earlier rotation was abandoned: %+v %v", signed, err)
	}
	// The same rule, as the restore route asks it, of the same log.
	if why, _ := d.s.noLaterEstablishmentWitnessed(d.org.aid, d.served, establishmentOf(icp)); !strings.Contains(why, "names no witnesses") {
		t.Fatalf("the rule the restore route asks answered %q for a log with no witnesses", why)
	}
}
