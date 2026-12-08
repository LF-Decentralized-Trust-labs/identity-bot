package server

import (
	"crypto/sha3"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// An owner's device signs no rotation that lists a key, or commits to a next
// key digest, that an earlier establishment event of the organisation's log
// already used and its newest one does not carry. Here, after a routine
// rotation named a new machine key, an owner is brought in once with the
// machine's old key as theirs, and once committing to the next key the
// founding committed the founding owner to. Fails when the device checks a
// rotation against the newest establishment event alone.
func TestAnOwnersDeviceSignsNoRotationThatUsesAKeyOrDigestAgain(t *testing.T) {
	o := aFoundedOrganisation(t)
	oldMachine := o.theMachinesKey(t)
	o.aRoutineRotation(t, o.a.OwnerAID)
	if o.theMachinesKey(t) == oldMachine {
		t.Fatal("the routine rotation did not name a new machine key")
	}
	founder1Key, _, _, _ := o.theFoundersKeys(t, 1)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	c := o.aProvenPerson(t, 96, 20)
	usedBefore := aSigner{seed: founder1Key.Seed()}
	// The founding lists the machine's key with nothing committed to it
	// before; a commitment to it now would let it count again.
	foundingMachine := aSigner{}
	for g := 0; g < 8 && foundingMachine.seed == nil; g++ {
		if k := o.theMachinesKeyAt(t, g); (aSigner{seed: k.Seed()}).key() == oldMachine {
			foundingMachine = aSigner{seed: k.Seed()}
		}
	}
	if foundingMachine.seed == nil {
		t.Fatal("the machine's founding key is not one its seed makes")
	}
	if d, _ := keri.NextDigest(usedBefore.key()); d != o.founderPair(t, 1)[0] {
		t.Fatal("the founding does not commit to the key this test uses again")
	}

	for name, tc := range map[string]struct {
		key  string
		next aSigner
		want string
	}{
		"the machine's old key as the new owner's": {oldMachine, o.people[c][1], "an earlier establishment event of the organisation's log listed"},
		"the machine's old key under its other code as the new owner's": {"B" + oldMachine[1:], o.people[c][1],
			"an earlier establishment event of the organisation's log listed"},
		"the founding owner's first next key as the new owner's": {o.people[c][0].key(), usedBefore, "an earlier establishment event of the organisation's log committed to"},
		"the machine's founding key as the new owner's next key": {o.people[c][0].key(), foundingMachine, "an earlier establishment event of the organisation's log committed to"},
	} {
		t.Run(name, func(t *testing.T) {
			bound := o.bindingFor(t, c, tc.key, tc.next, o.thePlaceOfTheNextChange(t))
			d, _ := keri.NextDigest(tc.next.key())
			raw := o.aRotation(t, aChange{keys: []string{o.theMachinesKey(t), founder2, tc.key}, kt: `["1","0","0"]`,
				next: append(o.founderPair(t, 3), d, postQuantumOf(t, tc.next)), nt: nested1Of2,
				owners: []string{o.a.OwnerAID, c}})
			r := o.theFoundersDevice(t, "reuse")
			if a := askTheDeviceToAdd(t, r, "reuse", raw, 1, []anIncomingOwner{bound}); a.code == 200 || !strings.Contains(a.body, tc.want) {
				t.Fatalf("answered %d (%s), want refused: %s", a.code, a.body, tc.want)
			}
		})
	}
}

// A next key is committed to in one code, Blake3-256, and in that code a
// digest has one spelling: a rotation that commits to a next key under
// another digest code, which could be a key an earlier event committed to in
// Blake3, is refused, unless the newest establishment event carries it.
// Asked of the check itself: an owner's own statement already names a
// Blake3 pair, so no route reaches it. Fails with digests compared by
// spelling alone: the SHA3-256 digest of a key committed to before passes.
func TestANextKeyIsCommittedToInOneDigestCode(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aRoutineRotation(t, o.a.OwnerAID)
	founder1Key, _, _, _ := o.theFoundersKeys(t, 1)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	usedBefore := aSigner{seed: founder1Key.Seed()}
	raw32 := sha3.Sum256([]byte(usedBefore.key()))
	sha3Digest := "H" + base64.RawURLEncoding.EncodeToString(append([]byte{0}, raw32[:]...))[1:]
	c := o.aProvenPerson(t, 97, 20)
	raw := o.aRotation(t, aChange{keys: []string{o.theMachinesKey(t), founder2, o.people[c][0].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 3), sha3Digest, postQuantumOf(t, o.people[c][1])), nt: nested1Of2,
		owners: []string{o.a.OwnerAID, c}})
	events, _, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if why := aKeyOrDigestUsedBefore(events, newest, ev); !strings.Contains(why, "not a Blake3-256 digest") {
		t.Errorf("a next key committed to as SHA3-256 was answered %q", why)
	}
}

// An owner who takes part never commits to a key the rotation lists, or to a
// next key the event before committed to: C, named now, revealing their key
// and committing to that same key again beside a new post-quantum digest,
// with C's own statement for that pair; and an owner brought in committing
// to the key they are listed with. Fails with only a revealed owner's
// whole pair committed to again refused: both are signed.
func TestNoOwnerCommitsToAKeyTheRotationListsOrOneCommittedBefore(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	machine := o.theMachinesKey(t)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	c := o.people[deviceC]
	again, _ := keri.NextDigest(c[1].key())
	cNext := []string{again, postQuantumOf(t, c[2])}
	raw := o.aRotation(t, aChange{keys: []string{machine, founder2, c[1].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 3), cNext...), nt: nested1Of2, owners: []string{o.a.OwnerAID, deviceC}})
	r := o.theFoundersDevice(t, "again")
	a, _ := askTheDeviceWithTheRevealed(t, r, "again", raw, 1,
		[]aRevealingOwner{aRevealingOwnersStatement(t, deviceC, c[1], cNext, o.thePlaceOfTheNextChange(t))})
	if a.code == http.StatusOK || !strings.Contains(a.body, "a key is committed to once") {
		t.Errorf("C revealing their key and committing to it again was answered %d %s", a.code, a.body)
	}

	// An owner brought in, committing to the key they are listed with.
	p := aFoundedOrganisation(t)
	in := p.aProvenPerson(t, 98, 30)
	_, f1, _, _ := p.theFoundersKeys(t, 1)
	k := p.people[in][0]
	bound := p.bindingFor(t, in, k.key(), k, p.thePlaceOfTheNextChange(t))
	own, _ := keri.NextDigest(k.key())
	raw = p.aRotation(t, aChange{keys: []string{p.theMachinesKey(t), f1, k.key()}, kt: `["1","0","0"]`,
		next: append(p.founderPair(t, 2), own, postQuantumOf(t, k)), nt: nested1Of2, owners: []string{p.a.OwnerAID, in}})
	r = p.theFoundersDevice(t, "own")
	if a := askTheDeviceToAdd(t, r, "own", raw, 1, []anIncomingOwner{bound}); a.code == http.StatusOK ||
		!strings.Contains(a.body, "a key is committed to once") {
		t.Errorf("an owner brought in committing to the key they are listed with was answered %d %s", a.code, a.body)
	}
}
