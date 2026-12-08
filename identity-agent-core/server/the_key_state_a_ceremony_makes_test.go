package server

import (
	"encoding/json"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
)

// The key state an owners' rotation makes, judged by the core's own KERI
// validator: the owners to their threshold rotate, an absent owner is carried
// forward and can rotate later, one owner counts once, and the machine never
// rotates alone. keripy 1.3.6 judges the logs the routes make of the same
// cases (interop/verify_keripy.py, in
// TestRule13WhatAKeyLogShowsHoldsAsKeripyJudgesIt and the owners' rotation
// vectors).

type aTestKey struct {
	s   keri.Signer
	pub string
	dig string
}

func aFreshKey(t *testing.T) aTestKey {
	t.Helper()
	s, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := keri.NextDigest(pub)
	if err != nil {
		t.Fatal(err)
	}
	return aTestKey{s, pub, d}
}

func (k aTestKey) signs(t *testing.T, raw []byte, at keri.SignaturePlace) string {
	t.Helper()
	sig, err := k.s.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	qb, err := keri.EncodeIndexedSignature(sig, at)
	if err != nil {
		t.Fatal(err)
	}
	return qb
}

// anOwnerOverTime is one owner's keys by generation: classical and the
// stand-in for the post-quantum one, which here is a classical key too so a
// test can make it sign.
type anOwnerOverTime struct {
	aid     string
	key, pq []aTestKey
}

func ownerKeysOverTime(t *testing.T, aid string) anOwnerOverTime {
	o := anOwnerOverTime{aid: aid}
	for i := 0; i < 4; i++ {
		o.key = append(o.key, aFreshKey(t))
		o.pq = append(o.pq, aFreshKey(t))
	}
	return o
}

func (o anOwnerOverTime) place(listed, pair int) anOwnersPlace {
	return anOwnersPlace{AID: o.aid, Key: o.key[listed].pub, Next: []string{o.key[pair].dig, o.pq[pair].dig}}
}

// anOrgLog is a founding and the rotations after it, with their signatures.
type anOrgLog struct {
	aid  string
	raws [][]byte
	sigs [][]string
	said string
}

func aLogFoundedWith(t *testing.T, machine aTestKey, ks theOwnersKeyState) *anOrgLog {
	t.Helper()
	keys, kt, next, nt, _, err := ks.rotation()
	if err != nil {
		t.Fatal(err)
	}
	icp, err := keri.BuildInception(keri.InceptionInput{
		Keys: keys, Isith: kt, NextDigests: next, Nsith: nt, Derivation: "self-addressing",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(icp)
	if err != nil {
		t.Fatal(err)
	}
	return &anOrgLog{aid: ev.Identifier, raws: [][]byte{icp},
		sigs: [][]string{{machine.signs(t, icp, keri.SamePlace(0))}}, said: ev.SAID}
}

// rotate adds the rotation ks makes, signed by sign, and reports whether the
// whole log then verifies.
func (l *anOrgLog) rotate(t *testing.T, ks theOwnersKeyState, sign func(raw []byte) []string) bool {
	t.Helper()
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := keri.BuildRotation(keri.RotationInput{
		Prefix: l.aid, Keys: keys, PriorSAID: l.said, SN: len(l.raws),
		Isith: kt, NextDigests: next, Nsith: nt, Data: anchors,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := drivers.ValidateKELFromBytes(drivers.ValidateKELInput{
		AID: l.aid, RawEvents: append(append([][]byte(nil), l.raws...), raw),
		Signatures: append(append([][]string(nil), l.sigs...), sign(raw)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.KelVerified {
		return false
	}
	l.raws, l.sigs, l.said = append(l.raws, raw), append(l.sigs, sign(raw)), ev.SAID
	return true
}

func revealingAt(at, ondex int) keri.SignaturePlace {
	return keri.SignaturePlace{Index: at, Ondex: ondex}
}
func currentOnlyAt(at int) keri.SignaturePlace {
	return keri.SignaturePlace{Index: at, CurrentOnly: true}
}

// One of two: either owner rotates alone, carrying the other forward, and the
// owner carried forward then rotates alone with the pair carried.
func TestAnAbsentOwnerIsCarriedForwardAndRotatesLater(t *testing.T) {
	m := aFreshKey(t)
	a, b := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	log := aLogFoundedWith(t, m, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}})

	// A alone: reveals generation 1, lists its new pair; B listed again at its key in force, its pair carried.
	if !log.rotate(t, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(1, 2), b.place(0, 1)}},
		func(raw []byte) []string {
			return []string{m.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0))}
		}) {
		t.Fatal("one owner of two, at a threshold of one, could not rotate with the other carried forward")
	}
	// B alone, with the pair carried forward (place 2 of the prior next keys).
	if !log.rotate(t, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(1, 2), b.place(1, 2)}},
		func(raw []byte) []string {
			return []string{m.signs(t, raw, currentOnlyAt(0)), b.key[1].signs(t, raw, revealingAt(2, 2))}
		}) {
		t.Fatal("an owner carried forward could not rotate with the pair carried for them")
	}
}

// Two of two: one owner alone does not rotate; both owners do. That one owner
// revealing both of their own keys still counts once is not shown here: the
// key state built here lists one key per owner, so it cannot express that
// rotation. Rule 6 holds it on every owner's device, which counts each
// owner once however many places of their pair a threshold weighs
// (fewerThanTheThresholdMeet).
func TestOneOwnerCountsOnceAgainstAThresholdOfTwo(t *testing.T) {
	m := aFreshKey(t)
	a, b := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	founding := theOwnersKeyState{MachineKey: m.pub, Threshold: 2, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}}
	log := aLogFoundedWith(t, m, founding)

	alone := theOwnersKeyState{MachineKey: m.pub, Threshold: 2, Owners: []anOwnersPlace{a.place(1, 2), b.place(0, 1)}}
	if log.rotate(t, alone, func(raw []byte) []string {
		return []string{m.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0))}
	}) {
		t.Fatal("one owner of two rotated alone at a threshold of two")
	}
	both := theOwnersKeyState{MachineKey: m.pub, Threshold: 2, Owners: []anOwnersPlace{a.place(1, 2), b.place(1, 2)}}
	if !log.rotate(t, both, func(raw []byte) []string {
		return []string{m.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0)), b.key[1].signs(t, raw, revealingAt(2, 2))}
	}) {
		t.Fatal("both owners of two could not rotate")
	}
}

// Two of three: any two rotate, one alone does not, and the machine alone
// never does.
func TestTwoOfThreeOwnersRotateAndTheMachineAloneDoesNot(t *testing.T) {
	m := aFreshKey(t)
	a := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	b := ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	c := ownerKeysOverTime(t, "ECcccccccccccccccccccccccccccccccccccccccccc")
	log := aLogFoundedWith(t, m, theOwnersKeyState{MachineKey: m.pub, Threshold: 2,
		Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1), c.place(0, 1)}})

	m2 := aFreshKey(t)
	cAbsent := theOwnersKeyState{MachineKey: m2.pub, Threshold: 2,
		Owners: []anOwnersPlace{a.place(1, 2), b.place(1, 2), c.place(0, 1)}}
	if log.rotate(t, cAbsent, func(raw []byte) []string { return []string{m2.signs(t, raw, currentOnlyAt(0))} }) {
		t.Fatal("the machine rotated alone")
	}
	if log.rotate(t, cAbsent, func(raw []byte) []string {
		return []string{m2.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0))}
	}) {
		t.Fatal("one owner of three rotated alone at a threshold of two")
	}
	if log.rotate(t, cAbsent, func(raw []byte) []string {
		return []string{a.key[1].signs(t, raw, revealingAt(1, 0)), b.key[1].signs(t, raw, revealingAt(2, 2))}
	}) {
		t.Fatal("a rotation that lists a new machine key was accepted without that key's signature")
	}
	if !log.rotate(t, cAbsent, func(raw []byte) []string {
		return []string{m2.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0)), b.key[1].signs(t, raw, revealingAt(2, 2))}
	}) {
		t.Fatal("two owners of three could not rotate onto a new machine key")
	}
}

// A hand-over lists no machine key: the owners sign to their threshold after
// it, and the machine's key signs nothing.
func TestAHandOverListsNoMachineKey(t *testing.T) {
	m := aFreshKey(t)
	a, b := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	log := aLogFoundedWith(t, m, theOwnersKeyState{MachineKey: m.pub, Threshold: 2, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}})
	handOver := theOwnersKeyState{Threshold: 2, Owners: []anOwnersPlace{a.place(1, 2), b.place(1, 2)}}
	keys, kt, _, _, _, err := handOver.rotation()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || string(kt) != `"2"` {
		t.Fatalf("a hand-over lists %d keys at %s, want the two owners' at \"2\"", len(keys), kt)
	}
	if !log.rotate(t, handOver, func(raw []byte) []string {
		return []string{a.key[1].signs(t, raw, revealingAt(0, 0)), b.key[1].signs(t, raw, revealingAt(1, 2))}
	}) {
		t.Fatal("the owners could not hand the identity to themselves in one rotation")
	}
}

// What the builder refuses to make.
func TestAnOwnersKeyStateThatCannotBeMetIsNotMade(t *testing.T) {
	m := aFreshKey(t)
	a, b := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	for name, ks := range map[string]theOwnersKeyState{
		"no owners":                       {MachineKey: m.pub, Threshold: 1},
		"a threshold of none":             {MachineKey: m.pub, Threshold: 0, Owners: []anOwnersPlace{a.place(0, 1)}},
		"more than the owners":            {MachineKey: m.pub, Threshold: 3, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}},
		"one owner twice":                 {MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(0, 1), a.place(1, 2)}},
		"an owner with no pair":           {MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{{AID: a.aid, Key: a.key[0].pub}}},
		"the machine's key as an owner's": {MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{{AID: a.aid, Key: m.pub, Next: []string{a.key[1].dig}}}},
	} {
		if _, _, _, _, _, err := ks.rotation(); err == nil {
			t.Errorf("%s: made", name)
		}
	}
	// And the machine is never a party to the next threshold.
	_, kt, next, nt, _, err := theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}}.rotation()
	if err != nil {
		t.Fatal(err)
	}
	var weights []string
	if json.Unmarshal(kt, &weights) != nil || len(weights) != 3 || weights[0] != "1" || weights[1] != "0" || weights[2] != "0" {
		t.Fatalf("kt %s, want [\"1\",\"0\",\"0\"]", kt)
	}
	if len(next) != 4 {
		t.Fatalf("next lists %d digests, want the two owners' pairs only", len(next))
	}
	t.Logf("nt %s", nt)
}

// A carried owner's key, listed again at weight "0", never counts toward a
// threshold: not the signing threshold of the rotation that carries it, not
// the next rotation's prior next threshold, and not a hand-over's signing
// threshold.
func TestACarriedOwnersKeyNeverCounts(t *testing.T) {
	m := aFreshKey(t)
	a, b := ownerKeysOverTime(t, "EAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ownerKeysOverTime(t, "EBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	log := aLogFoundedWith(t, m, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1)}})
	carryB := anOwnersPlace{AID: b.aid, Key: b.key[0].pub, Next: []string{b.key[1].dig, b.pq[1].dig}, Carried: true}
	if !log.rotate(t, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(1, 2), carryB}},
		func(raw []byte) []string {
			return []string{m.signs(t, raw, currentOnlyAt(0)), a.key[1].signs(t, raw, revealingAt(1, 0))}
		}) {
		t.Fatal("A could not rotate with B carried")
	}
	// B's key in force is exposed and listed again. Signing with it, at its
	// place, as the key in force and as if it revealed B's carried pair, meets
	// no prior next threshold: the carried pair hides another key.
	if log.rotate(t, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(1, 2), b.place(0, 2)}},
		func(raw []byte) []string {
			return []string{m.signs(t, raw, currentOnlyAt(0)), b.key[0].signs(t, raw, revealingAt(2, 2))}
		}) {
		t.Fatal("a carried owner's exposed key met the prior next threshold")
	}
	if log.rotate(t, theOwnersKeyState{MachineKey: m.pub, Threshold: 1, Owners: []anOwnersPlace{a.place(1, 2), b.place(0, 2)}},
		func(raw []byte) []string {
			return []string{m.signs(t, raw, currentOnlyAt(0)), b.key[0].signs(t, raw, currentOnlyAt(2))}
		}) {
		t.Fatal("a carried owner's exposed key, signing as the key in force, met the prior next threshold")
	}

	// A hand-over at two of three with C carried: C's key is "0", and C with
	// one owner who takes part does not meet the signing threshold.
	c := ownerKeysOverTime(t, "ECccccccccccccccccccccccccccccccccccccccccccc")
	log3 := aLogFoundedWith(t, m, theOwnersKeyState{MachineKey: m.pub, Threshold: 2, Owners: []anOwnersPlace{a.place(0, 1), b.place(0, 1), c.place(0, 1)}})
	carryC := anOwnersPlace{AID: c.aid, Key: c.key[0].pub, Next: []string{c.key[1].dig, c.pq[1].dig}, Carried: true}
	handOver := theOwnersKeyState{Threshold: 2, Owners: []anOwnersPlace{a.place(1, 2), b.place(1, 2), carryC}}
	_, kt, _, _, _, err := handOver.rotation()
	if err != nil {
		t.Fatal(err)
	}
	if string(kt) != `["1/2","1/2","0"]` {
		t.Fatalf("a hand-over with C carried is signed at %s, want [\"1/2\",\"1/2\",\"0\"]", kt)
	}
	for _, c := range []struct {
		places []int
		meets  bool
	}{{[]int{0, 1}, true}, {[]int{0, 2}, false}, {[]int{1, 2}, false}, {[]int{2}, false}} {
		got, err := keri.SatisfiesThreshold(kt, c.places)
		if err != nil || got != c.meets {
			t.Fatalf("keys %v against %s: %v, %v; want %v", c.places, kt, got, err, c.meets)
		}
	}
	if !log3.rotate(t, handOver, func(raw []byte) []string {
		return []string{a.key[1].signs(t, raw, revealingAt(0, 0)), b.key[1].signs(t, raw, revealingAt(1, 2))}
	}) {
		t.Fatal("two of three owners could not hand the identity to themselves with the third carried")
	}
	if _, _, _, _, _, err := (theOwnersKeyState{Threshold: 2, Owners: []anOwnersPlace{a.place(1, 2), carryB, carryC}}).rotation(); err == nil {
		t.Fatal("a hand-over to one owner who takes part, at a threshold of two, was made")
	}
}
