package foundingproof_test

import (
	"bytes"
	"errors"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/ownkeys"
)

// A first identity record is written only behind proof that the
// stored seed derives the key in force, with one exception, for an identity
// whose keys were handed to its owners, that holds only when the log proves
// it.

func seedOf(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

func check(kind devicekind.Kind, seed []byte, l *foundingprooftest.Log, path ownkeys.Path) (foundingproof.Proof, error) {
	return foundingproof.Check(foundingproof.Inputs{Kind: kind, Seed: seed, AID: l.AID, Log: l.Events,
		Index: path.Index, Salt: path.Salt})
}

func mustRefuse(t *testing.T, what string, p foundingproof.Proof, err error) {
	t.Helper()
	if !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) || p.Holds() {
		t.Fatalf("%s: want the refusal %q and no proof, got %v (a proof that holds: %v)", what, foundingproof.Code, err, p.Holds())
	}
}

// mustRefuseTheLog is mustRefuse where the log itself shows no hand-over by
// this seed: the refusal is not for want of a restore an owner approved,
// which would hide whether the log was judged at all.
func mustRefuseTheLog(t *testing.T, what string, p foundingproof.Proof, err error) {
	t.Helper()
	mustRefuse(t, what, p, err)
	if errors.Is(err, foundingproof.ErrHandOverNotBorneOut) {
		t.Fatalf("%s: refused only for want of an approved restore, so the log was taken for a hand-over: %v", what, err)
	}
}

// onlyTheRestoreIsMissing fails unless the log shows a hand-over by this
// seed, and the check refused it only because no restore an owner approved
// bears it out (a_hand_over_is_accepted_only_inside_an_approved_restore_test.go
// gives one).
func onlyTheRestoreIsMissing(t *testing.T, what string, p foundingproof.Proof, err error) {
	t.Helper()
	mustRefuse(t, what, p, err)
	if !errors.Is(err, foundingproof.ErrHandOverNotBorneOut) {
		t.Fatalf("%s: the log was not taken for a hand-over by this seed: %v", what, err)
	}
}

func TestTheSeedThatFoundedAnIdentityProvesIt(t *testing.T) {
	seed := seedOf(1)
	chain := foundingprooftest.Of(seed)
	for _, kind := range []devicekind.Kind{devicekind.PersonsDevice, devicekind.Machine} {
		for _, withPQ := range []bool{false, true} {
			l := foundingprooftest.Founded(chain, withPQ)
			p, err := check(kind, seed, l, ownkeys.Path{})
			if err != nil || !p.Holds() {
				t.Fatalf("%s, post-quantum %v: the founding seed was refused: %v", kind, withPQ, err)
			}
			if p.AID() != l.AID || p.PublicKey() != chain.Public(0) || p.NextKeyDigest() != chain.Commitment(1) ||
				p.Generation() != 0 || p.HandedOver() || p.Events() != 1 {
				t.Fatalf("the proof says %s key %s next %s generation %d handed over %v events %d",
					p.AID(), p.PublicKey(), p.NextKeyDigest(), p.Generation(), p.HandedOver(), p.Events())
			}
		}
	}
}

func TestAnotherSeedProvesNothing(t *testing.T) {
	l := foundingprooftest.Founded(foundingprooftest.Of(seedOf(1)), true)
	for _, kind := range []devicekind.Kind{devicekind.PersonsDevice, devicekind.Machine} {
		p, err := check(kind, seedOf(2), l, ownkeys.Path{})
		mustRefuse(t, "another seed on "+kind.String(), p, err)
	}
}

// A front end only, and a core told no kind, hold no identity.
func TestNoIdentityIsProvedOnAFrontEndOrWithNoKind(t *testing.T) {
	seed := seedOf(1)
	l := foundingprooftest.Founded(foundingprooftest.Of(seed), false)
	for _, kind := range []devicekind.Kind{devicekind.FrontEndOnly, devicekind.Undeclared, "something else"} {
		p, err := check(kind, seed, l, ownkeys.Path{})
		mustRefuse(t, "kind "+string(kind), p, err)
	}
}

// A founding that names this seed's key and commits the next rotation to
// somebody else's is not this seed's identity.
func TestAFoundingThatCommitsToAnotherSeedsNextKeyIsRefused(t *testing.T) {
	seed := seedOf(1)
	other := foundingprooftest.Of(seedOf(2))
	l := foundingprooftest.FoundedCommittingTo(foundingprooftest.Of(seed), []string{other.Commitment(1)})
	p, err := check(devicekind.PersonsDevice, seed, l, ownkeys.Path{})
	mustRefuse(t, "a founding committing to another's next key", p, err)

	// Nor with the right classical commitment and somebody else's
	// post-quantum one beside it.
	mine := foundingprooftest.Of(seed)
	l = foundingprooftest.FoundedCommittingTo(mine, []string{mine.Commitment(1), other.PostQuantumCommitment(0)})
	p, err = check(devicekind.PersonsDevice, seed, l, ownkeys.Path{})
	mustRefuse(t, "a founding with another's post-quantum commitment", p, err)
}

func TestARotatedIdentityIsProvedAtTheGenerationItIsAt(t *testing.T) {
	seed := seedOf(3)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1).RotateOwn(chain, 2)
	p, err := check(devicekind.PersonsDevice, seed, l, ownkeys.Path{})
	if err != nil || p.Generation() != 2 || p.PublicKey() != chain.Public(2) || p.Events() != 3 {
		t.Fatalf("a twice rotated identity: generation %d key %s (%v)", p.Generation(), p.PublicKey(), err)
	}
}

// An identity founded by an exchange derives through its index and salt, and
// is proved only with them.
func TestAnIdentityFoundedThroughASaltIsProvedOnlyThroughIt(t *testing.T) {
	seed := seedOf(4)
	path := ownkeys.Path{Index: 3000001, Salt: bytes.Repeat([]byte{9}, ownkeys.FoundingSaltSize)}
	l := foundingprooftest.Founded(foundingprooftest.Chain{Seed: seed, Path: path}, true)
	if p, err := check(devicekind.Machine, seed, l, path); err != nil || !p.Holds() || p.Index() != path.Index ||
		!bytes.Equal(p.Salt(), path.Salt) {
		t.Fatalf("a salted founding was refused or misread: %v", err)
	}
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{Index: path.Index})
	mustRefuse(t, "without the salt", p, err)
	p, err = check(devicekind.Machine, seed, l, ownkeys.Path{Salt: path.Salt})
	mustRefuse(t, "at another index", p, err)
}

// Owners brought in alongside the identity's own key: the seed still makes a
// key in force and the next one committed to.
func TestOwnersAlongsideLeaveTheSeedMakingAKeyInForce(t *testing.T) {
	seed := seedOf(5)
	chain := foundingprooftest.Of(seed)
	owner := foundingprooftest.Of(seedOf(6))
	k1, _ := chain.Key(1)
	o0, _ := owner.Key(0)
	l := foundingprooftest.Founded(chain, false).Rotate(
		[]string{chain.Public(1), owner.Public(0)}, []string{chain.Commitment(2), owner.Commitment(1)}, 2,
		foundingprooftest.Signature{Seed: k1, At: 0}, foundingprooftest.Signature{Seed: o0, At: 1, CurrentOnly: true})
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{})
	if err != nil || p.Generation() != 1 || p.HandedOver() {
		t.Fatalf("owners alongside: generation %d handed over %v (%v)", p.Generation(), p.HandedOver(), err)
	}
}

// On a person's device the key in force is the seed's alone. A founding that
// names another key beside the seed's, or commits to another next key beside
// the seed's, is refused there, as every later event is: whoever held that
// other key could rotate the identity at its witnesses alone. On a machine,
// owners are brought in beside its key, and it is proved.
func TestOnAPersonsDeviceTheFoundingNamesOnlyTheSeedsKeys(t *testing.T) {
	seed := seedOf(5)
	chain := foundingprooftest.Of(seed)
	other := foundingprooftest.Of(seedOf(6))
	k0, _ := chain.Key(0)
	for what, l := range map[string]*foundingprooftest.Log{
		"another key beside the seed's": foundingprooftest.FoundedNaming(chain,
			[]string{chain.Public(0), other.Public(0)}, []string{chain.Commitment(1), other.Commitment(1)},
			foundingprooftest.Signature{Seed: k0, At: 0}),
		"another next key beside the seed's": foundingprooftest.FoundedNaming(chain,
			[]string{chain.Public(0)}, []string{chain.Commitment(1), other.Commitment(1)},
			foundingprooftest.Signature{Seed: k0, At: 0}),
	} {
		p, err := check(devicekind.PersonsDevice, seed, l, ownkeys.Path{})
		mustRefuse(t, what+" on a person's device", p, err)
		if what == "another key beside the seed's" {
			if p, err := check(devicekind.Machine, seed, l, ownkeys.Path{}); err != nil || !p.Holds() {
				t.Fatalf("%s on a machine: %v", what, err)
			}
		}
	}
}

// handedOver is the log of an identity founded by chain whose keys were then
// handed to owner: a first rotation that reveals the identity's committed key
// beside the owner's and commits only to the owner's next, and, where
// finished, a second the owner signs alone.
func handedOver(chain, owner foundingprooftest.Chain, finished bool) *foundingprooftest.Log {
	k1, _ := chain.Key(1)
	o0, _ := owner.Key(0)
	l := foundingprooftest.Founded(chain, false).Rotate(
		[]string{chain.Public(1), owner.Public(0)}, []string{owner.Commitment(1)}, 2,
		foundingprooftest.Signature{Seed: k1, At: 0}, foundingprooftest.Signature{Seed: o0, At: 1, CurrentOnly: true})
	if finished {
		o1, _ := owner.Key(1)
		l.Rotate([]string{owner.Public(1)}, []string{owner.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1, At: 0})
	}
	return l
}

// The one exception: keys handed to the owners, where the log proves both
// that the seed's key was in force immediately before the ownership-change
// rotation and that the rotation is the next establishment event, signed by
// the seed's key. On a machine only, and only inside a restore an owner
// approved: without one, the log is taken for a hand-over and still refused.
func TestKeysHandedToTheOwnersAreProvedByTheLogOnAMachineOnly(t *testing.T) {
	seed := seedOf(7)
	chain, owner := foundingprooftest.Of(seed), foundingprooftest.Of(seedOf(8))

	l := handedOver(chain, owner, true)
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{})
	onlyTheRestoreIsMissing(t, "a handed-over identity on a machine, outside a restore an owner approved", p, err)
	p, err = check(devicekind.PersonsDevice, seed, l, ownkeys.Path{})
	mustRefuseTheLog(t, "a handed-over identity on a person's device", p, err)

	// Stopped after its first rotation: the seed's key is still named, the
	// keys are not yet the owners' alone.
	half := handedOver(chain, owner, false)
	p, err = check(devicekind.Machine, seed, half, ownkeys.Path{})
	onlyTheRestoreIsMissing(t, "a hand-over stopped half way, outside a restore an owner approved", p, err)
	p, err = check(devicekind.PersonsDevice, seed, half, ownkeys.Path{})
	mustRefuseTheLog(t, "a hand-over stopped half way, on a person's device", p, err)
}

// "The log holds a rotation to keys this seed does not make" is true of every
// identity that is not this device's. It proves nothing.
func TestSomebodyElsesHandedOverIdentityIsNotThisSeeds(t *testing.T) {
	l := handedOver(foundingprooftest.Of(seedOf(7)), foundingprooftest.Of(seedOf(8)), true)
	for _, kind := range []devicekind.Kind{devicekind.Machine, devicekind.PersonsDevice} {
		p, err := check(kind, seedOf(9), l, ownkeys.Path{})
		mustRefuseTheLog(t, "a seed that makes no key of this log, on "+kind.String(), p, err)
	}
}

// The ownership change has to be the very next establishment event after the
// seed's own key was in force alone, and to carry that seed's signature: an
// identity that rotated away to keys nobody here makes, with no such event,
// is not handed over.
func TestARotationAwayThatTheSeedDidNotSignIsNotAHandOver(t *testing.T) {
	seed := seedOf(10)
	chain := foundingprooftest.Of(seed)
	other := foundingprooftest.Of(seedOf(11))
	// Founded by this seed's key 0, but committing to another seed's key,
	// which then rotates: the seed's next key never signs anything.
	o1, _ := other.Key(1)
	l := foundingprooftest.FoundedCommittingTo(chain, []string{other.Commitment(1)}).
		Rotate([]string{other.Public(1)}, []string{other.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1, At: 0})
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{})
	mustRefuseTheLog(t, "a rotation away the seed's key did not sign", p, err)
}

// A rotation that names the seed's next key beside an owner's, and that only
// the owner signed, is not a hand-over the seed's key made: the machine did
// not take part in it. It proves nothing, whether the log's own verification
// or the proof's check of the signature is what refuses it.
func TestAHandOverTheSeedsKeyDidNotSignProvesNothing(t *testing.T) {
	seed := seedOf(15)
	chain, owner := foundingprooftest.Of(seed), foundingprooftest.Of(seedOf(16))
	o0, _ := owner.Key(0)
	o1, _ := owner.Key(1)
	l := foundingprooftest.Founded(chain, false).Rotate(
		[]string{chain.Public(1), owner.Public(0)}, []string{owner.Commitment(1)}, 1,
		foundingprooftest.Signature{Seed: o0, At: 1, CurrentOnly: true}).
		Rotate([]string{owner.Public(1)}, []string{owner.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1, At: 0})
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{})
	mustRefuseTheLog(t, "a hand-over the seed's key did not sign", p, err)
}

// The seed must have made the identity from its founding to the hand-over. A
// log founded by somebody else's key, which then rotated to this seed's key
// before the keys went to owners, is not this machine's identity: holding one
// key at one place in a log proves nothing about who founded it.
func TestAHandOverOfAnIdentitySomebodyElseFoundedIsNotThisSeeds(t *testing.T) {
	seed := seedOf(12)
	chain, founder, owner := foundingprooftest.Of(seed), foundingprooftest.Of(seedOf(13)), foundingprooftest.Of(seedOf(14))
	// Founded by another seed's key 0, committing to this seed's key 1.
	k1, _ := chain.Key(1)
	k2, _ := chain.Key(2)
	o0, _ := owner.Key(0)
	o1, _ := owner.Key(1)
	l := foundingprooftest.FoundedCommittingTo(founder, []string{chain.Commitment(1)}).
		// This seed's key 1 is then in force alone, committed to its key 2.
		Rotate([]string{chain.Public(1)}, []string{chain.Commitment(2)}, 1, foundingprooftest.Signature{Seed: k1, At: 0}).
		// And the keys are handed to an owner by a rotation key 2 signs.
		Rotate([]string{chain.Public(2), owner.Public(0)}, []string{owner.Commitment(1)}, 2,
			foundingprooftest.Signature{Seed: k2, At: 0}, foundingprooftest.Signature{Seed: o0, At: 1, CurrentOnly: true}).
		Rotate([]string{owner.Public(1)}, []string{owner.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1, At: 0})
	p, err := check(devicekind.Machine, seed, l, ownkeys.Path{})
	mustRefuseTheLog(t, "a hand-over of an identity another seed founded", p, err)

	// The same shape founded by this seed is its identity: one rotation of
	// its own, then the hand-over.
	own := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1).
		Rotate([]string{chain.Public(2), owner.Public(0)}, []string{owner.Commitment(1)}, 2,
			foundingprooftest.Signature{Seed: k2, At: 0}, foundingprooftest.Signature{Seed: o0, At: 1, CurrentOnly: true}).
		Rotate([]string{owner.Public(1)}, []string{owner.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1, At: 0})
	p, err = check(devicekind.Machine, seed, own, ownkeys.Path{})
	onlyTheRestoreIsMissing(t, "an identity this seed founded, rotated and handed over", p, err)
}

// A log that does not verify proves nothing, whoever's key it names.
func TestALogThatDoesNotVerifyProvesNothing(t *testing.T) {
	seed := seedOf(12)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false)
	forged := *l
	// The founding's signature replaced by the next event's.
	two := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	forged.Events = append(forged.Events[:0:0], l.Events[0])
	forged.Events[0].Sigs = two.Events[1].Sigs
	p, err := check(devicekind.PersonsDevice, seed, &forged, ownkeys.Path{})
	mustRefuse(t, "a founding with a signature over another event", p, err)

	// Another identity's log under this identifier.
	elsewhere := foundingprooftest.Founded(foundingprooftest.Of(seedOf(14)), false)
	swapped := *l
	swapped.Events = elsewhere.Events
	p, err = check(devicekind.PersonsDevice, seed, &swapped, ownkeys.Path{})
	mustRefuse(t, "another identity's log under this identifier", p, err)

	// No log, no identifier, no seed.
	empty := *l
	empty.Events = nil
	p, err = check(devicekind.PersonsDevice, seed, &empty, ownkeys.Path{})
	mustRefuse(t, "no log", p, err)
	p, err = check(devicekind.PersonsDevice, nil, l, ownkeys.Path{})
	mustRefuse(t, "no seed", p, err)
}

func TestTheZeroProofProvesNothing(t *testing.T) {
	if (foundingproof.Proof{}).Holds() {
		t.Fatal("a proof nobody made holds")
	}
}

// After founding, on a person's device a rotation is committed only
// where the stored seed derives the key it reveals and the key it commits to.
func TestARotationIsCheckedAgainstTheSeed(t *testing.T) {
	seed := seedOf(15)
	chain := foundingprooftest.Of(seed)
	other := foundingprooftest.Of(seedOf(16))
	l := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	if err := foundingproof.CheckARotation(seed, 0, nil, 0, l.Raw(1)); err != nil {
		t.Fatalf("the identity's own rotation was refused: %v", err)
	}
	// At the wrong generation it is not the next key.
	if err := foundingproof.CheckARotation(seed, 0, nil, 1, l.Raw(1)); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a rotation at the wrong generation: %v", err)
	}
	// It reveals the seed's next key and commits to another phrase's.
	k1, _ := chain.Key(1)
	moved := foundingprooftest.Founded(chain, false).Rotate([]string{chain.Public(1)}, []string{other.Commitment(2)}, 1,
		foundingprooftest.Signature{Seed: k1})
	if err := foundingproof.CheckARotation(seed, 0, nil, 0, moved.Raw(1)); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a rotation committing to another phrase's key: %v", err)
	}
	// It reveals a key the seed does not make.
	o1, _ := other.Key(1)
	away := foundingprooftest.FoundedCommittingTo(chain, []string{other.Commitment(1)}).
		Rotate([]string{other.Public(1)}, []string{other.Commitment(2)}, 1, foundingprooftest.Signature{Seed: o1})
	if err := foundingproof.CheckARotation(seed, 0, nil, 0, away.Raw(1)); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a rotation revealing another seed's key: %v", err)
	}
	// Not a rotation at all.
	if err := foundingproof.CheckARotation(seed, 0, nil, 0, l.Raw(0)); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a founding offered as a rotation: %v", err)
	}
}
