package foundingproof_test

import (
	"errors"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
)

// An identity whose keys its machine handed to its owners is recorded on a
// machine only inside a restore an owner approved, and only where all four
// conditions of the hand-over case hold: (a) the log is the one the
// identity's witnesses hold, whole and receipted; (b) the stored seed made
// the machine's keys the log listed; (c) what follows is a valid chain; (d)
// the owner who approved the restore is an owner now.

func checkOnAMachine(seed []byte, l *foundingprooftest.Log, h *foundingproof.HandOver) (foundingproof.Proof, error) {
	return foundingproof.Check(foundingproof.Inputs{Kind: devicekind.Machine, Seed: seed, AID: l.AID, Log: l.Events,
		HandOver: h})
}

func notBorneOut(t *testing.T, what string, p foundingproof.Proof, err error) {
	t.Helper()
	mustRefuse(t, what, p, err)
	if !errors.Is(err, foundingproof.ErrHandOverNotBorneOut) {
		t.Fatalf("%s: refused, but not because the restore does not bear the hand-over out: %v", what, err)
	}
}

// All four holding: the check accepts a handed-over identity with two later
// ownership changes, approved by an owner it names now. This is a test of the
// check alone: no restore reaches it today (foundingproof.HandOver).
func TestTheHandOverCheckAcceptsAnIdentityChangedTwiceSinceOnAPresentOwnersApproval(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	p, err := checkOnAMachine(o.Seed, o.Log, o.ApprovedBy(o.B, o.Log))
	if err != nil || !p.Holds() || !p.HandedOver() || p.Generation() != 1 || p.PublicKey() != o.BKeys.Public(1) {
		t.Fatalf("approved by B, an owner now: holds %v handed over %v generation %d key %s (%v)",
			p.Holds(), p.HandedOver(), p.Generation(), p.PublicKey(), err)
	}
	if p.Events() != 5 {
		t.Fatalf("the proof checked %d events of 5", p.Events())
	}
	// Without the restore the same log is not recorded.
	p, err = checkOnAMachine(o.Seed, o.Log, nil)
	notBorneOut(t, "the same log, with no restore an owner approved", p, err)
}

// (d): somebody who was an owner before the last change, and is not now,
// approves nothing.
func TestAnApprovalByAnOwnerTheLastChangeRemovedIsRefused(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	p, err := checkOnAMachine(o.Seed, o.Log, o.ApprovedBy(o.A, o.Log))
	notBorneOut(t, "approved by A, whom the last change removed", p, err)
}

// (a): a log cut short before a later ownership change is not the one the
// witnesses hold. Cut short, it is a whole hand-over in itself, and A is an
// owner in it, so it is only the witnesses' longer log that refuses it.
func TestALogCutShortBeforeALaterOwnershipChangeIsRefused(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	p, err := checkOnAMachine(o.Seed, o.HandedOver, o.ApprovedBy(o.A, o.Log))
	notBorneOut(t, "a log cut short before B joined and A left", p, err)

	// Where the witnesses held no more, the same short log would stand: it is
	// the longer log, not the short one's shape, that refuses it.
	if p, err := checkOnAMachine(o.Seed, o.HandedOver, o.ApprovedBy(o.A, o.HandedOver)); err != nil || !p.HandedOver() {
		t.Fatalf("the short log, where the witnesses held only it: %v", err)
	}

	// Nor is a log the witnesses did not receipt to their threshold theirs.
	h := o.ApprovedBy(o.B, o.Log)
	for said, rs := range h.Receipts {
		h.Receipts[said] = rs[:1]
	}
	p, err = checkOnAMachine(o.Seed, o.Log, h)
	notBorneOut(t, "a log one of its two witnesses receipted", p, err)
}

// (d): a backup whose log hands the keys to an outsider, approved by that
// outsider, is refused, because the log names A as the owner and not the
// outsider. The outsider anchoring the hand-over in its own log does not make
// it an owner.
func TestAHandOverApprovedBySomebodyTheLogDoesNotNameAnOwnerIsRefused(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	outsiderChain, outsiderKeys := foundingprooftest.Of(seedOf(45)), foundingprooftest.Of(seedOf(46))
	outsider := foundingprooftest.Founded(outsiderChain, false)
	m1, _ := o.Machine.Key(1)
	x0, _ := outsiderKeys.Key(0)
	x1, _ := outsiderKeys.Key(1)
	l := foundingprooftest.FoundedWitnessedAndOwned(o.Machine, o.Witnesses, o.A).
		RotateNamingOwners([]string{o.Machine.Public(1), outsiderKeys.Public(0)}, []string{outsiderKeys.Commitment(1)}, 2,
			nil, foundingprooftest.Signature{Seed: m1, At: 0}, foundingprooftest.Signature{Seed: x0, At: 1, CurrentOnly: true}).
		RotateNamingOwners([]string{outsiderKeys.Public(1)}, []string{outsiderKeys.Commitment(2)}, 1, nil,
			foundingprooftest.Signature{Seed: x1, At: 0})
	outsider.Anchor(l, 1, outsiderChain, 0)
	p, err := checkOnAMachine(o.Seed, l, o.ApprovedBy(outsider, l))
	notBorneOut(t, "keys handed to an outsider, approved by the outsider", p, err)
}

// (b): a log whose machine keys the stored seed does not make is refused,
// whoever approves it and however well its witnesses hold it.
func TestAHandOverWhoseMachineKeysTheSeedDoesNotMakeIsRefused(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	p, err := checkOnAMachine(seedOf(47), o.Log, o.ApprovedBy(o.B, o.Log))
	mustRefuseTheLog(t, "another seed, approved by a present owner", p, err)
}

// (a): each receipt proves itself against the witness keys the log designates.
// A receipt signed by a key the log does not name, or a second receipt from
// the one witness that did sign, does not stand in for the witness that did
// not.
func TestOnlyReceiptsFromEachDesignatedWitnessOnceCount(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	if p, err := checkOnAMachine(o.Seed, o.Log, o.ApprovedBy(o.B, o.Log)); err != nil || !p.Holds() {
		t.Fatalf("with every witness's receipt: %v", err)
	}
	stranger := foundingprooftest.WitnessesOf(0x60, 1)
	strangers := o.Log.Receipts(stranger)

	undesignated := o.ApprovedBy(o.B, o.Log)
	twice := o.ApprovedBy(o.B, o.Log)
	for said, rs := range undesignated.Receipts {
		undesignated.Receipts[said] = append(rs[:1:1], strangers[said]...)
		twice.Receipts[said] = append(rs[:1:1], rs[0])
	}
	t.Run("a key the log does not name", func(t *testing.T) {
		p, err := checkOnAMachine(o.Seed, o.Log, undesignated)
		notBorneOut(t, "one designated witness's receipt and one from a key the log does not name", p, err)
	})
	t.Run("one witness twice", func(t *testing.T) {
		p, err := checkOnAMachine(o.Seed, o.Log, twice)
		notBorneOut(t, "one witness's receipt sent twice", p, err)
	})
}
