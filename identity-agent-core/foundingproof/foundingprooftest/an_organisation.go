package foundingprooftest

import (
	"bytes"

	"identity-agent-core/foundingproof"
)

func seedOf(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

// Organisation is a machine's identity, founded by its own seed with two
// witnesses and owner A, whose keys went to A, and whose owners then changed
// twice: B joined, then A left.
type Organisation struct {
	Seed      []byte
	Machine   Chain
	Witnesses []Witness
	// A and B are the owners' own identities; AKeys and BKeys the keys each
	// holds in the organisation's key list.
	A, B         *Log
	AKeys, BKeys Chain
	// HandedOver is the log once the keys are A's alone (three events), and
	// Log the whole of it, after both ownership changes (five).
	HandedOver, Log *Log
}

// AnOrganisationHandedOverThenChangedTwice is that organisation.
func AnOrganisationHandedOverThenChangedTwice() *Organisation {
	o := &Organisation{Seed: seedOf(40), Witnesses: WitnessesOf(0x50, 2)}
	o.Machine = Of(o.Seed)
	aChain, bChain := Of(seedOf(41)), Of(seedOf(43))
	o.AKeys, o.BKeys = Of(seedOf(42)), Of(seedOf(44))
	o.A, o.B = Founded(aChain, false), Founded(bChain, false)

	m1, _ := o.Machine.Key(1)
	a0, _ := o.AKeys.Key(0)
	a1, _ := o.AKeys.Key(1)
	a2, _ := o.AKeys.Key(2)
	b1, _ := o.BKeys.Key(1)
	// Every establishment event names every owner (ADR-087 Amendment 6,
	// rule 7).
	l := FoundedWitnessedAndOwned(o.Machine, o.Witnesses, o.A).
		// 1: the hand-over. The machine's next key, signed, beside A's.
		RotateNamingOwners([]string{o.Machine.Public(1), o.AKeys.Public(0)}, []string{o.AKeys.Commitment(1)}, 2, []*Log{o.A},
			Signature{Seed: m1, At: 0}, Signature{Seed: a0, At: 1, CurrentOnly: true}).
		// 2: A's keys alone.
		RotateNamingOwners([]string{o.AKeys.Public(1)}, []string{o.AKeys.Commitment(2)}, 1, []*Log{o.A},
			Signature{Seed: a1, At: 0})
	o.HandedOver = l.Upto(3)
	// 3: B joins. 4: A leaves.
	l.RotateNamingOwners([]string{o.AKeys.Public(2), o.BKeys.Public(0)},
		// B's next first, so that B's key signs the next change at the place
		// it was committed at.
		[]string{o.BKeys.Commitment(1), o.AKeys.Commitment(3)}, 1, []*Log{o.A, o.B},
		Signature{Seed: a2, At: 0}).
		RotateNamingOwners([]string{o.BKeys.Public(1)}, []string{o.BKeys.Commitment(2)}, 1,
			[]*Log{o.B}, Signature{Seed: b1, At: 0})
	o.Log = l
	// Each owner anchors the event it entered by: A the founding, B the
	// change that brought it in.
	o.A.Anchor(o.Log, 0, aChain, 0)
	o.B.Anchor(o.Log, 3, bChain, 0)
	return o
}

// ApprovedBy is the evidence of a restore that owner approved, where the
// witnesses hold witnessed and receipted every event of it.
func (o *Organisation) ApprovedBy(owner *Log, witnessed *Log) *foundingproof.HandOver {
	return &foundingproof.HandOver{Witnessed: witnessed.Events, Receipts: witnessed.Receipts(o.Witnesses),
		Approver: owner.AID, ApproverLog: owner.Events}
}
