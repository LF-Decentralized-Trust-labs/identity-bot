// Package foundingprooftest builds real, signed key logs for tests of the
// check an identity record is first written behind: an identity founded with
// the keys a root seed derives, rotated, shared with owners and handed over
// to them. Every event is built and signed as the engine's are, so what a
// test proves it proves of a log that verifies.
package foundingprooftest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ownkeys"
)

// Chain is the line of an identity's own keys one root seed derives.
type Chain struct {
	Seed []byte
	Path ownkeys.Path
}

// Of is the chain a seed derives for an identity founded on the device that
// holds its recovery words: index 0, no founding salt.
func Of(seed []byte) Chain { return Chain{Seed: seed} }

// Key is the signing seed and public key of generation g.
func (c Chain) Key(g int) ([]byte, string) {
	child, err := c.Path.SigningSeed(c.Seed, g)
	if err != nil {
		panic(err)
	}
	return child, iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey))
}

// Public is the public key of generation g.
func (c Chain) Public(g int) string {
	_, pub := c.Key(g)
	return pub
}

// Commitment is the next-key digest that commits to generation g.
func (c Chain) Commitment(g int) string {
	d, err := iacrypto.NextKeyDigest(c.Public(g))
	if err != nil {
		panic(err)
	}
	return d
}

// PostQuantumCommitment is the post-quantum digest the chain commits beside
// the classical commitment an event at generation g makes.
func (c Chain) PostQuantumCommitment(g int) string {
	seed, err := c.Path.PostQuantumSeed(c.Seed, g)
	if err != nil {
		panic(err)
	}
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	return pq.Digest
}

// Signature is one signature over an event: by the key with signing seed
// Seed, which sits at place At of the event's key list. CurrentOnly marks a
// key the prior event did not commit to.
type Signature struct {
	Seed        []byte
	At          int
	CurrentOnly bool
}

// Log is a key log being built, in order.
type Log struct {
	AID       string
	Events    []drivers.SignedEventBytes
	saids     []string
	witnesses []string
}

func signed(raw []byte, sigs []Signature) drivers.SignedEventBytes {
	out := drivers.SignedEventBytes{RawB64: base64.StdEncoding.EncodeToString(raw)}
	for _, s := range sigs {
		at := keri.SamePlace(s.At)
		if s.CurrentOnly {
			at = keri.SignaturePlace{Index: s.At, CurrentOnly: true}
		}
		qb64, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(s.Seed), raw), at)
		if err != nil {
			panic(err)
		}
		out.Sigs = append(out.Sigs, qb64)
	}
	return out
}

func threshold(n int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf("%q", fmt.Sprintf("%x", n)))
}

// Founded is the log of an identity founded with generation 0 of c,
// committing to generation 1, and to the post-quantum key beside it where
// withPostQuantum is set. It is signed with generation 0.
func Founded(c Chain, withPostQuantum bool) *Log {
	next := []string{c.Commitment(1)}
	if withPostQuantum {
		next = append(next, c.PostQuantumCommitment(0))
	}
	return FoundedCommittingTo(c, next)
}

// FoundedCommittingTo is Founded with the next-key digests given.
func FoundedCommittingTo(c Chain, next []string) *Log {
	seed, pub := c.Key(0)
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{pub}, NextDigests: next,
		Isith: threshold(1), Nsith: threshold(1), Derivation: string(keri.DerivationSelfAddressing)})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	return &Log{AID: ev.Identifier, Events: []drivers.SignedEventBytes{signed(raw, []Signature{{Seed: seed}})},
		saids: []string{ev.SAID}}
}

// FoundedNaming is the log of an identity founded naming keys, any one of
// which signs, committing to next, signed by sigs. The founding seed's key
// need not be among them.
func FoundedNaming(c Chain, keys, next []string, sigs ...Signature) *Log {
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: keys, NextDigests: next,
		Isith: threshold(1), Nsith: threshold(1), Derivation: string(keri.DerivationSelfAddressing)})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	return &Log{AID: ev.Identifier, Events: []drivers.SignedEventBytes{signed(raw, sigs)}, saids: []string{ev.SAID}}
}

// Rotate adds a rotation naming keys, committing to next, signed by sigs,
// where signersNeeded of the keys must sign.
func (l *Log) Rotate(keys, next []string, signersNeeded int, sigs ...Signature) *Log {
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: l.AID, Keys: keys, PriorSAID: l.saids[len(l.saids)-1],
		SN: len(l.Events), NextDigests: next, Isith: threshold(signersNeeded), Nsith: threshold(1)})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	l.Events = append(l.Events, signed(raw, sigs))
	l.saids = append(l.saids, ev.SAID)
	return l
}

// RotateOwn adds the rotation an identity makes with its own next key: it
// reveals generation g of c and commits to generation g+1.
func (l *Log) RotateOwn(c Chain, g int) *Log {
	seed, pub := c.Key(g)
	return l.Rotate([]string{pub}, []string{c.Commitment(g + 1)}, 1, Signature{Seed: seed})
}

// Raw is the bytes of event i.
func (l *Log) Raw(i int) []byte {
	raw, _ := base64.StdEncoding.DecodeString(l.Events[i].RawB64)
	return raw
}

// A witnessed, owned log: the shape of an organisation's Identity Agent that
// a restore by an owner's approval brings back. Its founding names witnesses
// and an owner, each ownership change carries owner seals, and each owner has
// a log of its own that anchors the event it entered by.

// Witness is one witness, by its signing seed.
type Witness struct{ Seed []byte }

// AID is the witness's identifier: its key, which cannot rotate.
func (w Witness) AID() string {
	return iacrypto.NonTransferableAIDQB64(ed25519.NewKeyFromSeed(w.Seed).Public().(ed25519.PublicKey))
}

// WitnessesOf is n witnesses, from seeds that begin with b.
func WitnessesOf(b byte, n int) []Witness {
	out := make([]Witness, n)
	for i := range out {
		seed := make([]byte, ed25519.SeedSize)
		seed[0], seed[1] = b, byte(i+1)
		out[i] = Witness{Seed: seed}
	}
	return out
}

func aidsOf(ws []Witness) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.AID()
	}
	return out
}

// OwnerSeal is the seal by which an identity's log names owner, whose log is
// l: the core's own owner seal (drivers.OwnerSeal), naming the owner's
// inception.
func OwnerSeal(l *Log) json.RawMessage {
	seal, err := drivers.OwnerSeal(l.AID)
	if err != nil {
		panic(err)
	}
	return seal
}

// FoundedWitnessedAndOwned is the log of an identity founded with generation
// 0 of c, committing to generation 1, naming witnesses (every one of which
// must receipt) and the owners whose logs are given.
func FoundedWitnessedAndOwned(c Chain, witnesses []Witness, owners ...*Log) *Log {
	seed, pub := c.Key(0)
	toad := len(witnesses)
	var seals []json.RawMessage
	for _, o := range owners {
		seals = append(seals, OwnerSeal(o))
	}
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{pub}, NextDigests: []string{c.Commitment(1)},
		Witnesses: aidsOf(witnesses), Toad: &toad, Data: seals,
		Isith: threshold(1), Nsith: threshold(1), Derivation: string(keri.DerivationSelfAddressing)})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	return &Log{AID: ev.Identifier, Events: []drivers.SignedEventBytes{signed(raw, []Signature{{Seed: seed}})},
		saids: []string{ev.SAID}, witnesses: aidsOf(witnesses)}
}

// RotateNamingOwners is Rotate for a witnessed log, keeping its witnesses and
// carrying owners' seals: an ownership change where owners are given, and a
// rotation that leaves the owners as they were where none are.
func (l *Log) RotateNamingOwners(keys, next []string, signersNeeded int, owners []*Log, sigs ...Signature) *Log {
	toad := len(l.witnesses)
	var seals []json.RawMessage
	for _, o := range owners {
		seals = append(seals, OwnerSeal(o))
	}
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: l.AID, Keys: keys, PriorSAID: l.saids[len(l.saids)-1],
		SN: len(l.Events), NextDigests: next, Isith: threshold(signersNeeded), Nsith: threshold(1),
		PriorWitnesses: l.witnesses, Toad: &toad, Data: seals})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	l.Events = append(l.Events, signed(raw, sigs))
	l.saids = append(l.saids, ev.SAID)
	return l
}

// Anchor adds to an owner's log an interaction that seals event sn of the
// identity whose log is of, signed with generation g of c, the owner's own
// key in force.
func (l *Log) Anchor(of *Log, sn int, c Chain, g int) *Log {
	seal, err := drivers.EventSeal(of.AID, fmt.Sprintf("%x", sn), of.saids[sn])
	if err != nil {
		panic(err)
	}
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: l.AID, PriorSAID: l.saids[len(l.saids)-1],
		SN: len(l.Events), Data: []json.RawMessage{seal}})
	if err != nil {
		panic(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		panic(err)
	}
	seed, _ := c.Key(g)
	l.Events = append(l.Events, signed(raw, []Signature{{Seed: seed}}))
	l.saids = append(l.saids, ev.SAID)
	return l
}

// Receipts are receipts of every event of the log by every witness it
// names, keyed by event digest, as a witnessed log is read.
func (l *Log) Receipts(witnesses []Witness) map[string][]drivers.WitnessReceipt {
	out := map[string][]drivers.WitnessReceipt{}
	for i := range l.Events {
		raw := l.Raw(i)
		for at, w := range witnesses {
			sig, err := drivers.SignEventReceipt(raw, w.Seed, at)
			if err != nil {
				panic(err)
			}
			out[l.saids[i]] = append(out[l.saids[i]], drivers.WitnessReceipt{WitnessAID: w.AID(), CesrSignature: sig})
		}
	}
	return out
}

// Upto is the first n events of the log, as a copy cut short there.
func (l *Log) Upto(n int) *Log {
	return &Log{AID: l.AID, Events: append([]drivers.SignedEventBytes(nil), l.Events[:n]...),
		saids: append([]string(nil), l.saids[:n]...), witnesses: l.witnesses}
}
