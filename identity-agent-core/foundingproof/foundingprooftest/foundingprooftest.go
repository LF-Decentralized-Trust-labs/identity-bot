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
	AID    string
	Events []drivers.SignedEventBytes
	saids  []string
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
