// Package storetest founds an identity in a store for a test, the way a
// device founds one: from a root seed, with a key log that verifies, recorded
// behind its proof. A test that backs such an identity up and restores it
// takes the same checks a person's own identity does, the archive's signature
// by its identity included.
package storetest

import (
	"fmt"
	"time"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/store"
)

// Founded is an identity a test founded in a store from a root seed.
type Founded struct {
	// AID is the identity's identifier: the digest of its founding event.
	AID string
	// Chain is the line of the identity's own keys the seed derives.
	Chain foundingprooftest.Chain
	// Log is the identity's key log, as it was stored.
	Log *foundingprooftest.Log
}

// Found founds an identity from seed, as a person's own is founded (one key,
// the seed's, committing to the seed's next), and records it in st with its
// key log, on a device of kind.
func Found(st store.Store, kind devicekind.Kind, seed []byte) (*Founded, error) {
	chain := foundingprooftest.Of(seed)
	return Record(st, kind, seed, chain, foundingprooftest.Founded(chain, false))
}

// Record records in st the identity whose key log is l, which seed makes the
// key in force of, on a device of kind: its events, then its first identity
// record behind the proof (store.RecordFirstIdentity).
func Record(st store.Store, kind devicekind.Kind, seed []byte, chain foundingprooftest.Chain, l *foundingprooftest.Log) (*Founded, error) {
	for _, ev := range EventsOf(l) {
		if err := st.SaveEvent(ev); err != nil {
			return nil, fmt.Errorf("save event %d: %w", ev.SequenceNumber, err)
		}
	}
	proof, err := foundingproof.Check(foundingproof.Inputs{Kind: kind, Seed: seed, AID: l.AID, Log: l.Events,
		Index: chain.Path.Index, Salt: chain.Path.Salt})
	if err != nil {
		return nil, err
	}
	state := store.IdentityState{AID: l.AID, Created: time.Now().UTC().Format(time.RFC3339), EventCount: len(l.Events)}
	if err := st.RecordFirstIdentity(state, proof); err != nil {
		return nil, err
	}
	return &Founded{AID: l.AID, Chain: chain, Log: l}, nil
}

// EventsOf is a key log as a store keeps it.
func EventsOf(l *foundingprooftest.Log) []store.EventRecord {
	out := make([]store.EventRecord, 0, len(l.Events))
	for i, ev := range l.Events {
		kind := "rot"
		if i == 0 {
			kind = "icp"
		}
		out = append(out, store.EventRecord{AID: l.AID, SequenceNumber: i, EventType: kind, EventJSON: string(l.Raw(i)),
			RawBytesB64: ev.RawB64, Signatures: ev.Sigs, CesrSignature: ev.Sigs[0], Timestamp: "2026-12-01T00:00:00Z"})
	}
	return out
}

// OwnKey answers the signing seed of the identity's key at generation g, as
// backup.LogSigner asks for it.
func (f *Founded) OwnKey(g int) func() ([]byte, error) {
	return func() ([]byte, error) {
		seed, _ := f.Chain.Key(g)
		return seed, nil
	}
}
