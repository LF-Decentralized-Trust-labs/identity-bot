package server

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// What the witnessed log beyond a backup says of the identity's keys: moved
// from the seed's to other keys by a rotation the seed's next key signed
// (keys_moved_since_this_backup), or held by somebody else with no such move
// (duplicity).
func TestKeysMovedSinceABackupAreToldFromDuplicity(t *testing.T) {
	seed := bytes.Repeat([]byte{21}, 64)
	path := backup.OwnKeyPath{}
	identity := &store.IdentityState{KeyGeneration: 0}
	classical := func(g int) string {
		child, err := path.SigningSeed(seed, g)
		if err != nil {
			t.Fatal(err)
		}
		return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey))
	}
	postQuantum := func(g int) string {
		pqSeed, err := path.PostQuantumSeed(seed, g)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := iacrypto.PostQuantumNextKeyFromSeed(pqSeed)
		if err != nil {
			t.Fatal(err)
		}
		return pq.Verkey
	}
	other := func(b byte) string {
		return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)).Public().(ed25519.PublicKey))
	}
	rot := func(sn string, keys ...string) map[string]interface{} {
		return recordOf(t, map[string]any{"t": "rot", "s": sn, "d": "Erot" + sn, "k": keys})
	}
	s := &CoreServer{}
	judge := func(beyond ...map[string]interface{}) error {
		return s.keysAreThisSeeds(identity, beyond, [][]byte{seed})
	}
	isMoved := func(what string, err error, at int) {
		t.Helper()
		var moved *recovery.ErrKeysMovedSinceBackup
		if !errors.As(err, &moved) || moved.At != at {
			t.Fatalf("%s: %v, want the keys moved at %d", what, err, at)
		}
	}
	isDuplicity := func(what string, err error) {
		t.Helper()
		var dup *recovery.ErrDuplicitousHistory
		if !errors.As(err, &dup) {
			t.Fatalf("%s: %v, want duplicity", what, err)
		}
	}

	if err := judge(rot("1", classical(1)), rot("2", classical(2), postQuantum(1))); err != nil {
		t.Fatalf("the seed's own rotations: %v", err)
	}
	isMoved("the seed's next key beside another, then the other alone",
		judge(rot("1", classical(1), other(7)), rot("2", other(8))), 1)
	isDuplicity("another key, with no move the seed's key signed", judge(rot("1", other(8))))
	// A move undone by a rotation naming the seed's keys alone is no move:
	// a later key the seed does not make is somebody else's.
	isDuplicity("a move, then the seed's keys alone, then another key",
		judge(rot("1", classical(1), other(7)), rot("2", classical(2)), rot("3", other(8))))
	// The post-quantum key the seed committed beside its own is the seed's:
	// it starts no move.
	isDuplicity("the seed's keys with its post-quantum key, then another key",
		judge(rot("1", classical(1), postQuantum(0)), rot("2", other(8))))
}
