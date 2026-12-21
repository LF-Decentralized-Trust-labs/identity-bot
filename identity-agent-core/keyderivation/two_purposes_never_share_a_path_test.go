package keyderivation

import (
	"bytes"
	"testing"
)

// aContextFor is an input each purpose accepts.
func aContextFor(p Purpose) []byte {
	switch p {
	case NamedParty, OrganisationOwner:
		return []byte("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")
	case Asset:
		return []byte("0123456789abcdef0123456789abcdef")
	case RelayEnrolment:
		return []byte("private:https://relay.example")
	}
	return bytes.Repeat([]byte{7}, RandomContextSize)
}

// Every path is on this contract's tree, never the earlier one an identity's
// own keys and older relationships are on, and its fourth step is its
// purpose. So two purposes, a contact's and a named party's among them, never
// make the same key from one root whatever their instance and context, and
// no key made here is a key of the earlier tree.
func TestTwoPurposesNeverShareAPath(t *testing.T) {
	purposes := []Purpose{Contact, NamedParty, Asset, RelayEnrolment, Witnessing, LogSigner, OrganisationOwner, MachineOwner}
	seen := map[uint32]Purpose{}
	for _, p := range purposes {
		path, err := Path(p, 0, aContextFor(p), Ed25519, 0)
		if err != nil {
			t.Fatalf("purpose %d: %v", p, err)
		}
		if path[0] != 44+tick || path[1] != 0+tick || path[2] != Scheme+tick {
			t.Fatalf("purpose %d is not on this contract's tree: %x", p, path[:3])
		}
		if path[3] != uint32(p)+tick {
			t.Fatalf("purpose %d's fourth step is %x", p, path[3])
		}
		if other, clash := seen[path[3]]; clash {
			t.Fatalf("purposes %d and %d share the fourth step", p, other)
		}
		seen[path[3]] = p
	}
	// Every purpose the contract defines is in the list above.
	for _, p := range []Purpose{0, Purpose(len(purposes) + 1)} {
		if err := Check(p, 0, aContextFor(p), Ed25519, 0); err == nil {
			t.Fatalf("purpose %d is defined and not checked here", p)
		}
	}
}
