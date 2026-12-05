package store

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Two pools must never hand out the same index.
//
// Every pairwise key is derived from one root seed and an index, so two pools
// starting at the same number produce the SAME KEY for unrelated relationships
// — and two parties holding keys derived from one secret can discover they are
// the same person, which is exactly what a pairwise identifier prevents.
//
// This is not hypothetical. Adding the machines pool without its own range
// immediately minted an identifier identical to one already in use.
func TestPoolsDoNotHandOutTheSameIndex(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("store unavailable: %v", err)
	}
	defer s.Close()

	seen := map[int]string{}
	for _, pool := range []string{"delegated-identity"} {
		for i := 0; i < 3; i++ {
			idx, err := s.AllocateNextRelationshipIndex(pool)
			if err != nil {
				t.Fatalf("allocating in %s: %v", pool, err)
			}
			if other, clash := seen[idx]; clash {
				t.Fatalf("pool %q and pool %q both allocated index %d, so both derive "+
					"the SAME key — two relationships that must never be linkable "+
					"would share a secret", pool, other, idx)
			}
			seen[idx] = pool
		}
	}
}

// A new pool that nobody gave a range to must not silently start at 1 and
// collide with contacts.
func TestAnUnknownPoolDoesNotSilentlyShareTheContactsRange(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("store unavailable: %v", err)
	}
	defer s.Close()

	if _, oErr := s.AllocateNextRelationshipIndex("something-new"); oErr == nil {
		t.Fatal("a pool nobody assigned a range to was allowed, and it starts where " +
			"contacts starts — so its first identity would share a key with the first " +
			"contact, silently and undetectably. Refusing is the point")
	}
}

// Every pool that can be allocated from can also be read back from the same
// base.
//
// Two copies of these numbers would drift, and the failure is silent: a pool
// allocated from one base and read from another finds nothing, and reports an
// identity as belonging to somebody else rather than as missing. So there is
// one definition, and this checks that allocation actually uses it.
func TestAPoolIsAllocatedFromTheBaseItIsReadFrom(t *testing.T) {
	for _, pool := range []string{"delegated-identity", "post-quantum-prerotation", "record"} {
		base, err := PoolBase(pool)
		if err != nil {
			t.Fatalf("%s has no base: %v", pool, err)
		}
		s, serr := NewSQLiteStore(t.TempDir())
		if serr != nil {
			t.Skipf("data store unavailable: %v", serr)
		}
		got, err := s.AllocateNextRelationshipIndex(pool)
		if err != nil {
			t.Fatalf("%s: %v", pool, err)
		}
		if got != base {
			t.Errorf("%s allocates from %d but is read from %d", pool, got, base)
		}
	}
}

// A pool nobody has given a range to is refused by both, identically.
func TestAnUnknownPoolIsRefusedByBoth(t *testing.T) {
	if _, err := PoolBase("toaster"); err == nil {
		t.Error("PoolBase invented a range for a pool nobody assigned one to")
	}
	s, serr := NewSQLiteStore(t.TempDir())
	if serr != nil {
		t.Skipf("data store unavailable: %v", serr)
	}
	if _, err := s.AllocateNextRelationshipIndex("toaster"); err == nil {
		t.Error("allocation invented a range for a pool nobody assigned one to")
	}
}

// The Dart client signs a founding left unsigned by the old /api/inception only
// if its messaging keyset is on the branch that handler allocated, which is
// this pool's base. The client keeps that number as legacyMessagingBranches and
// pins it to this file; a base that moves here fails this test rather than
// silently changing which foundings the client will sign.
func TestTheClientsLegacyMessagingBranchIsThePoolBase(t *testing.T) {
	raw, err := os.ReadFile("../../packages/agent_client/test/support/legacy_founding_golden.json")
	if err != nil {
		t.Fatalf("the client's golden file is unreadable: %v", err)
	}
	var golden struct {
		Base int `json:"messaging_pool_base"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	base, err := PoolBase("messaging-keys")
	if err != nil {
		t.Fatal(err)
	}
	if golden.Base != base {
		t.Errorf("legacy_founding_golden.json says the messaging-keys pool starts at %d, PoolBase says %d", golden.Base, base)
	}
}

// Nothing new is made on the earlier tree: every pool a contact, a sign-in, an
// owner identity, the log signer, the messaging keys, the witnessing key or a
// relay enrolment was once allocated from is refused, whether or not it has a
// counter, and its range is still known so a row made from it is read as before.
func TestNoPoolOfTheEarlierTreeHandsOutAnIndex(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("store unavailable: %v", err)
	}
	defer s.Close()
	for pool := range earlierPools {
		if _, err := PoolBase(pool); err != nil {
			t.Errorf("%s: a row made from it can no longer be read: %v", pool, err)
		}
		if _, err := s.AllocateNextRelationshipIndex(pool); !errors.Is(err, ErrPoolOfTheEarlierTree) {
			t.Errorf("%s handed out an index (%v)", pool, err)
		}
	}
	// The contacts counter exists in every store (migration 18 seeds it).
	if _, err := s.AllocateNextRelationshipIndex("contacts"); err == nil {
		t.Error("the contacts pool, which has a counter, still handed out an index")
	}
}
