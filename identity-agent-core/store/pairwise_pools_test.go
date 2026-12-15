package store

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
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
// one definition, and this checks that allocation actually uses it. A pool
// that holds one key at a fixed place allocates nothing, and its place is
// checked against its base by TestAOnePlacePoolHandsOutNoIndex.
func TestAPoolIsAllocatedFromTheBaseItIsReadFrom(t *testing.T) {
	for _, pool := range []string{"delegated-identity", "post-quantum-prerotation"} {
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

// everyPoolWithARange is every pool PoolBase knows, read from its table so
// that a pool added there is tested here too.
func everyPoolWithARange() []string {
	out := make([]string, 0, len(poolBases))
	for pool := range poolBases {
		out = append(out, pool)
	}
	sort.Strings(out)
	return out
}

// allocator is what both stores have in common for this test.
type allocator interface {
	AllocateNextRelationshipIndex(namespace string) (int, error)
}

// No two pools in either store hand out the same index, and each pool's
// indices stay in its own range, including a file store opened on counters
// written when that store started every pool but one at 1.
func TestNoTwoPoolsInEitherStoreHandOutTheSameIndex(t *testing.T) {
	// The ranges themselves are apart: every base is different, so a pool's
	// first index is never another pool's.
	bases := map[int]string{}
	for _, pool := range everyPoolWithARange() {
		base, err := PoolBase(pool)
		if err != nil {
			t.Fatalf("%s has no base: %v", pool, err)
		}
		if other, clash := bases[base]; clash {
			t.Fatalf("pools %q and %q both start at %d", pool, other, base)
		}
		bases[base] = pool
	}

	sqlite, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("store unavailable: %v", err)
	}
	defer sqlite.Close()

	fresh, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Counters as the file store wrote them before every pool had its own
	// range: the pools without a hard-coded start began at 1.
	beforeDir := t.TempDir()
	before := `{"contacts": 4, "login": 1000003, "machines": 2000001,
		"delegated-identity": 3, "post-quantum-prerotation": 2, "record": 2}`
	if err := os.WriteFile(beforeDir+"/counters.json", []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	opened, err := NewFileStore(beforeDir)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		store allocator
	}{{"sqlite store", sqlite}, {"new file store", fresh}, {"file store from before", opened}} {
		seen := map[int]string{}
		for _, pool := range everyPoolWithARange() {
			if allocatable(pool) != nil {
				continue
			}
			base, _ := PoolBase(pool)
			for i := 0; i < 3; i++ {
				idx, err := tc.store.AllocateNextRelationshipIndex(pool)
				if err != nil {
					t.Fatalf("%s: allocating in %s: %v", tc.name, pool, err)
				}
				if other, clash := seen[idx]; clash {
					t.Fatalf("%s: pools %q and %q both allocated index %d, so both "+
						"derive the same key for unrelated purposes", tc.name, pool, other, idx)
				}
				seen[idx] = pool
				for otherBase, otherPool := range bases {
					if otherBase > base && idx >= otherBase {
						t.Fatalf("%s: %s allocated %d, inside %s's range from %d",
							tc.name, pool, idx, otherPool, otherBase)
					}
				}
				if idx < base {
					t.Fatalf("%s: %s allocated %d, below its base %d", tc.name, pool, idx, base)
				}
			}
		}
	}
}

// A file store opened on a counter already past its base carries on from it:
// an index the pool handed out is never handed out again.
func TestAFileStoreNeverReissuesAStoredIndex(t *testing.T) {
	dir := t.TempDir()
	base, _ := PoolBase("delegated-identity")
	counters, _ := json.Marshal(map[string]int{"delegated-identity": base + 7})
	if err := os.WriteFile(dir+"/counters.json", counters, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.AllocateNextRelationshipIndex("delegated-identity")
	if err != nil {
		t.Fatal(err)
	}
	if got != base+7 {
		t.Fatalf("allocated %d, want %d: the stored counter was not carried on from", got, base+7)
	}
	// And the counter survives a reopen.
	again, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if next, _ := again.AllocateNextRelationshipIndex("delegated-identity"); next != base+8 {
		t.Fatalf("after reopening, allocated %d, want %d", next, base+8)
	}
}

// A pool that holds one key at a fixed place hands out no index in either
// store: the first index it handed out would be that place, and derive the
// key already held there a second time. Its place is its base, and only such
// a pool has one.
func TestAOnePlacePoolHandsOutNoIndex(t *testing.T) {
	sqlite, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("store unavailable: %v", err)
	}
	defer sqlite.Close()
	file, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for pool := range onePlacePools {
		place, err := ThePlaceOf(pool)
		if err != nil {
			t.Fatalf("%s has no one place: %v", pool, err)
		}
		if base, _ := PoolBase(pool); place != base {
			t.Fatalf("%s's place is %d, want its base %d", pool, place, base)
		}
		for name, s := range map[string]allocator{"sqlite store": sqlite, "file store": file} {
			idx, err := s.AllocateNextRelationshipIndex(pool)
			if !errors.Is(err, ErrOnePlacePool) {
				t.Errorf("%s: %s handed out %d (%v), and %d is the place its one key is derived at",
					name, pool, idx, err, place)
			}
		}
	}
	for _, pool := range everyPoolWithARange() {
		if allocatable(pool) == nil {
			if _, err := ThePlaceOf(pool); err == nil {
				t.Errorf("%s allocates its indexes, yet a fixed place in it was given out", pool)
			}
		}
	}
}
