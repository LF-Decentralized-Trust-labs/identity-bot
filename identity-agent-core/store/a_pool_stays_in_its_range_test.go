package store

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"identity-agent-core/ownkeys"
)

// A pool that has handed out every index in its range hands out no more, in
// either store: the next index would be the first of the pool above it, and
// derive the key that pool's first relationship holds.
func TestAPoolThatHasHandedOutItsRangeHandsOutNoMore(t *testing.T) {
	for _, pool := range everyPoolWithARange() {
		if allocatable(pool) != nil {
			continue
		}
		end, err := theEndOf(pool)
		if err != nil {
			t.Fatal(err)
		}
		base, _ := PoolBase(pool)
		for otherPool, otherBase := range poolBases {
			if otherBase > base && otherBase < end {
				t.Fatalf("%s ends at %d, past %s's base %d", pool, end, otherPool, otherBase)
			}
		}

		sqlite, err := NewSQLiteStore(t.TempDir())
		if err != nil {
			t.Skipf("store unavailable: %v", err)
		}
		if _, err := sqlite.AllocateNextRelationshipIndex(pool); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlite.db.Exec(`UPDATE relationship_counters SET next_index = ? WHERE namespace = ?`, end-1, pool); err != nil {
			t.Fatal(err)
		}
		if idx, err := sqlite.AllocateNextRelationshipIndex(pool); err != nil || idx != end-1 {
			t.Fatalf("sqlite store: the last index of %s was not handed out: %d, %v", pool, idx, err)
		}
		if idx, err := sqlite.AllocateNextRelationshipIndex(pool); !errors.Is(err, ErrPoolIsFull) {
			t.Fatalf("sqlite store: %s handed out %d (%v), the first index of the pool above it", pool, idx, err)
		}
		sqlite.Close()

		dir := t.TempDir()
		if err := os.WriteFile(dir+"/counters.json", []byte(fmt.Sprintf(`{%q: %d}`, pool, end-1)), 0600); err != nil {
			t.Fatal(err)
		}
		file, err := NewFileStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		if idx, err := file.AllocateNextRelationshipIndex(pool); err != nil || idx != end-1 {
			t.Fatalf("file store: the last index of %s was not handed out: %d, %v", pool, idx, err)
		}
		if idx, err := file.AllocateNextRelationshipIndex(pool); !errors.Is(err, ErrPoolIsFull) {
			t.Fatalf("file store: %s handed out %d (%v), the first index of the pool above it", pool, idx, err)
		}
	}
}

// The highest pool has no pool above it, so its range ends one pool's width
// past its base; every other pool's ends at the base of the next. Only one
// pool hands out indexes today, so this checks every pool's end directly.
func TestEveryPoolEndsWhereTheNextBegins(t *testing.T) {
	highest, highestBase := "", 0
	for pool, base := range poolBases {
		if base > highestBase {
			highest, highestBase = pool, base
		}
	}
	for pool, base := range poolBases {
		end, err := theEndOf(pool)
		if err != nil {
			t.Fatal(err)
		}
		want := base + poolWidth
		if pool != highest {
			want = 0
			for _, other := range poolBases {
				if other > base && (want == 0 || other < want) {
					want = other
				}
			}
		}
		if end != want || end <= base {
			t.Errorf("%s (base %d) ends at %d, want %d", pool, base, end, want)
		}
		if err := withinItsRange(pool, end); !errors.Is(err, ErrPoolIsFull) {
			t.Errorf("%s: index %d, its end, is not refused (%v)", pool, end, err)
		}
		if err := withinItsRange(pool, end-1); err != nil {
			t.Errorf("%s: index %d, its last, is refused: %v", pool, end-1, err)
		}
	}
}

// The post-quantum pool's one place is the branch an identity's own
// post-quantum next keys are made at, so nothing may be handed out from it.
func TestThePostQuantumPoolsPlaceIsTheOwnPostQuantumBranch(t *testing.T) {
	place, err := ThePlaceOf("post-quantum-prerotation")
	if err != nil {
		t.Fatal(err)
	}
	if place != ownkeys.PostQuantumBranch {
		t.Fatalf("the post-quantum pool's place is %d, the identity's post-quantum branch %d", place, ownkeys.PostQuantumBranch)
	}
}
