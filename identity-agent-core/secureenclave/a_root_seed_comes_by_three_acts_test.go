package secureenclave

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"testing"
)

// Only three acts (ADR-029 Amendment 10, decision 2) put a root seed on a device, and a stored
// seed is never replaced except by the third, which drops what the replaced
// seed made before the new one is stored.

func aMachineThatCanWrapForATest(t *testing.T) string {
	t.Helper()
	r1 := UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} })
	r2 := UseSeedWrapper(xorWrapperForATest{})
	r3 := UseFoundingVerdict(func() FoundingVerdict { return FoundingVerdict{Permitted: true, Platform: "test"} })
	t.Cleanup(func() { r3(); r2(); r1() })
	return t.TempDir()
}

// xorWrapperForATest is a seed wrapper that works and protects nothing.
type xorWrapperForATest struct{}

func (xorWrapperForATest) Available() bool { return true }
func (xorWrapperForATest) Scheme() string  { return "test-wrap" }
func (xorWrapperForATest) Wrap(p []byte) ([]byte, error) {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0xA5
	}
	return out, nil
}
func (w xorWrapperForATest) Unwrap(b []byte) ([]byte, error) { return w.Wrap(b) }

func seedOfBytes(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

func stored(t *testing.T, dir string) []byte {
	t.Helper()
	seed, err := LoadRootSeed(dir)
	if err != nil {
		t.Fatalf("no seed is stored: %v", err)
	}
	return seed
}

// Act 1: a person's seed arrives where none is stored, is recorded as from a
// phrase, changes nothing when it arrives again, and is never replaced.
func TestAPersonsSeedArrivesOnceAndIsNeverReplaced(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	if outcome, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); err != nil || outcome != SeedStored {
		t.Fatalf("a person's seed on a device that holds none: %q %v", outcome, err)
	}
	if !bytes.Equal(stored(t, dir), seedOfBytes(1)) || !SeedCameFromAPhrase(dir) || ThisMachinesOwnSeedIsStored(dir) {
		t.Fatal("the seed is not stored as a person's, recorded as from a phrase")
	}
	if outcome, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); err != nil || outcome != SeedUnchanged {
		t.Fatalf("the same seed again: %q %v", outcome, err)
	}
	if _, err := StoreIdentityRootSeed(dir, seedOfBytes(2)); !errors.Is(err, ErrADifferentSeedIsEstablished) {
		t.Fatalf("another person's seed over the first: %v", err)
	}
	if !bytes.Equal(stored(t, dir), seedOfBytes(1)) {
		t.Fatal("a person's seed was replaced")
	}
	// Nor is it replaced as a machine's own is: acts 2 and 3 leave it alone.
	if made, err := MakeThisMachinesOwnSeed(dir); err != nil || made {
		t.Fatalf("a machine's seed was made over a person's: %v %v", made, err)
	}
	dropped := false
	if _, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(3), func() error { dropped = true; return nil }); !errors.Is(err, ErrADifferentSeedIsEstablished) || dropped {
		t.Fatalf("a restore replaced a person's seed, or dropped what it made: %v, dropped %v", err, dropped)
	}
	if !bytes.Equal(stored(t, dir), seedOfBytes(1)) || !SeedCameFromAPhrase(dir) {
		t.Fatal("a person's seed did not survive the acts that are not for it")
	}
}

// Act 1 never writes over a machine's own seed either: whoever made the seed
// stored, a different one is refused.
func TestAPersonsSeedIsRefusedOverAMachinesOwn(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	if made, err := MakeThisMachinesOwnSeed(dir); err != nil || !made {
		t.Fatalf("a machine's first seed: %v %v", made, err)
	}
	own := stored(t, dir)
	if _, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); !errors.Is(err, ErrADifferentSeedIsEstablished) {
		t.Fatalf("a person's seed over a machine's own: %v", err)
	}
	// Nor the very same bytes: a seed recorded as the machine's is not made
	// a person's by being handed over.
	if _, err := StoreIdentityRootSeed(dir, own); !errors.Is(err, ErrADifferentSeedIsEstablished) {
		t.Fatalf("a machine's own seed handed over as a person's: %v", err)
	}
	if !bytes.Equal(stored(t, dir), own) || !ThisMachinesOwnSeedIsStored(dir) || SeedCameFromAPhrase(dir) {
		t.Fatal("the machine's own seed changed, or is no longer recorded as its own")
	}
}

// Act 2: a machine makes its own seed once, records it as its own, and makes
// none where one is stored.
func TestAMachineMakesItsOwnSeedOnce(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	if ARootSeedIsStored(dir) {
		t.Fatal("a seed is stored before anything made one")
	}
	if made, err := MakeThisMachinesOwnSeed(dir); err != nil || !made {
		t.Fatalf("a machine's first seed: %v %v", made, err)
	}
	first := stored(t, dir)
	if len(first) != 64 || !ThisMachinesOwnSeedIsStored(dir) || SeedCameFromAPhrase(dir) {
		t.Fatalf("the machine's seed is %d bytes, recorded as its own: %v", len(first), ThisMachinesOwnSeedIsStored(dir))
	}
	if made, err := MakeThisMachinesOwnSeed(dir); err != nil || made {
		t.Fatalf("a second seed was made: %v %v", made, err)
	}
	if !bytes.Equal(stored(t, dir), first) {
		t.Fatal("the machine's seed changed at a later start")
	}
	// Two machines do not draw the same seed.
	other := aMachineThatCanWrapForATest(t)
	if _, err := MakeThisMachinesOwnSeed(other); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stored(t, other), first) {
		t.Fatal("two machines made the same seed")
	}
}

// A seed that is stored and cannot be read is never answered by making or
// storing one: that would destroy the only copy of every key it makes.
func TestNoActWritesOverASeedThatCannotBeRead(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	if _, err := MakeThisMachinesOwnSeed(dir); err != nil {
		t.Fatal(err)
	}
	damaged := []byte(`{"v":1,"wrap":"test-wrap","blob":"not base64 at all !!"}`)
	if err := os.WriteFile(rootSeedPath(dir), damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRootSeed(dir); err == nil {
		t.Fatal("the damaged seed reads, so this is not the case under test")
	}
	if made, err := MakeThisMachinesOwnSeed(dir); !errors.Is(err, ErrStoredSeedUnreadable) || made {
		t.Fatalf("a machine made a seed over one it could not read: %v %v", made, err)
	}
	if _, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); !errors.Is(err, ErrStoredSeedUnreadable) {
		t.Fatalf("a person's seed over one that could not be read: %v", err)
	}
	if _, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(2), nil); !errors.Is(err, ErrStoredSeedUnreadable) {
		t.Fatalf("a restore over a seed that could not be read: %v", err)
	}
	if after, _ := os.ReadFile(rootSeedPath(dir)); !bytes.Equal(after, damaged) {
		t.Fatal("the seed file that could not be read was written over")
	}
}

// Act 3: a restored seed takes the place of the machine's own. What the old
// seed made is dropped first, while the old seed is still the one stored, and
// a drop that fails leaves the old seed in place.
func TestARestoredSeedReplacesAMachinesOwnAfterWhatItMadeIsDropped(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	if _, err := MakeThisMachinesOwnSeed(dir); err != nil {
		t.Fatal(err)
	}
	own := stored(t, dir)

	// Refused: nothing is written, and the seed is the machine's still.
	if _, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), func() error {
		return errors.New("something the old seed made could not be dropped")
	}); err == nil {
		t.Fatal("the seed was replaced though what it made was not dropped")
	}
	if !bytes.Equal(stored(t, dir), own) {
		t.Fatal("a refused replacement changed the stored seed")
	}

	var storedAtTheDrop []byte
	outcome, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), func() error {
		storedAtTheDrop = stored(t, dir)
		return nil
	})
	if err != nil || outcome != SeedReplaced {
		t.Fatalf("the restored seed did not take the machine's place: %q %v", outcome, err)
	}
	if !bytes.Equal(storedAtTheDrop, own) {
		t.Fatal("what the old seed made was dropped after the old seed was gone")
	}
	if !bytes.Equal(stored(t, dir), seedOfBytes(9)) || !ThisMachinesOwnSeedIsStored(dir) || SeedCameFromAPhrase(dir) {
		t.Fatal("the restored seed is not stored and recorded as the machine's")
	}
	// The same seed again changes nothing and drops nothing.
	dropped := false
	if outcome, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), func() error { dropped = true; return nil }); err != nil || outcome != SeedUnchanged || dropped {
		t.Fatalf("the same restored seed again: %q %v, dropped %v", outcome, err, dropped)
	}
}

// Act 3 replaces a machine's own seed and nothing else: where no seed is
// stored there is nothing to replace.
func TestARestoreReplacesNoSeedWhereAMachineHoldsNone(t *testing.T) {
	dir := aMachineThatCanWrapForATest(t)
	dropped := false
	if _, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), func() error { dropped = true; return nil }); !errors.Is(err, ErrNoSeedOfThisMachinesOwn) || dropped {
		t.Fatalf("a restore stored a seed where the machine held none: %v, dropped %v", err, dropped)
	}
	if ARootSeedIsStored(dir) {
		t.Fatal("a seed was stored")
	}
}

// A stop between storing a seed and recording where it came from, at each
// act. The seed's own envelope says whose it is, so nothing takes a person's
// seed for a machine's or the reverse, and the record is finished at the next
// start. Until then a person's seed is not said to be from a phrase: of the
// two ways to be wrong it is the one that loses nothing.
func TestAStopBetweenASeedAndItsRecordLosesNothing(t *testing.T) {
	stopAfterTheSeed := func(t *testing.T, act func()) {
		t.Helper()
		betweenTheSeedAndItsRecord = func() { panic("stopped") }
		defer func() { betweenTheSeedAndItsRecord = nil }()
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("the act did not reach the point between the seed and its record")
				}
				seedStoreMu.TryLock()
				seedStoreMu.Unlock()
			}()
			act()
		}()
	}

	t.Run("a person's seed arriving", func(t *testing.T) {
		dir := aMachineThatCanWrapForATest(t)
		stopAfterTheSeed(t, func() { _, _ = StoreIdentityRootSeed(dir, seedOfBytes(1)) })
		if !bytes.Equal(stored(t, dir), seedOfBytes(1)) {
			t.Fatal("the seed stored before the stop is gone")
		}
		if SeedCameFromAPhrase(dir) || ThisMachinesOwnSeedIsStored(dir) {
			t.Fatal("a seed with no record is said to be from a phrase, or the machine's own")
		}
		// A machine's act does not take it for its own.
		if _, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(2), nil); !errors.Is(err, ErrADifferentSeedIsEstablished) {
			t.Fatalf("a person's seed with no record was replaced: %v", err)
		}
		// Another person's seed is refused, and the same one finishes the act.
		if _, err := StoreIdentityRootSeed(dir, seedOfBytes(2)); !errors.Is(err, ErrADifferentSeedIsEstablished) {
			t.Fatalf("another seed over one stored before a stop: %v", err)
		}
		if outcome, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); err != nil || outcome != SeedUnchanged || !SeedCameFromAPhrase(dir) {
			t.Fatalf("the same seed after the stop: %q %v, recorded %v", outcome, err, SeedCameFromAPhrase(dir))
		}
	})
	t.Run("a person's seed arriving, finished at the next start", func(t *testing.T) {
		dir := aMachineThatCanWrapForATest(t)
		stopAfterTheSeed(t, func() { _, _ = StoreIdentityRootSeed(dir, seedOfBytes(1)) })
		if err := FinishRecordingWhereTheSeedCameFrom(dir); err != nil || !SeedCameFromAPhrase(dir) {
			t.Fatalf("the record was not finished at the next start: %v", err)
		}
	})
	t.Run("a machine making its own", func(t *testing.T) {
		dir := aMachineThatCanWrapForATest(t)
		stopAfterTheSeed(t, func() { _, _ = MakeThisMachinesOwnSeed(dir) })
		own := stored(t, dir)
		if !ThisMachinesOwnSeedIsStored(dir) || SeedCameFromAPhrase(dir) {
			t.Fatal("a machine's seed stored before the stop is not known as its own")
		}
		if made, err := MakeThisMachinesOwnSeed(dir); err != nil || made || !bytes.Equal(stored(t, dir), own) {
			t.Fatalf("a second seed was made after the stop: %v %v", made, err)
		}
		if _, err := StoreIdentityRootSeed(dir, seedOfBytes(1)); !errors.Is(err, ErrADifferentSeedIsEstablished) {
			t.Fatalf("a person's seed over a machine's stored before a stop: %v", err)
		}
		if err := FinishRecordingWhereTheSeedCameFrom(dir); err != nil {
			t.Fatal(err)
		}
		if raw, _ := os.ReadFile(seedOriginPath(dir)); string(raw) != SeedIsDeviceLocal {
			t.Fatalf("the record finished at the next start says %q", raw)
		}
	})
	t.Run("a restore replacing a machine's own", func(t *testing.T) {
		dir := aMachineThatCanWrapForATest(t)
		if _, err := MakeThisMachinesOwnSeed(dir); err != nil {
			t.Fatal(err)
		}
		stopAfterTheSeed(t, func() { _, _ = ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), nil) })
		if !bytes.Equal(stored(t, dir), seedOfBytes(9)) || !ThisMachinesOwnSeedIsStored(dir) {
			t.Fatal("the restored seed stored before the stop is not held as the machine's")
		}
		// Asked again, as a restore carried on does: nothing changes.
		if outcome, err := ReplaceThisMachinesSeedWithARestoredOne(dir, seedOfBytes(9), nil); err != nil || outcome != SeedUnchanged {
			t.Fatalf("the restore carried on: %q %v", outcome, err)
		}
	})
}

// Two acts at the same moment leave one seed: neither writes over the other.
func TestTwoActsAtOnceLeaveOneSeed(t *testing.T) {
	for round := 0; round < 20; round++ {
		dir := aMachineThatCanWrapForATest(t)
		var wg sync.WaitGroup
		results := make([]error, 4)
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if i%2 == 0 {
					_, results[i] = StoreIdentityRootSeed(dir, seedOfBytes(byte(i+1)))
				} else {
					_, results[i] = MakeThisMachinesOwnSeed(dir)
				}
			}(i)
		}
		wg.Wait()
		final := stored(t, dir)
		persons := SeedCameFromAPhrase(dir)
		if persons == ThisMachinesOwnSeedIsStored(dir) {
			t.Fatalf("round %d: the seed is recorded as a person's (%v) and as the machine's own at once, or as neither", round, persons)
		}
		won := 0
		for i, err := range results {
			if i%2 == 0 && err == nil {
				won++
				if !bytes.Equal(final, seedOfBytes(byte(i+1))) {
					t.Fatalf("round %d: a person's seed was answered as stored and another is stored", round)
				}
			}
		}
		if persons && won != 1 {
			t.Fatalf("round %d: %d persons' seeds were answered as stored", round, won)
		}
		if !persons && won != 0 {
			t.Fatalf("round %d: a person's seed was answered as stored and the machine's own is stored", round)
		}
	}
}
