package secureenclave_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

func aPersonsSeed() []byte { return bytes.Repeat([]byte{0x42}, 64) }

func storedSeed(t *testing.T, dir string) []byte {
	t.Helper()
	seed, err := secureenclave.LoadRootSeed(dir)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func nothingDepends() error { return nil }

// A seed the machine made for itself gives way to a person's where the caller
// says nothing depends on it, and is then recorded as from a phrase.
func TestASeedMadeHereGivesWayToAPersonsWhereNothingDependsOnIt(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	if _, err := secureenclave.EnsureRootSeed(dir); err != nil {
		t.Fatal(err)
	}
	if !secureenclave.ThisMachinesOwnSeedIsStored(dir) {
		t.Fatal("a seed made here is not recorded as the machine's own")
	}
	dropped := false
	outcome, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), nothingDepends, func() { dropped = true })
	if err != nil || outcome != secureenclave.PersonsSeedReplacedThisMachinesOwn {
		t.Fatalf("the person's seed did not take its place: %q %v", outcome, err)
	}
	if !dropped {
		t.Fatal("what the old seed made was not dropped")
	}
	if !bytes.Equal(storedSeed(t, dir), aPersonsSeed()) || !secureenclave.SeedCameFromAPhrase(dir) ||
		secureenclave.ThisMachinesOwnSeedIsStored(dir) {
		t.Fatal("the stored seed is not the person's, recorded as from a phrase")
	}
	// The same seed again changes nothing.
	if outcome, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), nothingDepends, nil); err != nil ||
		outcome != secureenclave.PersonsSeedUnchanged {
		t.Fatalf("the same seed again: %q %v", outcome, err)
	}
}

// Where something depends on the seed made here, or nobody can say, the
// person's seed is refused and nothing is written.
func TestASeedMadeHereStaysWhereSomethingDependsOnIt(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for name, depends := range map[string]func() error{
		"something depends": func() error { return errors.New("this Identity Agent holds an identity") },
		"nobody can say":    nil,
	} {
		dir := t.TempDir()
		own, err := secureenclave.EnsureRootSeed(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), depends, func() { t.Fatalf("%s: dropped", name) })
		if !errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) {
			t.Fatalf("%s: not refused as a different seed: %v", name, err)
		}
		if !bytes.Equal(storedSeed(t, dir), own) || secureenclave.SeedCameFromAPhrase(dir) {
			t.Fatalf("%s: a refused seed changed what is stored", name)
		}
	}
}

// A person's seed is never replaced, whatever the caller says; nor is a seed
// whose holder nothing records.
func TestAPersonsSeedAndAnUnrecordedOneAreNeverReplaced(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	asked := func() error {
		t.Fatal("asked whether anything depends on a seed that is not the machine's own")
		return nil
	}

	persons := t.TempDir()
	other := bytes.Repeat([]byte{0x07}, 64)
	if outcome, err := secureenclave.GiveAPersonsRootSeed(persons, other, nil, nil); err != nil || outcome != secureenclave.PersonsSeedStored {
		t.Fatalf("storing a first seed: %q %v", outcome, err)
	}
	if _, err := secureenclave.GiveAPersonsRootSeed(persons, aPersonsSeed(), asked, nil); !errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) {
		t.Fatalf("a person's seed was not kept: %v", err)
	}
	if !bytes.Equal(storedSeed(t, persons), other) {
		t.Fatal("a person's seed was replaced")
	}

	// A seed written before its holder was recorded, with no origin beside it.
	unrecorded := t.TempDir()
	if err := os.MkdirAll(filepath.Join(unrecorded, "secureenclave"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.EnsureRootSeed(unrecorded); err != nil {
		t.Fatal(err)
	}
	stripTheHolder(t, unrecorded)
	if err := os.Remove(filepath.Join(unrecorded, "secureenclave", "root_seed.origin")); err != nil {
		t.Fatal(err)
	}
	if secureenclave.ThisMachinesOwnSeedIsStored(unrecorded) {
		t.Fatal("a seed nothing records the holder of is taken to be the machine's own")
	}
	before := storedSeed(t, unrecorded)
	if _, err := secureenclave.GiveAPersonsRootSeed(unrecorded, aPersonsSeed(), asked, nil); !errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) {
		t.Fatalf("an unrecorded seed was not kept: %v", err)
	}
	if !bytes.Equal(storedSeed(t, unrecorded), before) {
		t.Fatal("an unrecorded seed was replaced")
	}
}

// A seed being made for the machine and a person's seed being given at the
// same moment never end with the machine's written over the person's.
func TestASeedMadeHereIsNeverWrittenOverAPersonsGivenAtTheSameMoment(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for i := 0; i < 50; i++ {
		dir := t.TempDir()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := secureenclave.EnsureRootSeed(dir); err != nil {
				t.Errorf("making a seed: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), nothingDepends, nil); err != nil {
				t.Errorf("giving a person's seed: %v", err)
			}
		}()
		wg.Wait()
		if !bytes.Equal(storedSeed(t, dir), aPersonsSeed()) || !secureenclave.SeedCameFromAPhrase(dir) {
			t.Fatalf("round %d: the stored seed is not the person's", i)
		}
	}
}

// A machine stopped after a person's seed replaced the one it made and before
// that was recorded holds the person's seed, still recorded as its own. The
// same seed handed again records it, and drops what the old seed made where
// still nothing depends on it; where something does, it records and drops
// nothing; and where the caller cannot say yet, nothing is written.
func TestAReplacementStoppedHalfwayIsFinishedByTheSameSeedAgain(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	stoppedHalfway := func() string {
		dir := t.TempDir()
		if _, err := secureenclave.EnsureRootSeed(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), nothingDepends, nil); err != nil {
			t.Fatal(err)
		}
		if err := secureenclave.RecordSeedOrigin(dir, secureenclave.SeedIsDeviceLocal); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	dir := stoppedHalfway()
	if _, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(),
		func() error { return secureenclave.ErrAskAgainWithItsLocks },
		func() { t.Fatal("dropped before the caller could say") }); !errors.Is(err, secureenclave.ErrAskAgainWithItsLocks) {
		t.Fatalf("the caller was not asked again: %v", err)
	}
	if secureenclave.SeedCameFromAPhrase(dir) {
		t.Fatal("the origin was recorded before the caller could say")
	}
	dropped := false
	if outcome, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(), nothingDepends, func() { dropped = true }); err != nil ||
		outcome != secureenclave.PersonsSeedUnchanged {
		t.Fatalf("the same seed again: %q %v", outcome, err)
	}
	if !dropped || !secureenclave.SeedCameFromAPhrase(dir) {
		t.Fatalf("not finished: dropped %v, recorded as from a phrase %v", dropped, secureenclave.SeedCameFromAPhrase(dir))
	}

	dir = stoppedHalfway()
	if _, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(),
		func() error { return errors.New("this Identity Agent holds an identity") },
		func() { t.Fatal("dropped what something depends on") }); err != nil {
		t.Fatal(err)
	}
	if !secureenclave.SeedCameFromAPhrase(dir) {
		t.Fatal("the origin was not recorded")
	}
}

// Where the caller cannot say yet whether anything depends on a seed made
// here, nothing is written and it is asked again.
func TestASeedMadeHereIsNotReplacedBeforeTheCallerCanSay(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	own, err := secureenclave.EnsureRootSeed(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.GiveAPersonsRootSeed(dir, aPersonsSeed(),
		func() error { return secureenclave.ErrAskAgainWithItsLocks }, nil); !errors.Is(err, secureenclave.ErrAskAgainWithItsLocks) ||
		errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) {
		t.Fatalf("not asked again: %v", err)
	}
	if !bytes.Equal(storedSeed(t, dir), own) {
		t.Fatal("the seed was replaced before the caller could say")
	}
}
