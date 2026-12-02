package secureenclave

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// A person's root seed arriving on a machine that made a seed of its own first.
//
// An Identity Agent that has never held a seed makes one the first time
// anything needs a key (EnsureRootSeed): the relay enrolment at start, most
// often. That is right for a machine that will answer to an owner, which keeps
// that seed for good. It is wrong for a device a person is about to found
// their own identity on: the seed their recovery words produce arrives a
// moment later, was refused because "a different seed is already established",
// and the device went on with a seed no words reproduce. Every backup it then
// wrote opened only on that device.
//
// So the seed a machine made for itself gives way to a person's, but only
// while nothing depends on it. Whether anything does is not something this
// package can know (it is the store's and the server's to say), so the caller
// answers it, and is asked with the seed lock held: nothing here makes or
// replaces a seed between the question and the write.

// seedStoreMu orders every read-then-write of the root seed in this process:
// making one where there is none, and giving a person's. Without it a seed
// made for the relay could be written over a person's seed stored a moment
// before, each having read "no seed here".
var seedStoreMu sync.Mutex

// ErrADifferentSeedIsEstablished refuses a person's seed where another seed is
// stored and may not be replaced: a person's own, or the machine's own with
// something depending on it. Why is the error wrapping it.
var ErrADifferentSeedIsEstablished = errors.New("a different root seed is already established")

// ErrStoredSeedUnreadable refuses a person's seed where a seed is stored and
// could not be read just now. Only "there is none" and "it is the machine's
// own and nothing depends on it" are answered by writing one.
var ErrStoredSeedUnreadable = errors.New("a root seed is stored and could not be read")

// ErrAskAgainWithItsLocks is what nothingDependsOnIt answers when the caller
// cannot say without locks it does not hold yet. GiveAPersonsRootSeed returns
// it as it is, having written nothing, and the caller asks again with them.
var ErrAskAgainWithItsLocks = errors.New("whether anything depends on this machine's own seed is asked with the caller's locks held")

// What giving a person's seed did.
const (
	// PersonsSeedStored is a seed stored where there was none.
	PersonsSeedStored = "stored"
	// PersonsSeedUnchanged is the same seed already stored.
	PersonsSeedUnchanged = "unchanged"
	// PersonsSeedReplacedThisMachinesOwn is a person's seed stored in place of
	// one this machine made for itself, which nothing depended on.
	PersonsSeedReplacedThisMachinesOwn = "replaced"
)

// ThisMachinesOwnSeedIsStored reports whether the seed stored in dataDir is
// one this machine made for itself and is recorded as such: by its envelope,
// or, for an envelope written before that was recorded, by the origin written
// beside it. A seed whose holder is not recorded either way is not taken to be
// the machine's own: a person's seed is never replaced on a guess.
func ThisMachinesOwnSeedIsStored(dataDir string) bool {
	raw, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return false
	}
	var env seedEnvelope
	if json.Unmarshal(raw, &env) == nil {
		switch env.Holder {
		case holderDevice:
			return true
		case holderIdentity:
			return false
		}
	}
	origin, err := os.ReadFile(seedOriginPath(dataDir))
	return err == nil && strings.TrimSpace(string(origin)) == SeedIsDeviceLocal
}

// GiveAPersonsRootSeed stores seed, the one a person's recovery words produce,
// as this machine's root seed, and records that it came from a phrase.
//
//   - Where no seed is stored, it is stored.
//   - Where the same seed is stored, nothing changes.
//   - Where this machine's own seed is stored (ThisMachinesOwnSeedIsStored) and
//     nothingDependsOnIt answers nil, seed replaces it. nothingDependsOnIt is
//     called with the seed lock held, so no seed is made or replaced between
//     its answer and the write; replaced runs after the write, still under the
//     lock, to drop whatever was made from the old seed. Where
//     nothingDependsOnIt answers ErrAskAgainWithItsLocks, that is returned
//     and nothing is written.
//   - Where the same seed is stored and its origin was never recorded (the
//     machine stopped between the two writes), the origin is recorded, and
//     what the seed before it made is dropped if still nothing depends on it.
//   - Anything else is refused with ErrADifferentSeedIsEstablished, a root-seed
//     refusal (IsRootSeedRefusal) or ErrStoredSeedUnreadable, and nothing is
//     written.
//
// The origin is recorded after the seed is stored, never before: a machine
// that claims a phrase's seed it does not hold marks its backups with a key
// nobody can check them against.
func GiveAPersonsRootSeed(dataDir string, seed []byte, nothingDependsOnIt func() error, replaced func()) (string, error) {
	seedStoreMu.Lock()
	defer seedStoreMu.Unlock()

	existing, err := LoadRootSeed(dataDir)
	outcome := PersonsSeedStored
	switch {
	case err == nil && bytes.Equal(existing, seed):
		// A store whose origin was not then written is finished here: this
		// process, or the machine, stopped between the two. Where that store
		// replaced a seed made here, what the old seed made was not dropped
		// either, and still nothing depends on it, so it is dropped now.
		if aPersonsRootSeedIsRecorded(dataDir) && !SeedCameFromAPhrase(dataDir) {
			if nothingDependsOnIt != nil {
				why := nothingDependsOnIt()
				if errors.Is(why, ErrAskAgainWithItsLocks) {
					return "", ErrAskAgainWithItsLocks
				}
				if why == nil && replaced != nil {
					replaced()
				}
			}
			if rerr := RecordSeedOrigin(dataDir, SeedFromPhrase); rerr != nil {
				return "", fmt.Errorf("record where this seed came from: %w", rerr)
			}
		}
		return PersonsSeedUnchanged, nil
	case err == nil:
		if !ThisMachinesOwnSeedIsStored(dataDir) {
			return "", ErrADifferentSeedIsEstablished
		}
		if nothingDependsOnIt == nil {
			return "", ErrADifferentSeedIsEstablished
		}
		if why := nothingDependsOnIt(); errors.Is(why, ErrAskAgainWithItsLocks) {
			return "", ErrAskAgainWithItsLocks
		} else if why != nil {
			return "", fmt.Errorf("%w: %w", ErrADifferentSeedIsEstablished, why)
		}
		outcome = PersonsSeedReplacedThisMachinesOwn
	case IsRootSeedRefusal(err):
		return "", err
	case !errors.Is(err, ErrNoRootSeed):
		return "", fmt.Errorf("%w: %w", ErrStoredSeedUnreadable, err)
	}

	if err := StoreIdentityRootSeed(dataDir, seed); err != nil {
		return "", err
	}
	if outcome == PersonsSeedReplacedThisMachinesOwn && replaced != nil {
		replaced()
	}
	if err := RecordSeedOrigin(dataDir, SeedFromPhrase); err != nil {
		return "", fmt.Errorf("record where this seed came from: %w", err)
	}
	return outcome, nil
}

// aPersonsRootSeedIsRecorded reports whether the stored envelope says the seed
// is a person's root identity.
func aPersonsRootSeedIsRecorded(dataDir string) bool {
	raw, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return false
	}
	var env seedEnvelope
	return json.Unmarshal(raw, &env) == nil && env.Holder == holderIdentity
}

// ARootSeedIsStored reports whether a root seed is stored in dataDir, without
// opening it.
func ARootSeedIsStored(dataDir string) bool {
	_, err := os.Stat(rootSeedPath(dataDir))
	return err == nil
}
