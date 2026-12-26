package secureenclave

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
)

// A ROOT SEED REACHES A DEVICE BY ONE OF THREE ACTS, AND NOTHING ELSE MAKES OR
// REPLACES ONE (ADR-029 Amendment 10).
//
//  1. A person's seed arrives, on a person's device that holds no seed:
//     StoreIdentityRootSeed. Handed over by the front end that holds the
//     recovery words, or restored from an archive those words open.
//  2. A machine that waits to be owned starts for the first time, holding no
//     identity and no seed: MakeThisMachinesOwnSeed. Its one caller is the
//     core's start.
//  3. A restore replaces that machine's own seed with the restored identity's,
//     while the machine holds no identity:
//     ReplaceThisMachinesSeedWithARestoredOne. It is the only replacement, and
//     in the same act, before the new seed is stored, everything the old seed
//     made is dropped.
//
// Everything else reads the seed (LoadRootSeed) and answers ErrNoRootSeed
// where there is none. Nothing makes a seed because it needs a key: a
// person's device holds no seed until its person's arrives, and then holds
// that one.
//
// Which kind of device this is, and so which of the acts may happen here, is
// declared to the core before it starts (package devicekind) and is asked by
// each act's caller. What this package holds each act to is what the stored
// seed itself shows: whether one is there, whose it is recorded as, and
// whether it is the same.

// seedStoreMu orders every read-then-write of the root seed in this process,
// so that no two acts each read "no seed here" and both write.
var seedStoreMu sync.Mutex

// ErrADifferentSeedIsEstablished refuses a seed where another is stored and
// may not be replaced by this act.
var ErrADifferentSeedIsEstablished = errors.New("a different root seed is already established")

// ErrStoredSeedUnreadable refuses an act where a seed is stored and could not
// be read just now. Only "there is none" is ever answered by writing one:
// anything else could destroy the only copy of every key the stored seed
// makes.
var ErrStoredSeedUnreadable = errors.New("a root seed is stored and could not be read")

// ErrNoSeedOfThisMachinesOwn refuses a replacement where this machine holds no
// seed of its own to replace.
var ErrNoSeedOfThisMachinesOwn = errors.New("this machine holds no root seed of its own to replace")

// What an act did.
const (
	// SeedStored is a seed stored where there was none.
	SeedStored = "stored"
	// SeedUnchanged is the same seed already stored.
	SeedUnchanged = "unchanged"
	// SeedReplaced is a restored seed stored in place of the machine's own.
	SeedReplaced = "replaced"
)

// newSeed draws a new 64-byte seed from the operating system. A seam, so a
// test can stand a machine whose seed it knows; nothing else sets it.
var newSeed = func() ([]byte, error) {
	seed := make([]byte, 64)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// betweenTheSeedAndItsRecord runs, in a test, after an act has stored a seed
// and before it records where the seed came from: where a stop is injected.
var betweenTheSeedAndItsRecord func()

// wordsAndSeed is held while a person's recovery words or root seed are
// compared with the other and stored (WordsAndSeedOneAtATime).
var wordsAndSeed sync.Mutex

// WordsAndSeedOneAtATime takes the lock under which a person's device
// compares the recovery words it is given with the root seed it holds, or a
// root seed with the words, and stores what it was given, and returns its
// release. Every such check and store takes it, so a seed and words sent at
// once are compared one after the other and never both kept unmatched. It is
// taken before any lock of this package's own, never inside one.
func WordsAndSeedOneAtATime() func() {
	wordsAndSeed.Lock()
	return wordsAndSeed.Unlock
}

// whileTheGateKeyStays runs store, which seals a seed under the gate key and
// writes it, while no change of that key runs: a seed sealed in the middle of one
// would be left under the key that goes.
func whileTheGateKeyStays(dataDir string, store func() error) error {
	defer KeepTheGateKey(dataDir)()
	return store()
}

// StoreIdentityRootSeed is act 1: it stores seed, the one a person's recovery
// words produce, as this device's root seed, and records that it came from a
// phrase.
//
//   - Where no seed is stored, it is stored (SeedStored).
//   - Where the same seed is stored, nothing changes (SeedUnchanged), and a
//     record of where it came from that an earlier stop left unwritten is
//     written.
//   - Where any other seed is stored it is refused with
//     ErrADifferentSeedIsEstablished, whoever made that seed: a person's seed
//     is never replaced, and nothing on a person's device makes one.
//   - Where the device cannot protect a person's root seed it is refused with
//     the root-seed refusal (IsRootSeedRefusal), and outside a development
//     build the plaintext envelope cannot be written at all.
//   - Where a seed is stored and cannot be read it is refused with
//     ErrStoredSeedUnreadable.
//
// Nothing is written by a refusal. The record of where the seed came from is
// written after the seed, never before: a device that claims a phrase's seed
// it does not hold would mark its backups with a key nobody can check.
func StoreIdentityRootSeed(dataDir string, seed []byte) (string, error) {
	if err := CheckRootSeedMayLiveHere(dataDir); err != nil {
		return "", err
	}
	seedStoreMu.Lock()
	defer seedStoreMu.Unlock()

	existing, err := LoadRootSeed(dataDir)
	switch {
	case err == nil && bytes.Equal(existing, seed):
		if !thisSeedIsRecordedAsAPersons(dataDir) {
			return "", ErrADifferentSeedIsEstablished
		}
		if !SeedCameFromAPhrase(dataDir) {
			if rerr := RecordSeedOrigin(dataDir, SeedFromPhrase); rerr != nil {
				return "", fmt.Errorf("record where this seed came from: %w", rerr)
			}
		}
		return SeedUnchanged, nil
	case err == nil:
		return "", ErrADifferentSeedIsEstablished
	case IsRootSeedRefusal(err):
		return "", err
	case !errors.Is(err, ErrNoRootSeed):
		return "", fmt.Errorf("%w: %w", ErrStoredSeedUnreadable, err)
	}

	// Production: a wrapper is mandatory, so the check inside storeSeedAs is
	// a second, independent lock on the same door.
	if err := whileTheGateKeyStays(dataDir, func() error {
		return storeSeedAs(dataDir, seed, platformSeedWrapper(), !isDevBuild(), holderIdentity)
	}); err != nil {
		return "", err
	}
	if betweenTheSeedAndItsRecord != nil {
		betweenTheSeedAndItsRecord()
	}
	// Recorded as a 24-word phrase's: this version's front end derives a
	// seed from 24 words only, and a restore opens nothing with fewer. The
	// seed alone does not show the count, so this trusts the front end that
	// handed it over, as the handover itself does.
	if err := RecordSeedOrigin(dataDir, SeedFromATwentyFourWordPhrase); err != nil {
		return "", fmt.Errorf("record where this seed came from: %w", err)
	}
	return SeedStored, nil
}

// MakeThisMachinesOwnSeed is act 2: a machine that waits to be owned and has
// never held a seed makes one, and records it as the machine's own. It
// reports whether it made one; where a seed is already stored it makes none
// and changes nothing. A seed that is stored and cannot be read is never
// replaced: ErrStoredSeedUnreadable.
//
// This seed belongs to nobody's recovery words. A machine with owners seals
// its backups to them, and its seed travels inside those backups.
//
// In a production build it is wrapped on every platform, and refused with
// nothing written where there is no working wrapper. A development build may
// store it unwrapped, and says so.
func MakeThisMachinesOwnSeed(dataDir string) (bool, error) {
	seedStoreMu.Lock()
	defer seedStoreMu.Unlock()

	_, err := LoadRootSeed(dataDir)
	switch {
	case err == nil:
		return false, nil
	case IsRootSeedRefusal(err):
		return false, err
	case !errors.Is(err, ErrNoRootSeed):
		return false, fmt.Errorf("%w: %w", ErrStoredSeedUnreadable, err)
	}
	seed, err := newSeed()
	if err != nil {
		return false, fmt.Errorf("draw a root seed for this machine: %w", err)
	}
	if err := whileTheGateKeyStays(dataDir, func() error { return storeDeviceLocalSeed(dataDir, seed) }); err != nil {
		return false, fmt.Errorf("store this machine's own root seed: %w", err)
	}
	log.Printf("[keystore] this machine has made a root seed of its own. Its keys are recovered " +
		"from this machine's backups, and not from a recovery phrase: there is no phrase for it")
	if betweenTheSeedAndItsRecord != nil {
		betweenTheSeedAndItsRecord()
	}
	// Written down as well as in the envelope, because a backup's mark is
	// chosen from it. A seed marked as though an owner's words had made it
	// writes archives that owner can never restore.
	if err := RecordSeedOrigin(dataDir, SeedIsDeviceLocal); err != nil {
		log.Printf("[keystore] could not record where this machine's root seed came from, "+
			"so its backups will be signed as this machine's rather than its owner's: %v", err)
	}
	return true, nil
}

// ReplaceThisMachinesSeedWithARestoredOne is act 3: seed, the seed of an
// identity being restored onto this machine, takes the place of the seed the
// machine made for itself.
//
//   - Where the same seed is stored, nothing changes (SeedUnchanged) and
//     dropWhatTheOldSeedMade is not called.
//   - Where the machine's own seed is stored (ThisMachinesOwnSeedIsStored),
//     dropWhatTheOldSeedMade is called first, with the seed lock held. If it
//     answers an error nothing is written and the old seed stays. Otherwise
//     seed is stored and recorded as the machine's (SeedReplaced).
//   - Where no seed is stored it is refused with ErrNoSeedOfThisMachinesOwn:
//     a machine that has started holds one, and one that has not started has
//     nothing this act is for.
//   - Where a person's seed, or a seed nobody recorded the holder of, is
//     stored it is refused with ErrADifferentSeedIsEstablished.
//
// Whether this machine holds no identity and a restore is under way is the
// caller's to have established: this package cannot see either.
func ReplaceThisMachinesSeedWithARestoredOne(dataDir string, seed []byte, dropWhatTheOldSeedMade func() error) (string, error) {
	seedStoreMu.Lock()
	defer seedStoreMu.Unlock()

	existing, err := LoadRootSeed(dataDir)
	switch {
	case err == nil && bytes.Equal(existing, seed):
		if !ThisMachinesOwnSeedIsStored(dataDir) {
			return "", ErrADifferentSeedIsEstablished
		}
		return SeedUnchanged, nil
	case err == nil:
	case IsRootSeedRefusal(err):
		return "", err
	case errors.Is(err, ErrNoRootSeed):
		return "", ErrNoSeedOfThisMachinesOwn
	default:
		return "", fmt.Errorf("%w: %w", ErrStoredSeedUnreadable, err)
	}
	if !ThisMachinesOwnSeedIsStored(dataDir) {
		return "", ErrADifferentSeedIsEstablished
	}
	if dropWhatTheOldSeedMade != nil {
		if err := dropWhatTheOldSeedMade(); err != nil {
			return "", fmt.Errorf("what this machine's own seed made could not be dropped, so the seed was not replaced: %w", err)
		}
	}
	if err := whileTheGateKeyStays(dataDir, func() error { return storeDeviceLocalSeed(dataDir, seed) }); err != nil {
		return "", fmt.Errorf("store the restored root seed: %w", err)
	}
	if betweenTheSeedAndItsRecord != nil {
		betweenTheSeedAndItsRecord()
	}
	if err := RecordSeedOrigin(dataDir, SeedIsDeviceLocal); err != nil {
		return "", fmt.Errorf("record where the restored seed came from: %w", err)
	}
	return SeedReplaced, nil
}

// FinishRecordingWhereTheSeedCameFrom writes the record of where the stored
// seed came from where an act stored the seed and stopped before writing it.
// The envelope says whose the seed is, so the record is written from that. It
// writes no seed, and does nothing where there is no seed, where the record is
// there, or where the envelope does not say.
func FinishRecordingWhereTheSeedCameFrom(dataDir string) error {
	seedStoreMu.Lock()
	defer seedStoreMu.Unlock()
	if _, err := os.Stat(seedOriginPath(dataDir)); err == nil {
		return nil
	}
	switch holderRecordedInTheEnvelope(dataDir) {
	case holderIdentity:
		return RecordSeedOrigin(dataDir, SeedFromPhrase)
	case holderDevice:
		return RecordSeedOrigin(dataDir, SeedIsDeviceLocal)
	}
	return nil
}

// holderRecordedInTheEnvelope is whose seed the stored envelope says it is,
// or empty where there is none or it does not say.
func holderRecordedInTheEnvelope(dataDir string) string {
	raw, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return ""
	}
	var env seedEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return ""
	}
	return env.Holder
}

// ThisMachinesOwnSeedIsStored reports whether the seed stored in dataDir is
// one this machine made for itself and is recorded as such: by its envelope,
// or, for an envelope written before that was recorded, by the origin written
// beside it. A seed whose holder is not recorded either way is not taken to be
// the machine's own: a person's seed is never replaced on a guess.
func ThisMachinesOwnSeedIsStored(dataDir string) bool {
	if _, err := os.Stat(rootSeedPath(dataDir)); err != nil {
		return false
	}
	switch holderRecordedInTheEnvelope(dataDir) {
	case holderDevice:
		return true
	case holderIdentity:
		return false
	}
	origin, err := os.ReadFile(seedOriginPath(dataDir))
	return err == nil && strings.TrimSpace(string(origin)) == SeedIsDeviceLocal
}

// thisSeedIsRecordedAsAPersons reports whether the stored seed is recorded as
// a person's: by its envelope, or, for an envelope that does not say, by the
// origin beside it or by no record at all (a seed stored before either was
// written). Only a seed recorded as the machine's own answers false.
func thisSeedIsRecordedAsAPersons(dataDir string) bool {
	return !ThisMachinesOwnSeedIsStored(dataDir)
}

// ARootSeedIsStored reports whether a root seed is stored in dataDir, without
// opening it. Where that cannot be told now, one is.
func ARootSeedIsStored(dataDir string) bool {
	_, err := os.Stat(rootSeedPath(dataDir))
	return !os.IsNotExist(err)
}

// UseTheSeedAMachineMakes has the next seeds act 2 draws be seed, and returns
// a function that puts the operating system's randomness back. For a test
// that must know a machine's seed. It works only in a test binary: anywhere
// else it panics, since a machine whose seed somebody chose is nobody's
// machine.
func UseTheSeedAMachineMakes(seed []byte) (restore func()) {
	if !testing.Testing() {
		panic("secureenclave.UseTheSeedAMachineMakes is for tests")
	}
	prev := newSeed
	newSeed = func() ([]byte, error) { return bytes.Clone(seed), nil }
	return func() { newSeed = prev }
}
