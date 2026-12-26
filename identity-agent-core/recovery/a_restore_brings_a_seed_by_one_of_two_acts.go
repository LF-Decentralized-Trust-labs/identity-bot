package recovery

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"identity-agent-core/backup"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
)

// The root seed a restore brings, and which act stores it.
//
// A root seed reaches a device by one of three acts (ADR-029 Amendment 10),
// and a restore is the caller of two of them:
//
//   - An archive whose root seed is the one the recovery words produce, or
//     that carries none, is a person's own identity. The words' seed arrives
//     on a person's device that holds no seed, or that same seed
//     (secureenclave.StoreIdentityRootSeed).
//   - An archive that carries a machine's own seed is an Identity Agent with
//     owners. Its seed takes the place of the seed a machine that waits to be
//     owned made for itself, while that machine holds no identity, and what
//     the replaced seed made is dropped in the same act
//     (secureenclave.ReplaceThisMachinesSeedWithARestoredOne).
//
// Which it is, and whether this device may take it, is settled before the
// restore writes anything (whichSeedActThisRestoreTakes), so a refusal leaves
// the device as it was.

// ErrNotOnThisKindOfDevice refuses a restore whose root seed this kind of
// device does not take.
type ErrNotOnThisKindOfDevice struct {
	Kind devicekind.Kind
	Why  string
}

func (e *ErrNotOnThisKindOfDevice) Error() string {
	return fmt.Sprintf("this restore is not made here: this is %s, and %s", e.Kind, e.Why)
}

// ErrADifferentSeedIsHeld refuses a restore onto a device that holds a root
// seed other than the archive's and may not have it replaced.
type ErrADifferentSeedIsHeld struct{ Why string }

func (e *ErrADifferentSeedIsHeld) Error() string {
	return "this device holds a different root seed, which this restore does not replace: " + e.Why
}

// ErrAnotherIdentityIsHeld refuses a restore onto a device that already holds
// an identity other than the archive's, whatever seed the archive carries: an
// Identity Agent holds one identity, and a restore does not change which.
type ErrAnotherIdentityIsHeld struct{ Held, Archive string }

func (e *ErrAnotherIdentityIsHeld) Error() string {
	return fmt.Sprintf("this device holds the identity %s, and this archive is of %s: a restore never changes "+
		"which identity a device holds", e.Held, e.Archive)
}

// ErrTheWordsHeldDoNotMakeThisSeed refuses a restore that would store, on a
// person's device, a root seed the recovery words that device holds do not
// make: the same thing the handover route refuses, by the same code.
var ErrTheWordsHeldDoNotMakeThisSeed = errors.New("this device holds recovery words, and the root seed this " +
	"restore would store is not the one they make")

// seedARestoreStores is the root seed a restore of this archive stores: the
// one the archive carries, or, for an archive that carries none restored onto
// a person's device, the one the recovery words that opened it produce, which
// is a person's own identity's root seed. Nil where there is neither.
func (p *RestoredPayload) seedARestoreStores(kind devicekind.Kind) []byte {
	if root := p.rootSeed(); root != nil {
		return root
	}
	if kind == devicekind.PersonsDevice && len(p.wordsSeed) >= 32 {
		return p.wordsSeed
	}
	return nil
}

// seedAct is which act a restore stores its root seed by.
type seedAct int

const (
	// noSeedInTheArchive: the archive carries no root seed, and none is written.
	noSeedInTheArchive seedAct = iota
	// aPersonsSeedArrives is act 1.
	aPersonsSeedArrives
	// aMachinesSeedIsReplaced is act 3.
	aMachinesSeedIsReplaced
)

// whichSeedActThisRestoreTakes decides, before anything is written, the act
// the archive's root seed is stored by, and refuses where this device does
// not take that act: the wrong kind of device, a different seed held that the
// act does not replace, or an identity already held on a machine whose seed
// would be replaced.
func (s *Service) whichSeedActThisRestoreTakes(payload *RestoredPayload) (seedAct, error) {
	// A front end only, and a core told no kind, hold no identity: nothing
	// is restored onto either.
	if s.Kind != devicekind.PersonsDevice && s.Kind != devicekind.Machine {
		return 0, &ErrNotOnThisKindOfDevice{Kind: s.Kind, Why: "an identity is restored only onto a person's " +
			"device or onto a machine that waits to be owned"}
	}
	// A device that holds an identity takes a restore of that identity only
	// (a restore in place), whatever seed the archive carries.
	held := ""
	if s.Store != nil {
		id, err := s.Store.GetIdentity()
		if err != nil {
			return 0, fmt.Errorf("whether this device holds an identity could not be read: %w", err)
		}
		if id != nil {
			held = id.AID
		}
	}
	if of := payload.identifier(); held != "" && of != "" && of != held {
		return 0, &ErrAnotherIdentityIsHeld{Held: held, Archive: of}
	}
	root := payload.seedARestoreStores(s.Kind)
	if root == nil {
		return noSeedInTheArchive, nil
	}
	stored, lerr := secureenclave.LoadRootSeed(s.DataDir)
	switch {
	case lerr == nil, errors.Is(lerr, secureenclave.ErrNoRootSeed):
	case secureenclave.IsRootSeedRefusal(lerr):
		return 0, lerr
	default:
		return 0, fmt.Errorf("%w: %w", secureenclave.ErrStoredSeedUnreadable, lerr)
	}
	same := lerr == nil && bytes.Equal(stored, root)

	if payload.rootSeed() == nil || payload.TheWordsReproduceItsRootSeed() {
		if s.Kind != devicekind.PersonsDevice {
			return 0, &ErrNotOnThisKindOfDevice{Kind: s.Kind, Why: "an archive whose root seed the recovery " +
				"words produce is a person's own identity, which is restored only onto a person's device"}
		}
		if lerr == nil && !same {
			return 0, &ErrADifferentSeedIsHeld{Why: "it is not the seed these recovery words produce; " +
				"reset this device's Identity Agent data to recover onto it"}
		}
		// Where this device holds its person's recovery words, the seed
		// stored is the one they make, as at a handover.
		if err := theWordsHeldMake(s.DataDir, root); err != nil {
			return 0, err
		}
		return aPersonsSeedArrives, nil
	}

	if s.Kind != devicekind.Machine {
		return 0, &ErrNotOnThisKindOfDevice{Kind: s.Kind, Why: "an archive that carries a machine's own root " +
			"seed is an Identity Agent with owners, which is restored only onto a machine that waits to be owned"}
	}
	if same {
		return aMachinesSeedIsReplaced, nil
	}
	if lerr != nil {
		return 0, &ErrADifferentSeedIsHeld{Why: "this machine holds no root seed of its own, which it makes " +
			"the first time it starts"}
	}
	if !secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir) {
		return 0, &ErrADifferentSeedIsHeld{Why: "it is not recorded as one this machine made for itself"}
	}
	if s.Store != nil {
		id, err := s.Store.GetIdentity()
		if err != nil {
			return 0, fmt.Errorf("whether this machine holds an identity could not be read: %w", err)
		}
		if id != nil && id.AID != "" {
			return 0, &ErrADifferentSeedIsHeld{Why: "this machine holds an identity, whose keys its seed makes"}
		}
	}
	return aMachinesSeedIsReplaced, nil
}

// theWordsHeldMake refuses root where this device holds recovery words that
// do not make it. Where it holds none there is nothing to compare. Words that
// are held and cannot be read refuse: the seed is not stored unchecked.
func theWordsHeldMake(dataDir string, root []byte) error {
	phrase, err := secureenclave.LoadRecoveryPhrase(dataDir)
	switch {
	case err == nil:
	case errors.Is(err, secureenclave.ErrNoRecoveryPhrase):
		return nil
	case secureenclave.IsRootSeedRefusal(err):
		return err
	default:
		return fmt.Errorf("the recovery words held here could not be read to check the restored seed against them: %w", err)
	}
	defer clear(phrase)
	made, err := backup.MnemonicToBIP39Seed(string(phrase), "")
	if err != nil || subtle.ConstantTimeCompare(made, root) != 1 {
		return ErrTheWordsHeldDoNotMakeThisSeed
	}
	return nil
}

// identifier is the identifier of the identity the archive is of, where it
// names one.
func (p *RestoredPayload) identifier() string {
	if p == nil || p.Identity == nil {
		return ""
	}
	return p.Identity.AID
}

// betweenTheWordsCheckAndTheStore is nil in a running core
// (WhileARestoredSeedWaitsToBeStored).
var betweenTheWordsCheckAndTheStore func()

// WhileARestoredSeedWaitsToBeStored has a restore that stores a person's seed
// run do between checking the seed against the words held and storing it,
// and returns what puts that back. For a test of what reaches the device in
// between: it panics outside a test binary.
func WhileARestoredSeedWaitsToBeStored(do func()) (restore func()) {
	if !testing.Testing() {
		panic("recovery.WhileARestoredSeedWaitsToBeStored is for tests")
	}
	betweenTheWordsCheckAndTheStore = do
	return func() { betweenTheWordsCheckAndTheStore = nil }
}

// storeTheSeedByItsAct stores the archive's root seed by act, and says whether
// the stored seed changed.
func (s *Service) storeTheSeedByItsAct(act seedAct, payload *RestoredPayload) (changed bool, err error) {
	root := payload.seedARestoreStores(s.Kind)
	var outcome string
	switch act {
	case aPersonsSeedArrives:
		// Asked again where the seed is stored: the words may have been
		// given to this device to hold since the restore began. The check
		// and the store are one step with any check and store of words.
		release := secureenclave.WordsAndSeedOneAtATime()
		defer release()
		if err := theWordsHeldMake(s.DataDir, root); err != nil {
			return false, err
		}
		if betweenTheWordsCheckAndTheStore != nil {
			betweenTheWordsCheckAndTheStore()
		}
		outcome, err = secureenclave.StoreIdentityRootSeed(s.DataDir, root)
		if err == nil {
			err = recordWhereThePersonsSeedCameFrom(s.DataDir, payload, root)
		}
	case aMachinesSeedIsReplaced:
		outcome, err = secureenclave.ReplaceThisMachinesSeedWithARestoredOne(s.DataDir, root, func() error {
			if s.SetAsideWhatThisMachinesSeedMade == nil {
				return nil
			}
			return s.SetAsideWhatThisMachinesSeedMade(payload.sessionID)
		})
	default:
		return false, nil
	}
	if errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) || errors.Is(err, secureenclave.ErrNoSeedOfThisMachinesOwn) {
		return false, &ErrADifferentSeedIsHeld{Why: err.Error()}
	}
	if err != nil {
		return false, fmt.Errorf("store the restored root seed: %w", err)
	}
	return outcome != secureenclave.SeedUnchanged, nil
}

// recordWhereThePersonsSeedCameFrom records, where a restore opened with the
// 24 recovery words stored a person's seed or found it stored already, that
// the seed is a 24-word phrase's: those words make it, as at the handover
// and at holding the words. A restore records it by this act alone: the
// record is never one of the files an archive writes back.
func recordWhereThePersonsSeedCameFrom(dataDir string, payload *RestoredPayload, root []byte) error {
	if !payload.openedWithTwentyFourWords || subtle.ConstantTimeCompare(payload.wordsSeed, root) != 1 {
		return nil
	}
	if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dataDir); err != nil {
		return fmt.Errorf("record that 24 words make the restored seed: %w", err)
	}
	return nil
}

// nothingHereIsLostByPuttingBack is whether this device holds nothing a
// restore that is later put back would take away: no identity, and no root seed
// but one that is kept before the restore stores its own and put back with the
// rest. On a person's device that is the seed the restore brings, handed over
// before it; on a machine that waits to be owned, the one it made for itself.
func (s *Service) nothingHereIsLostByPuttingBack() bool {
	if s.Store != nil {
		if id, err := s.Store.GetIdentity(); err != nil || id != nil {
			return false
		}
	}
	_, err := secureenclave.LoadRootSeed(s.DataDir)
	if errors.Is(err, secureenclave.ErrNoRootSeed) {
		return true
	}
	return err == nil && (s.Kind == devicekind.PersonsDevice ||
		s.Kind == devicekind.Machine && secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir))
}
