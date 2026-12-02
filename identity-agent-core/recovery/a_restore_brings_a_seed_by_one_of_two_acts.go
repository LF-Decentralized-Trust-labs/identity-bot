package recovery

import (
	"bytes"
	"errors"
	"fmt"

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

// storeTheSeedByItsAct stores the archive's root seed by act, and says whether
// the stored seed changed.
func (s *Service) storeTheSeedByItsAct(act seedAct, payload *RestoredPayload) (changed bool, err error) {
	root := payload.seedARestoreStores(s.Kind)
	var outcome string
	switch act {
	case aPersonsSeedArrives:
		outcome, err = secureenclave.StoreIdentityRootSeed(s.DataDir, root)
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

// nothingHereIsLostByPuttingBack is whether this device holds nothing a
// restore that is later put back would take away: no identity, and no root
// seed, or only the seed a machine that waits to be owned made for itself,
// which is kept before the restore replaces it and put back with the rest.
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
	return err == nil && s.Kind == devicekind.Machine && secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir)
}
