package recovery

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// While a recovery can be put back, a device may hold two root seeds: the one in
// use, and the copy kept of the one it had. The copy goes only where the one in use
// is shown to be a root seed: the one the device had, the one the recovery wrote, or
// one that makes a key of the identity held here. That a file opens shows nothing,
// since any bytes long enough are read as a seed from before there was an envelope.
//
// Where the one in use is none of the three, damage left it: no other seed comes
// onto a device while a recovery on it has not ended. The copy then takes its place.
// Without a sound copy it stays as it is, since nothing shows that it is nobody's.

// theSeedsHere is what a device holds of root seeds while a recovery on it can be
// put back.
type theSeedsHere struct {
	// inUse is nil where the seed in use opens, and otherwise why it does not, as
	// secureenclave.TheSeedAt says it. kept is the same for the copy.
	inUse, kept error
	// aside is that the copy was put back once.
	aside bool
	// own is that the seed in use is the one the device had, theRecoverys that it
	// is the one the recovery wrote, or may be where that was not recorded.
	own, theRecoverys bool
	// makesAKey is that the seed in use makes a key of the identity held here, and
	// notTold why that cannot be read now.
	makesAKey bool
	notTold   error
}

// shown is whether the seed in use is shown to be a root seed.
func (h theSeedsHere) shown() bool { return h.own || h.theRecoverys || h.makesAKey }

// cameSince is whether the seed in use is shown to be one, and neither the one the
// device had nor the recovery's. Nothing is put in its place.
func (h theSeedsHere) cameSince() bool { return h.makesAKey && !h.own && !h.theRecoverys }

// refusedByTheHardware is whether err, of a seed, is that the hardware works and does
// not open it. That may pass or not: a start and an abandon ask again, a cancel and a
// reset go on without it, and nothing removes the seed (endSessionButLeaveItsSeed).
func refusedByTheHardware(err error) bool {
	return errors.Is(err, secureenclave.ErrTheHardwareRefusesTheSeed)
}

// cannotBeReadNow is whether err, of a seed, may pass, and is asked again.
func cannotBeReadNow(err error) bool {
	return err != nil && !refusedByTheHardware(err) && !errors.Is(err, secureenclave.ErrNoRootSeed) && !errors.Is(err, secureenclave.ErrTheSeedIsDamaged)
}

// theSeedsHere reads them. The caller holds the session of rec in activating.
func (s *Service) theSeedsHere(rec *sessionRecord) (h theSeedsHere) {
	s.mu.Lock()
	sess, wrote, had := rec.Session, rec.Wrote, rec.SeedBefore
	s.mu.Unlock()
	dir := s.beforeDir(sess.ID)
	letGo := s.holdTheSecretFor(theSeedsFile)
	now, err := secureenclave.TheSeedAt(s.DataDir, filepath.Join(s.DataDir, theSeedsFile))
	defer clear(now)
	h.inUse = err
	kept, err := s.theSeedKeptAt(theCopyKept(dir, whereTheSeedIsKept), had)
	defer clear(kept)
	h.kept = err
	_, h.aside = theSeedSetAside(dir)
	letGo()
	if h.inUse != nil {
		return h
	}
	mark := seedMark(now)
	h.own = mark == had || h.kept == nil && mark == seedMark(kept)
	held, events, err := s.theIdentityHeld()
	if err != nil {
		h.notTold = err
	}
	switch {
	case wrote != nil:
		h.theRecoverys = mark == wrote.Seed
	case !h.aside:
		// A session saved before what a restore wrote was recorded. An identity is
		// recorded only where the seed held makes its key.
		h.theRecoverys = sess.ApprovedTip != "" || held != "" && held == sess.IdentityAID
	}
	if held != "" {
		id, err := s.Store.GetIdentity()
		if err != nil || id == nil {
			h.notTold = errors.Join(err, errors.New("the identity this device holds cannot be read"))
			return h
		}
		h.makesAKey = makesAKeyOf(id, events, now)
	}
	return h
}

// theSeedKeptAt is the seed of the copy at path, as secureenclave.TheSeedAt answers
// it. One that opens as another than the device had, by the mark had of that ("" where
// it was not recorded), is damaged. The caller holds the secret (holdTheSecretFor).
func (s *Service) theSeedKeptAt(path, had string) ([]byte, error) {
	kept, err := secureenclave.TheSeedAt(s.DataDir, path)
	if err == nil && had != "" && seedMark(kept) != had {
		clear(kept)
		return nil, secureenclave.ErrTheSeedIsDamaged
	}
	return kept, err
}

// theMarkBefore is the mark of the root seed the device had before the restore that
// keeps what it replaced in dir, "" where that is not known.
func (s *Service) theMarkBefore(dir string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec := s.sessions[strings.TrimSuffix(filepath.Base(dir), ".before")]; rec != nil {
		return rec.SeedBefore
	}
	return ""
}

// makesAKeyOf is whether seed makes a key the identity id has, or had, by the log
// events: the one in force, or one of an event that sets its keys, each at its own
// place in the log.
func makesAKeyOf(id *store.IdentityState, events []store.EventRecord, seed []byte) bool {
	path := backup.OwnKeyPath{Index: id.DerivationIndex, Salt: id.FoundingSalt}
	makes := func(generation int, keys []string) bool {
		from, err := path.SigningSeed(seed, generation)
		if err != nil {
			return false
		}
		defer clear(from)
		made := NormalizePublicKeyB64(ed25519.NewKeyFromSeed(from).Public().(ed25519.PublicKey))
		for _, key := range keys {
			if same, _, _, err := PublicKeysEqual(key, made); err == nil && same {
				return true
			}
		}
		return false
	}
	if makes(id.KeyGeneration, []string{id.PublicKey}) {
		return true
	}
	generation := 0
	for _, ev := range events {
		var body struct {
			T string   `json:"t"`
			K []string `json:"k"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) != nil {
			continue
		}
		switch body.T {
		case "icp", "dip", "rot", "drt":
			if makes(generation, body.K) {
				return true
			}
			generation++
		}
	}
	return false
}

// theSeedKeptTakesItsPlace puts the copy of the root seed the device had in the
// place of what is in use, where that is not shown to be a root seed, or is gone. A
// copy that is damaged, or is not there, takes no place, and one that cannot be read
// now is an error.
func (s *Service) theSeedKeptTakesItsPlace(rec *sessionRecord) error {
	h := s.theSeedsHere(rec)
	switch {
	case h.own, h.cameSince():
		return nil
	case h.theRecoverys && !h.aside:
		return nil // a put-back takes it away, and a cancel keeps it
	case h.notTold != nil:
		return h.notTold
	case cannotBeReadNow(h.kept):
		return fmt.Errorf("the copy of the root seed this device had cannot be read now: %w", h.kept)
	case h.kept != nil:
		return nil
	}
	if cannotBeReadNow(h.inUse) || refusedByTheHardware(h.inUse) {
		if err := s.leaveTheSeedInUse(rec); err != nil { // it may be sound, and somebody's
			return err
		}
	}
	defer s.holdTheSecretFor(theSeedsFile)()
	// Its folder may be gone too: another recovery that made it took it away.
	if err := os.MkdirAll(filepath.Dir(filepath.Join(s.DataDir, theSeedsFile)), 0o700); err != nil {
		return err
	}
	return s.putAFileBack(theCopyKept(s.beforeDir(rec.Session.ID), whereTheSeedIsKept), theSeedsFile)
}

// theSeedAtACancel is why the restore rec is not cancelled for the root seeds here,
// nil where it may be: a cancel removes the copy. Asked with now, it first puts the
// copy in the place of what damage left. Where no put-back has begun and no root
// seed is in use, none was damaged: it was taken away with another recovery.
func (s *Service) theSeedAtACancel(rec *sessionRecord, now bool) error {
	s.mu.Lock()
	recorded, puttingBack := rec.Wrote != nil, rec.Session.PuttingBack != ""
	s.mu.Unlock()
	h := s.theSeedsHere(rec)
	switch {
	case !recorded, !puttingBack && errors.Is(h.inUse, secureenclave.ErrNoRootSeed):
		return nil
	case cannotBeReadNow(h.inUse) && (h.kept == nil || cannotBeReadNow(h.kept)):
		return fmt.Errorf("%w. The one it had is kept with this recovery, which stays. Ask again", theSeedCannotBeRead(h.inUse))
	case !now:
		return nil
	}
	if err := s.theSeedKeptTakesItsPlace(rec); err != nil {
		return fmt.Errorf("%w. Ask again", err)
	}
	return s.theSeedKeptIsNotNeeded(rec)
}

// theHardwareMayOpenItsSeedYet is why a put-back does not end by itself: the seed in
// use is not shown to be one, and the hardware refuses the copy, or it.
func (s *Service) theHardwareMayOpenItsSeedYet(rec *sessionRecord) error {
	if h := s.theSeedsHere(rec); !h.shown() && (refusedByTheHardware(h.kept) || refusedByTheHardware(h.inUse)) {
		return fmt.Errorf("the root seed this device had cannot be opened now, and stays: %w", errors.Join(h.kept, h.inUse))
	}
	return nil
}

// theSeedKeptIsNotNeeded is asked before the copy of the root seed the device had
// goes with its session: nil where the seed in use is shown to be one, or no copy is
// left that could take its place.
func (s *Service) theSeedKeptIsNotNeeded(rec *sessionRecord) error {
	h := s.theSeedsHere(rec)
	if h.kept != nil && !cannotBeReadNow(h.kept) || h.inUse == nil && h.shown() {
		return nil
	}
	return fmt.Errorf("the root seed this device had is only in the copy kept with this recovery, so that stays: %w",
		errors.Join(h.inUse, h.notTold, h.kept))
}

// theSeedSetAside is the copy of the root seed this device had, once that was put
// back, and whether it is there.
func theSeedSetAside(dir string) (path string, there bool) {
	path = whereACopyIsOnceBack(dir, whereTheSeedIsKept)
	_, err := os.Lstat(path)
	return path, !os.IsNotExist(err)
}
