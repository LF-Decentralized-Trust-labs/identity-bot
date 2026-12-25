package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"identity-agent-core/atomicfile"
	"identity-agent-core/secureenclave"
)

// A put-back that a cancel or a reset ends may leave the device without the root seed
// it had: the hardware does not open the copy now, the copy is damaged, or another
// seed is in use. The copy then stays where the recovery kept it, and a change of the
// identity secret seals it again as before. It is a few kilobytes, and may be the last.
// At a later start or log-in it goes back, where it opens and nothing sound is in use.
// Once a recovery finishes here it is removed with all that was kept.

// whereTheSeedInUseIsLeft is where, in what a restore keeps, a root seed in use that
// does not open now is left, once it is out of use.
var whereTheSeedInUseIsLeft = filepath.Join("in_use", theSeedsFile)

// whatIsLeftOfASession is written beside a root seed that stays once its session has
// ended.
type whatIsLeftOfASession struct {
	// SeedBefore is the mark of the root seed the device had, "" where that was not
	// recorded.
	SeedBefore string `json:"seed_before,omitempty"`
	// NotShown is what was in use then and not shown to be a root seed: the mark of
	// it, or of its file where that did not open.
	NotShown string `json:"not_shown,omitempty"`
	// Held is the identity the device holds then, "" for none.
	Held string `json:"held,omitempty"`
}

func whereItIsSaidWhatIsLeft(dir string) string { return filepath.Join(dir, "left.json") }

// markOfAFile is the mark of a root seed's file that does not open.
func markOfAFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "file:" + hex.EncodeToString(sum[:])
}

// markOfTheSeedInUse is the mark of the seed in use, or of its file where that does not
// open, and why it does not.
func (s *Service) markOfTheSeedInUse() (string, error) {
	path := filepath.Join(s.DataDir, theSeedsFile)
	now, err := secureenclave.TheSeedAt(s.DataDir, path)
	defer clear(now)
	if err != nil {
		return markOfAFile(path), err
	}
	return seedMark(now), nil
}

// endSessionButLeaveItsSeed is endSession, and leaves the root seed the device had where
// it is, unless that is in use, and one that was taken out of use unread.
func (s *Service) endSessionButLeaveItsSeed(rec *sessionRecord) error {
	id := rec.Session.ID
	dir := s.beforeDir(id)
	h := s.theSeedsHere(rec)
	left := []string{filepath.Join(dir, whereTheSeedInUseIsLeft)}
	if !h.own {
		left = append(left, theCopyKept(dir, whereTheSeedIsKept))
	}
	left = slices.DeleteFunc(left, func(path string) bool { _, err := os.Lstat(path); return os.IsNotExist(err) })
	held, _, err := s.theIdentityHeld()
	if err != nil {
		return err
	}
	s.mu.Lock()
	says := whatIsLeftOfASession{SeedBefore: rec.SeedBefore, Held: held}
	puttingBack := rec.Session.PuttingBack != ""
	s.mu.Unlock()
	switch {
	case len(left) == 0, !puttingBack && errors.Is(h.inUse, secureenclave.ErrNoRootSeed):
		return s.endSession(id) // the last: another recovery took it away (theSeedAtACancel)
	}
	if !h.shown() {
		letGo := s.holdTheSecretFor(theSeedsFile)
		says.NotShown, _ = s.markOfTheSeedInUse()
		letGo()
	}
	body, err := json.Marshal(says)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(whereItIsSaidWhatIsLeft(dir), body, 0o600); err != nil {
		return err
	}
	log.Printf("[recovery] the root seed this device had is not in use, and its copy stays")
	return s.endSession(id, append(left, whereItIsSaidWhatIsLeft(dir))...)
}

// removeAllBut removes every file under dir but those named, and the folders that are
// empty then.
func removeAllBut(dir string, but []string) error {
	var folders []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			folders = append(folders, path)
			return nil
		case slices.Contains(but, path):
			return nil
		}
		return os.Remove(path)
	})
	if err != nil {
		return err
	}
	for _, folder := range slices.Backward(folders) {
		_ = os.Remove(folder) // one that holds what stays is not empty
	}
	return nil
}

// theSeedInUseGoes takes the root seed in use away at a reset, since it does not open
// and nothing takes its place. One the hardware refuses is left beside the copy.
func (s *Service) theSeedInUseGoes(rec *sessionRecord) error {
	if refusedByTheHardware(s.theSeedsHere(rec).inUse) {
		if err := s.leaveTheSeedInUse(rec); err != nil {
			return err
		}
	}
	return s.removeARestoredFile(theSeedsFile)
}

// leaveTheSeedInUse moves the root seed in use, which does not open now, beside the
// copy. Once: what is in use after that came from the copy.
func (s *Service) leaveTheSeedInUse(rec *sessionRecord) error {
	defer s.holdTheSecretFor(theSeedsFile)()
	to := filepath.Join(s.beforeDir(rec.Session.ID), whereTheSeedInUseIsLeft)
	if _, err := os.Lstat(to); !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	return os.Rename(filepath.Join(s.DataDir, theSeedsFile), to)
}

// PutBackASeedThatWasLeft puts the root seed the device had back, where a session that
// has ended left it, it opens now, and nothing sound is in use. Asked at a start and a
// log-in, once every put-back that can be finished is.
func (s *Service) PutBackASeedThatWasLeft() {
	found, err := filepath.Glob(whereItIsSaidWhatIsLeft(s.beforeDir("*")))
	if err != nil || len(found) == 0 {
		return
	}
	s.mu.Lock()
	for _, rec := range s.sessions {
		if hasBegun(rec.Session) {
			s.mu.Unlock()
			return // the seed in use may be that recovery's
		}
	}
	s.mu.Unlock()
	for _, path := range found {
		dir := filepath.Dir(path)
		if _, err := os.Lstat(strings.TrimSuffix(dir, ".before") + ".json"); !os.IsNotExist(err) {
			continue // its session has not ended
		}
		if err := s.putBackTheSeedLeftIn(dir); err != nil {
			log.Printf("[recovery] the root seed kept in %s is not put back now: %v", filepath.Base(dir), err)
		}
	}
}

func (s *Service) putBackTheSeedLeftIn(dir string) error {
	raw, err := os.ReadFile(whereItIsSaidWhatIsLeft(dir))
	if err != nil {
		return err
	}
	var says whatIsLeftOfASession
	if err := json.Unmarshal(raw, &says); err != nil {
		return err
	}
	held, events, err := s.theIdentityHeld()
	if err != nil {
		return err
	}
	makesItsKey := func([]byte) bool { return false }
	if held != "" {
		id, err := s.Store.GetIdentity()
		if err != nil || id == nil {
			return errors.Join(err, errors.New("the identity this device holds cannot be read"))
		}
		makesItsKey = func(seed []byte) bool { return makesAKeyOf(id, events, seed) }
	}
	defer s.holdTheSecretFor(theSeedsFile)()
	mark, inUse := s.markOfTheSeedInUse()
	if inUse == nil && mark == says.SeedBefore {
		return s.removeWhatIsLeftOf(mark, dir)
	}
	switch {
	case errors.Is(inUse, secureenclave.ErrNoRootSeed), errors.Is(inUse, secureenclave.ErrTheSeedIsDamaged):
	case mark != "" && mark == says.NotShown && (inUse == nil || refusedByTheHardware(inUse)):
	default:
		return nil // it came since, or was shown to be a root seed then
	}
	for _, from := range []string{theCopyKept(dir, whereTheSeedIsKept), filepath.Join(dir, whereTheSeedInUseIsLeft)} {
		seed, err := secureenclave.TheSeedAt(s.DataDir, from)
		if errors.Is(err, secureenclave.ErrNoRootSeed) {
			continue
		}
		// Beside an identity that came since, whose key it does not make, it would
		// only keep that one's words out.
		its := err == nil && (held == says.Held && seedMark(seed) == says.SeedBefore || held != "" && makesItsKey(seed))
		clear(seed)
		if err != nil {
			log.Printf("[recovery] a root seed kept here does not open now, and stays: %v", err)
		}
		if !its {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(s.DataDir, theSeedsFile)), 0o700); err != nil {
			return err
		}
		body, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		if err := atomicfile.Write(filepath.Join(s.DataDir, theSeedsFile), body, 0o600); err != nil {
			return err
		}
		if s.TheRootSeedChanged != nil {
			s.TheRootSeedChanged()
		}
		log.Printf("[recovery] the root seed this device had opens, and is in use again")
		return s.removeWhatIsLeftOf(says.SeedBefore, dir)
	}
	return nil
}

// removeWhatIsLeftOf removes what was left in dir, now that the seed of mark is in use
// again. A seed taken out of use that is not shown to be the same one stays.
func (s *Service) removeWhatIsLeftOf(mark, dir string) error {
	path := filepath.Join(dir, whereTheSeedInUseIsLeft)
	seed, err := secureenclave.TheSeedAt(s.DataDir, path)
	defer clear(seed)
	if errors.Is(err, secureenclave.ErrNoRootSeed) || err == nil && seedMark(seed) == mark {
		return os.RemoveAll(dir)
	}
	return removeAllBut(dir, []string{path, whereItIsSaidWhatIsLeft(dir)})
}
