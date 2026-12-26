package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A put-back that has ended may leave the device without the root seed it had: the
// hardware does not open the copy now, the copy is damaged, or another seed is in use.
// It then stays where the recovery kept it, and a change of the identity secret seals it
// again as before. It is a few kilobytes, and may be the last. A later start or log-in
// asks again (one_rule_for_every_root_seed.go). Once a recovery finishes here with
// a sound seed in use it is removed with all that was kept.

// whatIsLeftOfASession is written beside a root seed that stays once its session has
// ended.
type whatIsLeftOfASession struct {
	// SeedBefore is the mark of the root seed the device had, "" where that was not
	// recorded.
	SeedBefore string `json:"seed_before,omitempty"`
	// NotShown is what was in use then and not shown to be a root seed: the mark of
	// it, or of its file where that did not open.
	NotShown string `json:"not_shown,omitempty"`
	// Wrote is the mark of the recovery's seed where that was put back, "" otherwise.
	Wrote string `json:"wrote,omitempty"`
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

// removeAllBut removes every file under dir but those named, with all that is in one that
// is a folder, and the folders that are empty then.
func removeAllBut(dir string, but []string) error {
	var folders []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && slices.Contains(but, path):
			return fs.SkipDir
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

// PutBackASeedThatWasLeft puts the root seed the device had back, where a session that
// has ended left it, it opens now, and nothing sound is in use. Asked at a start and a
// log-in, once every put-back that can be finished is.
func (s *Service) PutBackASeedThatWasLeft() {
	kept, err := os.ReadDir(s.sessionsDir())
	if err != nil && !isNotThere(err) {
		log.Printf("[recovery] the root seeds that recoveries left cannot be listed now: %v", err)
	}
	var found []string
	for _, e := range kept {
		dir := filepath.Join(s.sessionsDir(), e.Name())
		if _, err := os.Lstat(whereItIsSaidWhatIsLeft(dir)); strings.HasSuffix(dir, ".before") && !isNotThere(err) {
			found = append(found, dir)
		}
	}
	if len(found) == 0 {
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
	for _, dir := range found {
		if _, err := os.Lstat(strings.TrimSuffix(dir, ".before") + ".json"); !os.IsNotExist(err) {
			continue // its session has not ended
		}
		if err := s.putBackTheSeedLeftIn(dir); err != nil {
			log.Printf("[recovery] the root seed kept in %s is not put back now: %v", filepath.Base(dir), err)
		}
	}
}
