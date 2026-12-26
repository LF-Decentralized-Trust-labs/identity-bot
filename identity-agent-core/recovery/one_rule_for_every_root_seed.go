package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"identity-agent-core/atomicfile"
	"identity-agent-core/secureenclave"
)

// A device whose recovery is put back, cancelled or reset may hold more than one root
// seed: the one in use, the copy kept of the one it had, and those that were set aside.
// What is put in use and what is removed is decided here, for every one of them:
//
//  1. A seed is written over or removed only where it is shown not to be needed: a
//     sound one that is the same stays, its bytes are damaged and it is in use, it is
//     the one the recovery wrote and that is put back, or it was taken away on purpose.
//     That the hardware refuses it, or that it cannot be read now, shows nothing. Where
//     another goes in its place it is set aside first, where a change of the identity
//     secret finds it (RegisterACopyOfTheRootSeed).
//  2. Beside an identity that stays, only a seed that makes a key of that identity is
//     put in use. Otherwise what is in use stays, and what is kept stays beside it.
//  3. That no seed is in use says that it was taken away on purpose only where that was
//     recorded as it was done (sessionRecord.SeedTaken).
//
// A recovery that finishes asks once more before all that was kept for any recovery goes
// (whatStaysAtAFinish). Where the seed in use is the recovery's own and opens, all goes.
// Where it does not, a sound copy of that one takes its place, and otherwise they stay.

// anActOnSeeds is what is being done to a device that holds them.
type anActOnSeeds int

const (
	// aCancelOf leaves what the device holds.
	aCancelOf anActOnSeeds = iota
	// aPutBackOf, also at a reset, takes away what the recovery wrote.
	aPutBackOf
	// aStartAfter is a start or a log-in once the session has ended.
	aStartAfter
	// aFinishOf is a recovery that finishes. Its own seed is one of its identity's, also
	// where a machine makes the identity's key from it in a way of its own.
	aFinishOf
)

// aRootSeed is one of the root seeds here.
type aRootSeed struct {
	path string
	// why is nil where it opens, and otherwise as secureenclave.TheSeedAt says it.
	why error
	// mark is seedMark, or markOfAFile where it does not open.
	mark string
	// makes is that it makes a key of the identity that stays.
	makes bool
}

// seedsUnderTheRule is what a device holds of root seeds, and what is known of them.
type seedsUnderTheRule struct {
	act   anActOnSeeds
	inUse aRootSeed
	// had is the copy of the one the device had, its path "" for none, and aside are
	// those set aside.
	had   aRootSeed
	aside []aRootSeed
	// before and wrote are the marks of the one the device had and of the recovery's,
	// "" where that is not known.
	before, wrote string
	// taken is that the one it had was taken away on purpose.
	taken bool
	// held is the identity that stays, "" for none.
	held string
	// left is what was written down as the session ended, for aStartAfter.
	left whatIsLeftOfASession
}

// whereSeedsAreSetAside is the folder, in what a restore keeps, that a root seed is
// moved to as it goes out of use, each into a numbered folder of its own.
const whereSeedsAreSetAside = "in_use"

// aSeedWasMoved is called after each change to a root seed's file. A test stops there.
var aSeedWasMoved = func() {}

// theSeedsUnderTheRule reads them, for what is kept in dir. The caller holds the secret
// (holdTheSecretFor).
func (s *Service) theSeedsUnderTheRule(dir string, act anActOnSeeds) (*seedsUnderTheRule, error) {
	r := &seedsUnderTheRule{act: act}
	held, events, err := s.theIdentityHeld()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	rec := s.sessions[strings.TrimSuffix(filepath.Base(dir), ".before")]
	var sess Session
	recorded := false
	if rec != nil {
		sess, r.before = rec.Session, rec.SeedBefore
		r.taken = rec.SeedTaken && act != aFinishOf // which wrote it again since
		if recorded = rec.Wrote != nil; recorded {
			r.wrote = rec.Wrote.Seed
		}
	}
	s.mu.Unlock()
	if act == aStartAfter {
		raw, err := os.ReadFile(whereItIsSaidWhatIsLeft(dir))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &r.left); err != nil {
			return nil, err
		}
		r.before, r.wrote = r.left.SeedBefore, r.left.Wrote
	}
	// The recovery's own identity goes with a put-back, until the database is back.
	_, back := os.Lstat(whereACopyIsOnceBack(dir, "identity.db"))
	if act != aPutBackOf || held != sess.IdentityAID || !os.IsNotExist(back) {
		r.held = held
	}
	makes := func([]byte) bool { return false }
	if r.held != "" {
		id, err := s.Store.GetIdentity()
		if err != nil || id == nil {
			return nil, errors.Join(err, errors.New("the identity this device holds cannot be read"))
		}
		makes = func(seed []byte) bool { return makesAKeyOf(id, events, seed) }
	}
	read := func(path string) aRootSeed {
		seed, err := secureenclave.TheSeedAt(s.DataDir, path)
		defer clear(seed)
		if err != nil {
			return aRootSeed{path: path, why: err, mark: markOfAFile(path)}
		}
		mark := seedMark(seed)
		return aRootSeed{path: path, mark: mark, makes: makes(seed) || act == aFinishOf && mark == r.wrote}
	}
	r.inUse = read(filepath.Join(s.DataDir, theSeedsFile))
	if r.had = read(theCopyKept(dir, whereTheSeedIsKept)); errors.Is(r.had.why, secureenclave.ErrNoRootSeed) {
		r.had = aRootSeed{why: secureenclave.ErrNoRootSeed}
	}
	// A folder that cannot be read is not an empty one: it stays as a seed that cannot be
	// read does.
	aside := filepath.Join(dir, whereSeedsAreSetAside)
	set, err := os.ReadDir(aside)
	if err != nil && !isNotThere(err) {
		r.aside = append(r.aside, aRootSeed{path: aside, why: err})
	}
	for _, folder := range set {
		if !folder.IsDir() {
			continue
		}
		if seed := read(filepath.Join(aside, folder.Name(), filepath.Base(theSeedsFile))); !errors.Is(seed.why, secureenclave.ErrNoRootSeed) {
			r.aside = append(r.aside, seed)
		}
	}
	if act == aFinishOf && !recorded && r.inUse.why == nil {
		r.inUse.makes = true // a session saved before what it wrote was recorded
	}
	if _, once := theSeedSetAside(dir); !recorded && act == aPutBackOf && r.inUse.why == nil && !once &&
		(sess.ApprovedTip != "" || held != "" && held == sess.IdentityAID) {
		r.wrote = r.inUse.mark // a session saved before that was recorded (theSeedsHere)
	}
	return r, nil
}

// stays is whether the seed in use is the one to be in use.
func (r *seedsUnderTheRule) stays() bool {
	u := r.inUse
	switch {
	case u.why != nil:
		return false
	case r.held != "":
		return u.makes
	case r.before != "" && u.mark == r.before:
		return true
	case r.act == aCancelOf:
		return u.mark == r.wrote
	}
	return r.act == aStartAfter && u.mark != r.left.NotShown // it came since, or was shown to be one
}

// instead is the seed that is to be in use in place of the one that is, nil for none.
func (r *seedsUnderTheRule) instead() *aRootSeed {
	if r.stays() {
		return nil
	}
	if u := r.inUse; r.act == aStartAfter {
		switch {
		case cannotBeReadNow(u.why):
			return nil // which may pass, and the next start asks again
		case r.held != "":
		case r.left.Held != "", refusedByTheHardware(u.why) && u.mark != r.left.NotShown:
			return nil // it came since
		}
	}
	for n, seed := range append([]aRootSeed{r.had}, r.aside...) {
		switch {
		case seed.why != nil, n == 0 && r.taken:
		case r.held != "" && seed.makes, r.held == "" && seed.mark == r.before,
			r.held == "" && r.before == "" && n == 0:
			return &seed
		}
	}
	return nil
}

// cannotBeToldYet is why it is not known now whether one that is kept is to be in use.
// A cancel beside an identity that stays, and a finish, do not wait for that: what is in
// use stays, and so does the copy, which a later start asks for again.
func (r *seedsUnderTheRule) cannotBeToldYet() error {
	if r.held != "" && (r.act == aCancelOf || r.act == aFinishOf) {
		return nil
	}
	if !r.stays() && !r.taken && cannotBeReadNow(r.had.why) {
		return fmt.Errorf("the copy of the root seed this device had cannot be read now: %w", r.had.why)
	}
	return nil
}

// mayBeWrittenOver is whether the seed in use is shown not to be needed.
func (r *seedsUnderTheRule) mayBeWrittenOver() bool {
	u := r.inUse
	if u.why != nil {
		return errors.Is(u.why, secureenclave.ErrNoRootSeed) || errors.Is(u.why, secureenclave.ErrTheSeedIsDamaged)
	}
	if r.isTheRecoverys(u) {
		return true
	}
	for _, kept := range append([]aRootSeed{r.had}, r.aside...) {
		if kept.why == nil && kept.mark == u.mark {
			return true
		}
	}
	return false
}

// isTheRecoverys is whether seed is one a put-back takes away.
func (r *seedsUnderTheRule) isTheRecoverys(seed aRootSeed) bool {
	return r.act != aCancelOf && seed.why == nil && seed.mark == r.wrote && r.wrote != r.before && !seed.makes
}

// kept are the paths of those kept that are not shown not to be needed.
func (r *seedsUnderTheRule) kept() (paths []string) {
	for n, seed := range append([]aRootSeed{r.had}, r.aside...) {
		switch {
		case seed.path == "",
			seed.mark != "" && seed.mark == r.inUse.mark, // the same one, or the same file, is in use
			n == 0 && (r.taken || r.inUse.why == nil && r.before != "" && r.inUse.mark == r.before),
			n > 0 && r.isTheRecoverys(seed):
		default:
			paths = append(paths, seed.path)
		}
	}
	return paths
}

// goesOutOfUse has the seed in use not be there, for another to take its place or for
// none. It is set aside unless it is shown not to be needed. The caller holds the secret.
func (s *Service) goesOutOfUse(r *seedsUnderTheRule, dir string) error {
	path := filepath.Join(s.DataDir, theSeedsFile)
	if errors.Is(r.inUse.why, secureenclave.ErrNoRootSeed) {
		return nil
	}
	if r.mayBeWrittenOver() {
		if err := s.recordThatItIsTaken(r, dir); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		aSeedWasMoved()
		return nil
	}
	for n := 1; ; n++ {
		to := filepath.Join(dir, whereSeedsAreSetAside, strconv.Itoa(n), filepath.Base(theSeedsFile))
		if _, err := os.Lstat(to); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		if err := os.Rename(path, to); err != nil {
			return err
		}
		aSeedWasMoved()
		return nil
	}
}

// recordThatItIsTaken records, where the seed in use is the one the recovery wrote, and
// so goes on purpose, that it does: for every other recovery that keeps a copy of it as
// the one the device had.
func (s *Service) recordThatItIsTaken(r *seedsUnderTheRule, dir string) error {
	if !r.isTheRecoverys(r.inUse) {
		return nil
	}
	s.mu.Lock()
	var others []*sessionRecord
	for id, rec := range s.sessions {
		if s.beforeDir(id) != dir && !rec.SeedTaken {
			others = append(others, rec)
		}
	}
	s.mu.Unlock()
	for _, rec := range others {
		seed, err := secureenclave.TheSeedAt(s.DataDir, theCopyKept(s.beforeDir(rec.Session.ID), whereTheSeedIsKept))
		same := err == nil && seedMark(seed) == r.inUse.mark
		clear(seed)
		if !same {
			continue
		}
		s.mu.Lock()
		rec.SeedTaken = true
		s.mu.Unlock()
		if err := s.writeSession(rec); err != nil {
			s.mu.Lock()
			rec.SeedTaken = false // it is only once it is written, and is written again
			s.mu.Unlock()
			return fmt.Errorf("record that a root seed is taken away: %w", err)
		}
	}
	return nil
}

// putInUse puts seed, which is kept in dir, in use in place of what is.
func (s *Service) putInUse(r *seedsUnderTheRule, dir string, seed *aRootSeed) error {
	body, err := os.ReadFile(seed.path)
	if err != nil {
		return err
	}
	path := filepath.Join(s.DataDir, theSeedsFile)
	if r.mayBeWrittenOver() {
		err = s.recordThatItIsTaken(r, dir) // and then written over in one step
	} else {
		err = s.goesOutOfUse(r, dir)
	}
	if err != nil {
		return err
	}
	// Its folder may be gone too: another recovery that made it took it away.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(path, body, 0o600); err != nil {
		return err
	}
	aSeedWasMoved()
	return nil
}

// theRightSeedIsInUse puts the seed in use that is to be, of those here and kept in dir.
// The caller holds the secret.
func (s *Service) theRightSeedIsInUse(dir string, act anActOnSeeds) (changed bool, err error) {
	r, err := s.theSeedsUnderTheRule(dir, act)
	if err != nil {
		return false, err
	}
	if seed := r.instead(); seed != nil {
		return true, s.putInUse(r, dir, seed)
	}
	return false, r.cannotBeToldYet()
}

// theSeedMadeGoes takes the seed in use away, where the device had none before the
// recovery, or none that is kept opens. The caller holds the secret.
func (s *Service) theSeedMadeGoes(dir string) error {
	r, err := s.theSeedsUnderTheRule(dir, aPutBackOf)
	if err != nil || r.held != "" && r.stays() {
		return err
	}
	return s.goesOutOfUse(r, dir)
}

// whatStaysOfItsSeeds writes down in dir which seeds stay there once the session id has
// ended by act, and answers their files and that one. None is that all of dir goes.
func (s *Service) whatStaysOfItsSeeds(id string, act anActOnSeeds) (files []string, err error) {
	dir := s.beforeDir(id)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil, nil
	}
	defer s.holdTheSecretFor(theSeedsFile)()
	r, err := s.theSeedsUnderTheRule(dir, act)
	if err != nil {
		return nil, err
	}
	if files = r.kept(); len(files) == 0 {
		return nil, nil
	}
	says := whatIsLeftOfASession{SeedBefore: r.before, Held: r.held}
	if r.before != r.wrote && act == aPutBackOf {
		says.Wrote = r.wrote
	}
	if u := r.inUse; u.why != nil || !u.makes && u.mark != r.before && u.mark != r.wrote {
		says.NotShown = u.mark
	}
	body, err := json.Marshal(says)
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(whereItIsSaidWhatIsLeft(dir), body, 0o600); err != nil {
		return nil, err
	}
	aSeedWasMoved()
	log.Printf("[recovery] a root seed this device had is not in use, and stays where the recovery kept it")
	return append(files, whereItIsSaidWhatIsLeft(dir)), nil
}

// whatStaysAtAFinish is asked as the recovery id finishes, before all that was kept for
// any recovery goes: the files that stay, by session. They are none where the seed in use
// is the recovery's own and opens, or once one that was kept is in use in its place. A
// folder this Identity Agent may not read or write stays whole, and nothing asks for it
// later: the identity goes live all the same.
func (s *Service) whatStaysAtAFinish(id string) (map[string][]string, error) {
	if s.DataDir == "" {
		return nil, nil
	}
	stays := map[string][]string{}
	for _, of := range append([]string{id}, s.everyOther(id)...) {
		act := aCancelOf
		if of == id {
			act = aFinishOf
		}
		settled, err := s.theSeedAtAFinish(id, of, act)
		if settled {
			return nil, nil
		}
		if err == nil {
			stays[of], err = s.whatStaysOfItsSeeds(of, act)
		}
		if errors.Is(err, fs.ErrPermission) {
			log.Printf("[recovery] what session %s kept cannot be read or written, and stays whole: %v", of, err)
			stays[of], err = []string{s.beforeDir(of)}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return stays, nil
}

// theSeedAtAFinish puts the seed that is to be in use there, of what the session of
// kept, and answers whether the one in use is a seed of the identity of the recovery id,
// which finishes. Where the mark of the seed that recovery wrote is known, only that one
// is put in use: another may make an earlier key of the identity and not the present one.
func (s *Service) theSeedAtAFinish(id, of string, act anActOnSeeds) (settled bool, err error) {
	defer s.holdTheSecretFor(theSeedsFile)()
	r, err := s.theSeedsUnderTheRule(s.beforeDir(id), aFinishOf)
	if err != nil || r.stays() {
		return err == nil, err
	}
	kept, err := s.theSeedsUnderTheRule(s.beforeDir(of), act)
	if err != nil {
		return false, err
	}
	if r.wrote != "" {
		kept.taken, kept.had.makes = false, kept.had.mark == r.wrote
		for n := range kept.aside {
			kept.aside[n].makes = kept.aside[n].mark == r.wrote
		}
	}
	seed := kept.instead()
	if seed == nil {
		return false, nil
	}
	if err := s.putInUse(kept, s.beforeDir(of), seed); err != nil {
		return false, err
	}
	if s.TheRootSeedChanged != nil {
		s.TheRootSeedChanged()
	}
	return true, nil
}

// putBackTheSeedLeftIn is theRightSeedIsInUse for what a session that has ended left in
// dir. What is not needed then goes.
func (s *Service) putBackTheSeedLeftIn(dir string) error {
	defer s.holdTheSecretFor(theSeedsFile)()
	changed, err := s.theRightSeedIsInUse(dir, aStartAfter)
	if err != nil {
		return err
	}
	if changed {
		log.Printf("[recovery] a root seed this device had opens, and is in use again")
		if s.TheRootSeedChanged != nil {
			s.TheRootSeedChanged()
		}
	}
	r, err := s.theSeedsUnderTheRule(dir, aStartAfter)
	if err != nil {
		return err
	}
	if stay := r.kept(); len(stay) > 0 {
		return removeAllBut(dir, append(stay, whereItIsSaidWhatIsLeft(dir)))
	}
	return os.RemoveAll(dir)
}
