package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// What the root seed in use, its kept copy, the kept database and the record are
// found as when a device starts with a put-back unfinished.
const (
	isSound           = "sound"
	isUnreadable      = "unreadable now"
	isDamaged         = "damaged"
	isMissing         = "missing"
	isUnknown         = "wrapped as this build does not know"
	isAnother         = "other bytes"
	isEmpty           = "empty"
	isZeros           = "zeros"
	isCutInHalf       = "cut in half"
	isHalfAsAPlainOne = "half of a plain one"
	hasOneByteChanged = "with one byte changed"
	isPlain           = "from before the envelope"
	isAnotherSealed   = "other bytes, sealed by a start"
	isHalfSealed      = "half of a plain one, sealed by a start"
	makesTheKey       = "another that makes the key of the identity held"
	isAside           = "set aside"
	isAsideNotNow     = "set aside, unreadable now"
	isAsideBroken     = "set aside, damaged"
	isAsideOther      = "set aside, other bytes"
	itsOwn            = "its own"
)

// aStateOfThePutBack is one combination. None is left out: damage on a disk, or
// a file another program holds, may come to any of them at any time.
type aStateOfThePutBack struct {
	seed, copied           string
	databaseGone, noRecord bool
}

func (c aStateOfThePutBack) String() string {
	s := fmt.Sprintf("seed %s, copy %s", c.seed, c.copied)
	if c.databaseGone {
		s += ", kept database gone"
	}
	if c.noRecord {
		s += ", record empty"
	}
	return s
}

var (
	anotherSeed   = bytes.Repeat([]byte("another seed"), 6)[:64]
	anUnknownSeed = []byte(`{"v":2,"wrap":"a-later-scheme","blob":"` + strings.Repeat("A", 88) + `"}`)
)

func whereTheSeedIsSetAside(t *testing.T, dir string) string {
	sum := sha256.Sum256([]byte("files/" + filepath.ToSlash(seedsFile)))
	return filepath.Join(keptBy(t, dir), "back", hex.EncodeToString(sum[:]))
}

// on brings a disk into the state c. readable has what cannot be read now read
// again, and a root seed wrapped as this build does not know as the build that
// wrapped it finds it, which is sound.
func (c aStateOfThePutBack) on(t *testing.T, r *anImportedRecovery, dir string, its []byte) (readable func()) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	kept, seed := keptBy(t, dir), filepath.Join(dir, seedsFile)
	copied := filepath.Join(kept, "files", seedsFile)
	own, err := os.ReadFile(copied)
	must(err)
	if strings.HasPrefix(c.copied, isAside) {
		aside := whereTheSeedIsSetAside(t, dir)
		must(os.MkdirAll(filepath.Dir(aside), 0o700))
		must(os.Rename(copied, aside))
		must(os.WriteFile(seed, own, 0o600)) // which is when a copy is set aside
		copied = aside
	}
	var closed []string
	switch c.seed {
	case isUnreadable:
		closed = append(closed, seed)
	case isDamaged:
		must(os.WriteFile(seed, []byte("damaged"), 0o600))
	case isMissing:
		must(os.Remove(seed))
	case isUnknown:
		must(os.WriteFile(seed, anUnknownSeed, 0o600))
	case isAnother:
		must(os.WriteFile(seed, anotherSeed, 0o600))
	case isEmpty:
		must(os.WriteFile(seed, nil, 0o600))
	case isZeros:
		must(os.WriteFile(seed, make([]byte, len(own)), 0o600))
	case isCutInHalf:
		must(os.WriteFile(seed, own[:len(own)/2], 0o600))
	case isHalfAsAPlainOne:
		must(os.WriteFile(seed, its[:len(its)/2], 0o600))
	case hasOneByteChanged:
		must(os.WriteFile(seed, withOneByteOfTheSealedSeedChanged(t, own), 0o600))
	case isPlain:
		must(os.WriteFile(seed, its, 0o600))
	case isAnotherSealed, isHalfSealed:
		plain := anotherSeed
		if c.seed == isHalfSealed {
			plain = its[:len(its)/2]
		}
		must(os.WriteFile(seed, plain, 0o600))
		sessions, away := filepath.Join(dir, "recovery_sessions"), filepath.Join(dir, "away")
		must(os.Rename(sessions, away)) // or that start would put its own back
		s := r.startedOn(t, dir)
		now, err := secureenclave.LoadRootSeed(dir)
		s.Stop()
		if raw, _ := os.ReadFile(seed); err != nil || !bytes.Equal(now, plain) || bytes.Equal(raw, plain) {
			t.Fatalf("no start sealed the bytes: %v", err)
		}
		must(os.RemoveAll(sessions))
		must(os.Rename(away, sessions))
	case makesTheKey:
		must(os.WriteFile(seed, anotherSeed, 0o600))
		theIdentityHeldIsMadeBy(t, dir, anotherSeed)
	}
	switch c.copied {
	case isUnreadable, isAsideNotNow:
		closed = append(closed, copied)
	case isDamaged, isAsideBroken:
		must(os.WriteFile(copied, []byte("damaged"), 0o600))
	case isMissing:
		must(os.Remove(copied))
	case isAnother, isAsideOther:
		must(os.WriteFile(copied, anotherSeed, 0o600))
	}
	if c.databaseGone {
		must(os.Remove(filepath.Join(kept, "identity.db")))
	}
	if c.noRecord {
		must(os.Truncate(filepath.Join(kept, "record.json"), 0))
	}
	for _, path := range closed {
		must(os.Chmod(path, 0))
	}
	return func() {
		if c.seed == isUnknown {
			must(os.WriteFile(seed, own, 0o600))
		}
		for _, path := range closed {
			if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}
}

// theIdentityHeldIsMadeBy has the identity on the disk dir name the key that seed
// makes for it as the one in force.
func theIdentityHeldIsMadeBy(t *testing.T, dir string, seed []byte) {
	t.Helper()
	held, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	id, err := held.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("no identity is held: %v", err)
	}
	from, err := ownKeyPathOf(id).SigningSeed(seed, id.KeyGeneration)
	if err != nil {
		t.Fatal(err)
	}
	key := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(from).Public().(ed25519.PublicKey))
	if _, err := held.DB().Exec("UPDATE identity SET public_key = ?", key); err != nil {
		t.Fatal(err)
	}
}

// seedsOn names the sound root seeds on the disk dir, in use or kept: the one the
// device had, another, and one a later build wrapped. own is the first, as stored.
func seedsOn(t *testing.T, dir string, its, own []byte) (found []string) {
	t.Helper()
	paths := []string{filepath.Join(dir, seedsFile)}
	for _, kept := range firstMatches(filepath.Join(dir, "recovery_sessions", "*.before")) {
		paths = append(paths, filepath.Join(kept, "files", seedsFile), whereTheSeedIsSetAside(t, dir))
	}
	for n, path := range paths {
		if raw, _ := os.ReadFile(path); n > 0 && bytes.Equal(raw, anotherSeed) {
			continue // a copy that is not the seed it had is none
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		_ = os.Chmod(path, 0o600)
		raw, _ := os.ReadFile(path)
		var opened []byte
		if n == 0 {
			opened, _ = secureenclave.LoadRootSeed(dir)
		}
		_ = os.Chmod(path, info.Mode())
		switch {
		case bytes.Equal(raw, own), bytes.Equal(opened, its):
			found = append(found, itsOwn)
		case bytes.Equal(raw, anotherSeed), bytes.Equal(opened, anotherSeed):
			found = append(found, isAnother)
		case bytes.Equal(raw, anUnknownSeed):
			found = append(found, isUnknown)
		}
	}
	return found
}

func firstMatches(pattern string) []string {
	found, _ := filepath.Glob(pattern)
	return found[:min(len(found), 1)]
}

const tryAgain, cancelIt, resetIt = "try again", "cancel", "reset"

var theWaysOutOfAPutBack = []string{tryAgain, cancelIt, resetIt}

// asks takes one of the ways out on s, and answers its code and what it says.
func (r *anImportedRecovery) asks(t *testing.T, s *CoreServer, way string) (int, string) {
	t.Helper()
	switch way {
	case tryAgain:
		w := abandons(t, s, r.id, local)
		return w.Code, w.Body.String()
	case cancelIt:
		w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel")
		return w.Code, w.Body.String()
	}
	w := answers(s, http.MethodPost, "/api/reset")
	return w.Code, w.Body.String()
}

// theWaysNamedIn are those a refusal names. A cancel comes before the reset it is
// named with, which waits for it.
func theWaysNamedIn(said string) (named []string) {
	said = strings.ToLower(said)
	if strings.Contains(said, "cancel it") {
		return []string{cancelIt}
	}
	if strings.Contains(said, "abandon it again") || strings.Contains(said, ". ask again") {
		named = append(named, tryAgain)
	}
	if strings.Contains(said, "reset this device") || strings.Contains(said, "ask for the reset again") {
		named = append(named, resetIt)
	}
	return named
}

// Whatever is damaged, missing or not readable now when a device starts with a
// put-back unfinished: no sound root seed goes from it before a way out answered
// that it went through, one does, the device takes a recovery by the words then,
// and every refusal names a way that does. Where something merely cannot be read
// now, that way may wait until it can.
//
// One server runs at a time: one that starts installs what the whole program asks
// about its gate.
func TestNoSeedIsLostAndAWayWorksWhateverIsDamaged(t *testing.T) { walksEveryState(t, false, false) }

// The same where the kept database is gone, where the record of what the recovery
// replaced is empty, and where both are.
func TestNoSeedIsLostAndAWayWorksWithTheDatabaseGone(t *testing.T) { walksEveryState(t, true, false) }
func TestNoSeedIsLostAndAWayWorksWithTheRecordEmpty(t *testing.T)  { walksEveryState(t, false, true) }
func TestNoSeedIsLostAndAWayWorksWithBoth(t *testing.T)            { walksEveryState(t, true, true) }

// The same for what else a disk may leave of the root seed in use, before a start
// seals it as a seed from before the envelope and after, for an honest one from
// before the envelope, and for one that came since and is not lost either.
func TestNoSeedIsLostAndAWayWorksWhateverIsLeftOfTheSeedInUse(t *testing.T) {
	walks, others := theWalks(t), []string{isEmpty, isZeros, isCutInHalf, isHalfAsAPlainOne, hasOneByteChanged, isPlain,
		isAnotherSealed, isHalfSealed, makesTheKey}
	for _, seed := range others {
		for _, copied := range []string{isSound, isAside, isMissing, isAsideBroken} {
			for _, damage := range []aStateOfThePutBack{{}, {databaseGone: true}, {noRecord: true}} {
				walks(aStateOfThePutBack{seed, copied, damage.databaseGone, damage.noRecord})
			}
		}
	}
}

func walksEveryState(t *testing.T, databaseGone, noRecord bool) {
	t.Helper()
	walks := theWalks(t)
	for _, seed := range []string{isSound, isUnreadable, isDamaged, isMissing, isUnknown, isAnother} {
		for _, copied := range []string{isSound, isUnreadable, isDamaged, isMissing, isAside, isAsideNotNow, isAsideBroken,
			isAnother, isAsideOther} {
			walks(aStateOfThePutBack{seed, copied, databaseGone, noRecord})
		}
	}
}

// theWalks stops a device as its recovery is put back, and answers what walks each
// state from there.
func theWalks(t *testing.T) func(aStateOfThePutBack) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a file nobody may read cannot be made here")
	}
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	r.bob.core.witnessReadLimiter() // its bound is per minute, and this asks more
	r.bob.core.witnessLimiter = newIPRateLimiter(100000, time.Minute)
	from := stops.at["put-back: no file written"]
	own, err := os.ReadFile(filepath.Join(keptBy(t, from), "files", seedsFile))
	if err != nil {
		t.Fatal(err)
	}
	done := recoveredOnto{}
	return func(c aStateOfThePutBack) {
		t.Run(c.String(), func(t *testing.T) { r.walks(t, c, from, its, own, done) })
	}
}

// aWalk is a device started in one state, on a disk of its own.
type aWalk struct {
	*testing.T
	c        aStateOfThePutBack
	r        *anImportedRecovery
	s        *CoreServer
	its, own []byte
	had      []string // the sound root seeds it started with
	readable func()
	done     recoveredOnto
}

func (r *anImportedRecovery) startsIn(t *testing.T, c aStateOfThePutBack, from string, its, own []byte, done recoveredOnto) *aWalk {
	t.Helper()
	dir := diskOf(t, from)
	w := &aWalk{T: t, c: c, r: r, its: its, own: own, readable: c.on(t, r, dir, its), done: done}
	w.had = seedsOn(t, dir, its, own)
	if c.seed != makesTheKey && (slices.Contains(w.had, itsOwn) || c.copied == isUnreadable) {
		// Nothing shows the other bytes to be a seed, and its own takes their place.
		w.had = slices.DeleteFunc(w.had, func(one string) bool { return one == isAnother })
	}
	w.s = r.startedOn(t, dir)
	w.holdsThemAll("the start")
	return w
}

func (w *aWalk) now() []string { return seedsOn(w.T, w.s.DataDir, w.its, w.own) }

func (w *aWalk) holdsThemAll(after string) {
	w.Helper()
	now := w.now()
	for _, one := range w.had {
		if !slices.Contains(now, one) {
			w.Errorf("after %s the root seed that is %s is gone", after, one)
		}
	}
}

// takes asks for way, and answers whether it went through and what it says.
func (w *aWalk) takes(way, when string) (bool, string) {
	w.Helper()
	held, _ := w.s.DataStore.GetIdentity()
	code, answer := w.r.asks(w.T, w.s, way)
	if code != http.StatusOK || way == tryAgain {
		w.holdsThemAll(way + when)
	}
	if code != http.StatusOK {
		if id, err := w.s.DataStore.GetIdentity(); err != nil || way == resetIt && id == nil && held != nil {
			w.Errorf("%s was refused, and cleared the identity: %v", way+when, err)
		}
		return false, answer
	}
	if now := w.now(); slices.Contains(w.had, itsOwn) && !slices.Contains(now, itsOwn) &&
		(w.c.seed != makesTheKey || !slices.Contains(now, isAnother)) {
		w.Errorf("after %s the device holds neither the root seed it had nor one that makes its identity's key", way+when)
	}
	w.takesARecovery(way + when)
	return true, answer
}

// recoveredOnto are the devices a recovery was made onto, by what they were left
// holding: one more onto the same proves nothing new, and lengthens the key log at
// the witness, which slows each that follows.
type recoveredOnto map[string]*httptest.ResponseRecorder

// whatIsLeft says what a device holds: its files by name, the root seeds, whether
// the one in use opens, and whether it has an identity.
func (w *aWalk) whatIsLeft() string {
	w.Helper()
	id, err := w.s.DataStore.GetIdentity()
	if err != nil {
		w.Fatal(err)
	}
	seed, err := secureenclave.LoadRootSeed(w.s.DataDir)
	said := fmt.Sprintln(id != nil, w.now(), len(seed), err == nil, errors.Is(err, secureenclave.ErrTheSeedIsDamaged))
	if err := filepath.WalkDir(w.s.DataDir, func(path string, d fs.DirEntry, err error) error {
		// What SQLite and a write under way keep beside a file comes and goes.
		if err == nil && !d.IsDir() && !strings.Contains(path, ".tmp") && !strings.HasSuffix(path, "-wal") && !strings.HasSuffix(path, "-shm") {
			said += strings.TrimPrefix(path, w.s.DataDir) + "\n"
		}
		return nil
	}); err != nil {
		w.Fatal(err)
	}
	return said
}

// takesARecovery fails where the device, which nothing holds any longer, does not
// take a recovery by the words. Where it holds another root seed, or one it does
// not know, that comes after a reset, or says why it does not.
func (w *aWalk) takesARecovery(after string) {
	w.Helper()
	if w.s.aPutBackIsUnfinished() {
		w.Errorf("after %s the put-back is unfinished", after)
	}
	now, left := w.now(), w.whatIsLeft()
	rec, was := w.done[left]
	if !was {
		rec = restoreThrough(w.T, w.s, w.r.backup, sealTestMnemonic)
		w.done[left] = rec
	}
	if rec.Code != http.StatusOK && !slices.Contains(now, isUnknown) && (len(w.had) > 0 && w.had[0] == itsOwn || !w.holdsBytesThatOpen()) {
		w.Errorf("after %s no recovery goes through: %d %s", after, rec.Code, rec.Body)
	}
}

// holdsBytesThatOpen is whether the root seed in use opens and is not its own. No
// sound copy was left to take its place, and nothing shows whose it is, so it stays.
func (w *aWalk) holdsBytesThatOpen() bool {
	now, err := secureenclave.LoadRootSeed(w.s.DataDir)
	return err == nil && !bytes.Equal(now, w.its)
}

func (r *anImportedRecovery) walks(t *testing.T, c aStateOfThePutBack, from string, its, own []byte, done recoveredOnto) {
	said := map[string]string{} // what refused, by who said it
	works, later := map[string]bool{}, map[string]bool{}
	var w *aWalk
	starts := func() *aWalk {
		if w != nil {
			w.s.Stop() // before another starts in this program
		}
		return r.startsIn(t, c, from, its, own, done)
	}
	w = starts()
	if !w.s.aPutBackIsUnfinished() {
		t.Log("RESULT the start ends it")
		w.takesARecovery("the start")
		return
	}
	said["a refusal"] = answers(w.s, http.MethodGet, "/api/contacts").Body.String()
	for n, way := range theWaysOutOfAPutBack { // one that is refused changes nothing, and the next is asked there
		var answer string
		if works[way], answer = w.takes(way, ""); !works[way] {
			said[way] = answer
		} else if n+1 < len(theWaysOutOfAPutBack) {
			w = starts()
		}
	}
	if strings.Contains(c.seed+c.copied, isUnreadable) || c.seed == isUnknown {
		starts := func() *aWalk {
			w := starts()
			w.readable()
			w.had = w.now()
			if c.seed == isAnother && slices.Contains(w.had, itsOwn) {
				w.had = []string{itsOwn}
			}
			return w
		}
		w = starts()
		for n, way := range theWaysOutOfAPutBack {
			if later[way], _ = w.takes(way, ", once all can be read"); later[way] && n+1 < len(theWaysOutOfAPutBack) {
				w = starts()
			}
		}
	}
	t.Logf("RESULT now %v, later %v", works, later)
	if !works[tryAgain] && !works[cancelIt] && !works[resetIt] && !later[tryAgain] && !later[cancelIt] && !later[resetIt] {
		t.Error("no way out")
	}
	for by, answer := range said {
		named := theWaysNamedIn(answer)
		if len(named) == 0 || !works[named[len(named)-1]] && !later[named[len(named)-1]] {
			t.Errorf("%s names %v, and what works is %v, later %v: %s", by, named, works, later, answer)
		}
	}
}
