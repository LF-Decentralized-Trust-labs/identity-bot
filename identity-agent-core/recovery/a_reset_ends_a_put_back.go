package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"identity-agent-core/backup"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A put-back that can never be finished, because what was kept for it is
// missing or damaged, is ended by a reset of the device: what can still be put
// back is, and nothing of the recovery is under way after it.
//
// A reset gives a kept copy up only where the copy was read and is damaged, or is
// not there. One that cannot be read now is waited for: the reset is asked again,
// and until then the put-back, and all that was kept for it, stays.

// errTheCopyIsLost is a copy kept for a put-back that is missing, or was read and
// is damaged.
var errTheCopyIsLost = errors.New("this copy is missing or damaged")

// checkTheCopy reads the copy kept at the path copied in dir: nil where it can be
// put back, or is back already, errTheCopyIsLost where it never can be, and any
// other error where it cannot be read now. A copy of the root seed is read with
// the secret held (holdTheSecretFor).
func (s *Service) checkTheCopy(dir, copied string, isADatabase bool) error {
	if _, err := os.Lstat(whereACopyIsOnceBack(dir, copied)); !os.IsNotExist(err) {
		return err
	}
	at := filepath.Join(dir, copied)
	var err error
	switch {
	case isADatabase:
		err = backup.CheckACopy(at)
	case copied == whereTheSeedIsKept:
		var seed []byte
		seed, err = s.theSeedKeptAt(at, s.theMarkBefore(dir))
		clear(seed)
	default:
		_, err = os.ReadFile(at)
	}
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, backup.ErrTheCopyIsDamaged), errors.Is(err, secureenclave.ErrTheSeedIsDamaged),
		refusedByTheHardware(err): // a reset goes on without it, and leaves it
		return fmt.Errorf("%w: %w", errTheCopyIsLost, err)
	}
	return err
}

// theCopiesLost are the files and databases in kept whose copies are lost, and
// why the first copy that cannot be read now could not be. The identity database
// is not among them.
func (s *Service) theCopiesLost(dir string, kept *whatTheImportReplaced) (lost []string, notNow error) {
	check := func(rel string, isADatabase bool) {
		defer s.holdTheSecretFor(rel)()
		switch err := s.checkTheCopy(dir, filepath.Join("files", rel), isADatabase); {
		case errors.Is(err, errTheCopyIsLost):
			lost = append(lost, rel)
		case err != nil && notNow == nil:
			notNow = fmt.Errorf("the copy of %s cannot be read now: %w", rel, err)
		}
	}
	for _, rel := range kept.Existed {
		check(rel, false)
	}
	for _, rel := range kept.Databases {
		check(rel, true)
	}
	return lost, notNow
}

// whatEndsThePutBack is what ends a put-back that has not finished.
type whatEndsThePutBack int

const (
	askingAgain whatEndsThePutBack = iota
	// askingAgainOrAReset is that the root seed in use cannot be read, which may
	// pass, and that a reset puts the copy kept in its place where it does not.
	askingAgainOrAReset
	aReset
	// aResetOnceTheSeedIsRead is errOnlyOnceTheSeedIsRead: a reset waits for it.
	aResetOnceTheSeedIsRead
	aCancel
)

// noteWhatEnds notes on the session rec, whose put-back just failed, what ends it.
// Whether a reset does is asked of what a reset asks (whatAResetFinds). The
// caller holds the session in activating.
func (s *Service) noteWhatEnds(rec *sessionRecord) whatEndsThePutBack {
	s.mu.Lock()
	sess := rec.Session
	s.mu.Unlock()
	if sess.PuttingBack == "" || sess.ApprovedTip != "" {
		return askingAgain // a reset does not end a restore an owner approved
	}
	ends := askingAgain
	_, err := s.whatIsPutBack(rec)
	reset := s.whatAResetFinds(rec)
	var refused *ErrCannotAbandon
	switch {
	case errors.As(err, &refused), errors.As(reset.err, &refused):
		if s.mayNotBeEndedAsItIs(rec) == nil {
			ends = aCancel
			if s.theSeedAtACancel(rec, false) != nil && reset.err == nil {
				ends = askingAgainOrAReset
			}
		}
	case s.anIdentityStays(rec) && s.mayNotBeEndedAsItIs(rec) == nil && s.theSeedAtACancel(rec, false) == nil:
		ends = aCancel // a reset would clear that identity
	case reset.err == nil && s.theHardwareMayOpenItsSeedYet(rec) != nil:
		ends = askingAgainOrAReset
	case errors.Is(reset.err, errOnlyOnceTheSeedIsRead):
		ends = aResetOnceTheSeedIsRead
	case errors.Is(err, errTheRecordIsDamaged), reset.lost || reset.seedGoes:
		ends = aReset
	case err != nil && reset.err == nil:
		ends = askingAgainOrAReset
	}
	s.mu.Lock()
	rec.ends = ends
	s.mu.Unlock()
	return ends
}

// anIdentityStays is whether this device holds an identity that the put-back of rec does
// not take away.
func (s *Service) anIdentityStays(rec *sessionRecord) bool {
	defer s.holdTheSecretFor(theSeedsFile)()
	r, err := s.theSeedsUnderTheRule(s.beforeDir(rec.Session.ID), aPutBackOf)
	return err == nil && r.held != ""
}

// whatEndsLocked is what ends the unfinished put-back of rec. One that runs now
// may yet finish.
func (s *Service) whatEndsLocked(rec *sessionRecord) whatEndsThePutBack {
	if rec.Session.PuttingBack == "" || s.activating[rec.Session.ID] {
		return askingAgain
	}
	return rec.ends
}

// AnyIsKept is whether a recovery may be kept on the disk of dataDir. Only that
// there is no folder for them says that none is.
func AnyIsKept(dataDir string) bool {
	_, err := os.Lstat((&Service{DataDir: dataDir}).sessionsDir())
	return !os.IsNotExist(err)
}

// ThePutBackUnfinished is the refusal of everything a put-back that has not
// finished keeps from this device, naming what ends it, and nil where there is
// none.
func (s *Service) ThePutBackUnfinished() *ErrAnotherRecoveryIsUnderWay {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.thePutBackUnfinishedLocked("")
}

// thePutBackUnfinishedLocked is ThePutBackUnfinished for those beside except. Of
// several, one to be cancelled is named first, since a reset waits for it.
func (s *Service) thePutBackUnfinishedLocked(except string) *ErrAnotherRecoveryIsUnderWay {
	var all *ErrAnotherRecoveryIsUnderWay
	for id, rec := range s.sessions {
		if id == except || rec.Session.PuttingBack == "" {
			continue
		}
		if all == nil {
			all = &ErrAnotherRecoveryIsUnderWay{PuttingBack: true}
		}
		switch s.whatEndsLocked(rec) {
		case askingAgainOrAReset:
			all.OrAReset = true
		case aReset:
			all.OnlyAReset = true
		case aResetOnceTheSeedIsRead:
			all.OnceTheSeedIsRead = true
		case aCancel:
			all.OnlyACancel = true
		}
	}
	if all != nil {
		all.OnceTheSeedIsRead = all.OnceTheSeedIsRead && !all.OnlyACancel
		all.OnlyAReset = all.OnlyAReset && !all.OnlyACancel && !all.OnceTheSeedIsRead
		all.OrAReset = all.OrAReset && !all.OnlyACancel && !all.OnlyAReset && !all.OnceTheSeedIsRead
	}
	return all
}

// ErrAskTheResetAgain is a reset that cannot be finished now. The put-back it
// would end, and all that was kept for it, stays, and the reset is asked again.
type ErrAskTheResetAgain struct{ Why error }

func (e *ErrAskTheResetAgain) Error() string {
	return "what an earlier recovery kept for this device cannot all be put back now, and is not given up. " +
		"Ask for the reset again. It stopped because: " + e.Why.Error()
}

func (e *ErrAskTheResetAgain) Unwrap() error { return e.Why }

// EndAtAReset ends the put-back of the session id as the device is reset.
// clearRecords clears this Identity Agent's records, as every reset does. That
// leaves the database with no identity and nothing to put back into it; the
// files that were here are put back where their copies are, the root seed among
// them, and then the session and all that was kept for it go.
//
// Every copy is read before anything is changed. Where one cannot be read now, or
// cannot be put back now, the answer is ErrAskTheResetAgain, and the session and
// its copies stay. Where the root seed this device holds does not open, or is not
// shown to be one, the copy of the one it had takes its place (theSeedsHere).
//
// A reset leaves the root seed stored. So does this where the copy of the one
// that was here before is lost, unless the one stored does not open and never will:
// that one goes, since a recovery onto this device would be refused for it.
func (s *Service) EndAtAReset(id string, clearRecords func() error) (err error) {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	switch {
	case !ok:
		s.mu.Unlock()
		return nil
	case rec.Session.PuttingBack == "" || rec.Session.ApprovedTip != "":
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: "a reset does not end it"}
	case s.activating[id] || s.anotherIsRunningLocked(id):
		s.mu.Unlock()
		return &ErrAnotherRecoveryIsUnderWay{Running: true}
	}
	release := s.claimLocked(id)
	s.mu.Unlock()
	defer release()
	if !s.keyChange.TryLock() {
		return &ErrAnotherRecoveryIsUnderWay{Running: true}
	}
	defer s.keyChange.Unlock()
	defer func() {
		if err != nil {
			s.noteWhatEnds(rec)
		}
	}()

	found := s.whatAResetFinds(rec)
	if found.err != nil {
		return found.err
	}
	if err := clearRecords(); err != nil {
		return err
	}
	dir, kept := s.beforeDir(id), found.kept
	if kept != nil {
		wasKept := kept.Database
		kept.Database = false
		// Written first, so a device that stops here goes on from what is left.
		if err := kept.writeTo(dir); err != nil {
			return err
		}
		if sqlStore, ok := s.Store.(*store.SQLiteStore); ok && wasKept {
			if err := sqlStore.KeepNothingRemoved(); err != nil {
				log.Printf("[recovery] %v", err)
			}
		}
	}
	if found.seedGoes {
		if err := func() error {
			defer s.holdTheSecretFor(theSeedsFile)()
			return s.theSeedMadeGoes(dir)
		}(); err != nil {
			return &ErrAskTheResetAgain{Why: err}
		}
	}
	if err := s.theSeedKeptTakesItsPlace(rec, aPutBackOf); err != nil {
		return &ErrAskTheResetAgain{Why: err}
	}
	if kept != nil {
		if err := s.putBack(id, kept); err != nil {
			return &ErrAskTheResetAgain{Why: err}
		}
	}
	if err := s.theSeedHeldOpens(); err != nil {
		return &ErrAskTheResetAgain{Why: err}
	}
	return s.endSessionBy(id, aPutBackOf)
}

// theSeedHeldOpens is asked before the copies of a root seed go with their
// session: nil where the one in use opens, or there is none.
func (s *Service) theSeedHeldOpens() error {
	defer s.holdTheSecretFor(theSeedsFile)()
	err := secureenclave.CheckTheSeedAt(s.DataDir, filepath.Join(s.DataDir, theSeedsFile))
	if err != nil && !errors.Is(err, secureenclave.ErrNoRootSeed) {
		return fmt.Errorf("the root seed this device holds does not open: %w", err)
	}
	return nil
}

// whatAResetWouldDo is what a reset finds before it changes anything.
type whatAResetWouldDo struct {
	// kept is what it puts back, nil where all of it is back.
	kept *whatTheImportReplaced
	// lost is that a copy is missing or damaged, and is given up.
	lost bool
	// seedGoes is that the root seed in use is damaged and nothing replaces it.
	seedGoes bool
	// err is why it changes nothing.
	err error
}

// whatAResetFinds reads what a reset of the device with the unfinished put-back
// of rec would do. Nothing is changed.
func (s *Service) whatAResetFinds(rec *sessionRecord) (found whatAResetWouldDo) {
	var notNow error
	found.kept, found.lost, notNow = s.whatAResetPutsBack(rec.Session.ID)
	kept := found.kept
	if kept == nil {
		kept = &whatTheImportReplaced{}
	}
	found.seedGoes, found.err = s.theSeedAtAReset(rec, kept)
	var refused *ErrCannotAbandon // which stays so once every copy can be read
	if notNow != nil && !errors.As(found.err, &refused) {
		found.err = &ErrAskTheResetAgain{Why: notNow}
	}
	return found
}

// whatAResetPutsBack is what the record of the session id names and is not lost,
// whether anything is, and nil where there is no record, since all of it is back.
// Nothing is written. An error is that a copy, or the record, cannot be read now,
// and what the record names goes with it where that is known.
func (s *Service) whatAResetPutsBack(id string) (_ *whatTheImportReplaced, anyLost bool, _ error) {
	dir := s.beforeDir(id)
	if was, err := s.theImportWasKept(id); err != nil || !was {
		return nil, false, err
	}
	kept, err := s.readWhatWasKept(id)
	if errors.Is(err, errTheRecordIsDamaged) {
		log.Printf("[recovery] the record of what a restore replaced is damaged, so the copies kept beside it are put back")
		kept, err = s.whatTheCopiesSay(dir)
	}
	if err != nil {
		return nil, false, err
	}
	lost, notNow := s.theCopiesLost(dir, kept)
	anyLost = len(lost) > 0 || kept.Database && errors.Is(s.checkTheCopy(dir, "identity.db", true), errTheCopyIsLost)
	if notNow != nil {
		return kept, anyLost, notNow
	}
	for _, rel := range lost {
		// What was beside a database opens nothing without it.
		goes := func(other string) bool {
			beside, ok := strings.CutPrefix(other, rel)
			return ok && (beside == "" || slices.Contains(backup.BesideADatabase, beside))
		}
		kept.Existed = slices.DeleteFunc(kept.Existed, goes)
		kept.Databases = slices.DeleteFunc(kept.Databases, func(other string) bool { return other == rel })
	}
	return kept, anyLost, nil
}

// theSeedAtAReset is whether the root seed this device holds is to go, since it
// never opens and nothing takes its place. It refuses where what holds its place is
// shown to be a root seed that came since, which a cancel leaves here, or is not
// shown to be the restore's and would be taken away with nothing put back for it;
// and where it cannot be told now whether it opens and no copy takes its place.
func (s *Service) theSeedAtAReset(rec *sessionRecord, kept *whatTheImportReplaced) (goes bool, err error) {
	if _, _, err := s.theIdentityHeld(); err != nil {
		return false, &ErrAskTheResetAgain{Why: err}
	}
	h := s.theSeedsHere(rec)
	made := filepath.Join("made", theSeedsFile)
	_, gone := os.Lstat(whereACopyIsOnceBack(s.beforeDir(rec.Session.ID), made))
	takenAway := slices.Contains(kept.Created, theSeedsFile) && os.IsNotExist(gone)
	stays := h.kept != nil && !cannotBeReadNow(h.kept) && !takenAway
	switch {
	case h.inUse == nil && stays, errors.Is(h.inUse, secureenclave.ErrNoRootSeed) && !cannotBeReadNow(h.kept):
		return false, nil
	case h.cameSince(), h.inUse == nil && h.kept != nil && takenAway && !h.shown():
		return false, &ErrCannotAbandon{Why: "the root seed this device holds is not shown to be the one it wrote" + nothingChanged +
			". " + sentence(cancelIt) + ", and then ask for the reset again"}
	case cannotBeReadNow(h.kept) && !h.own:
		return false, &ErrAskTheResetAgain{Why: fmt.Errorf("the copy of the root seed this device had cannot be read now: %w", h.kept)}
	case stays && (refusedByTheHardware(h.inUse) || errors.Is(h.inUse, secureenclave.ErrTheSeedIsDamaged)):
		return true, nil
	case stays:
		return false, &ErrAskTheResetAgain{Why: fmt.Errorf("%w: %w", errOnlyOnceTheSeedIsRead, h.inUse)}
	}
	return false, nil
}

// errOnlyOnceTheSeedIsRead is that the root seed in use cannot be read now, and that no
// copy could take its place. It may be sound, so nothing removes it.
var errOnlyOnceTheSeedIsRead = errors.New("the root seed this device holds cannot be read now, and no sound copy of it is kept; " +
	"if it never can be read, only removing this device's Identity Agent data by hand ends this")

// whatTheCopiesSay is the record of what a restore replaced as far as the copies
// kept in dir tell it, where the record itself is damaged. What the restore made
// where there was nothing is not known from them, and stays.
func (s *Service) whatTheCopiesSay(dir string) (*whatTheImportReplaced, error) {
	in := func(folder string) (files []string, err error) {
		root := filepath.Join(dir, folder)
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if path == root && os.IsNotExist(err) {
					return nil
				}
				return err
			}
			rel, err := filepath.Rel(root, path)
			files = append(files, rel)
			return err
		})
		return files, err
	}
	copies, err := in("files")
	if err != nil {
		return nil, err
	}
	aside, err := in("aside")
	if err != nil {
		return nil, err
	}
	kept := &whatTheImportReplaced{Written: map[string]string{}}
	hasBeside := func(rel string) bool {
		return slices.ContainsFunc(backup.BesideADatabase, func(suffix string) bool { return slices.Contains(copies, rel+suffix) })
	}
	for _, rel := range copies {
		if backup.LooksLikeADatabase(filepath.Join(dir, "files", rel)) && !hasBeside(rel) {
			kept.Databases = append(kept.Databases, rel) // one SQLite could use
		} else {
			kept.Existed = append(kept.Existed, rel)
		}
		if filepath.Dir(rel) == keysetfiles.Dir && rel != keysetfiles.DeviceKeyFile {
			kept.Keysets = append(kept.Keysets, rel)
		}
	}
	for _, rel := range aside {
		if !slices.ContainsFunc(backup.BesideADatabase, func(suffix string) bool { return strings.HasSuffix(rel, suffix) }) {
			kept.Aside = append(kept.Aside, rel)
		}
	}
	// Of the messaging keysets here, those that are back already are this
	// device's own. Without a copy of any, none is taken for the restore's.
	kept.MessagingKeysets = len(kept.Keysets) > 0
	here, err := keysetfiles.SealedFiles(s.DataDir)
	if err != nil {
		return nil, err
	}
	for _, rel := range here {
		switch _, err := os.Lstat(whereACopyIsOnceBack(dir, filepath.Join("files", rel))); {
		case err == nil:
			kept.Keysets = append(kept.Keysets, rel)
		case !os.IsNotExist(err):
			return nil, err
		}
	}
	_, there := os.Lstat(filepath.Join(dir, "identity.db"))
	kept.Database = there == nil
	return kept, nil
}

// readWhatWasKept is the record of what the import of the session id replaced,
// once every path in it is inside the data directory.
func (s *Service) readWhatWasKept(id string) (*whatTheImportReplaced, error) {
	raw, err := os.ReadFile(filepath.Join(s.beforeDir(id), "record.json"))
	kept := &whatTheImportReplaced{}
	switch {
	case os.IsNotExist(err), err == nil && json.Unmarshal(raw, kept) != nil:
		return nil, errTheRecordIsDamaged
	case err != nil:
		return nil, fmt.Errorf("what this restore replaced cannot be read, so nothing was put back: %w", err)
	}
	for _, rel := range slices.Concat(kept.Existed, kept.Created, kept.Databases, kept.Aside, kept.Folders, kept.Keysets) {
		if !filepath.IsLocal(rel) {
			return nil, errTheRecordIsDamaged
		}
	}
	return kept, nil
}
