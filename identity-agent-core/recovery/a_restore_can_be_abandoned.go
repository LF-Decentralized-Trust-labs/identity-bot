package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"identity-agent-core/activitylog"
	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// Abandoning a restore that cannot finish.
//
// Once an import has begun a recovery cannot be cancelled, since a cancel would
// leave the identity written in part, and it is never forgotten as abandoned.
// A restore that waits on witnesses that never answer would then be stuck for
// good. Abandon is the deliberate way out: it puts back everything the import
// replaced, from what was kept just before it wrote anything, and ends the
// session. It is allowed only where this machine held no identity when the
// import began. A root seed it held then is kept and put back, so it only ever
// removes what this restore wrote.
// An import that failed after it began writing is under way like any other, so
// it is abandoned or activated again. The put-back itself is written down before
// it begins (Session.PuttingBack), so one that stopped part way is only ever
// finished: asked again, or when the machine starts.
// And it is allowed only until the restore's recovery rotation is made. From
// then on a witness may hold that rotation, and only this machine sends it to
// the others: put back while fewer of them hold it than the identity's
// threshold, it would reach no other, and every later restore of the identity
// would wait for it.
// The owners' way into an encrypted volume is given only when a restore
// finishes, so an unfinished one added nothing there.

// ErrCannotAbandon refuses an abandon, saying why.
type ErrCannotAbandon struct {
	Why string
	// instead is what ends it, where the reason itself tells that.
	instead string
}

func (e *ErrCannotAbandon) Error() string { return "this restore cannot be abandoned: " + e.Why }

// NeitherFinishedNorAbandoned is why a restore is not abandoned whose recovery
// rotation is made, where a witness shows another history of the identity, such
// as another event at that rotation's place. Activating it again is refused too
// while the witness shows that. A front end may match these words.
const NeitherFinishedNorAbandoned = "its recovery rotation is made, and a witness shows another event of this " +
	"identity in conflict with it; while a witness shows that, this restore can be neither finished nor " +
	"abandoned on this device"

// aWitnessShowsAnotherHistory is whether that is what the witnesses answered
// when the restore sess was last carried on.
func aWitnessShowsAnotherHistory(sess Session) bool {
	return sess.Duplicity != nil || (sess.WaitingFor != nil && sess.WaitingFor.AnotherHistory)
}

// whatTheImportReplaced is the record kept before an import writes anything.
type whatTheImportReplaced struct {
	// Existed are the files (relative to the data directory) the import was
	// to write that existed before, kept beside this record; Created those
	// that did not.
	Existed []string `json:"existed"`
	Created []string `json:"created"`
	// Databases are those that existed and are databases, the identity
	// database not among them: kept beside this record as complete copies, and
	// put back through SQLite, since somebody may have them open. They are
	// found as the import finds them, by what the file is and never by name.
	Databases []string `json:"databases,omitempty"`
	// Folders are the folders the import was to make.
	Folders []string `json:"folders,omitempty"`
	// Aside are the databases that existed where the archive has a file that
	// is none. The import moves each here as it is, and it is moved back, so
	// whoever has one open keeps it.
	Aside []string `json:"aside,omitempty"`
	// Database is that the identity database was kept, as identity.db here.
	Database bool `json:"database"`
	// MessagingKeysets is that the messaging keysets here were kept, and that those
	// the archive brings are still to be removed. They are sealed beside the ones
	// that were here after they are written, so putting back removes every one
	// that is not among Keysets.
	MessagingKeysets bool `json:"messaging_keysets"`
	// Keysets are the sealed messaging keysets that were here. Existed holds them
	// too, and loses each once it is back; this does not.
	Keysets []string `json:"keysets,omitempty"`
	// Written is a digest of each database the import was to create, which
	// tells whether anybody has written to it since.
	Written map[string]string `json:"written,omitempty"`
}

func (s *Service) beforeDir(id string) string { return filepath.Join(s.sessionsDir(), id+".before") }

// theImportWasKept is whether what the import of the session id replaces is
// kept. The record is written before the import writes anything and removed
// once all is put back, so without one there is nothing to put back.
func (s *Service) theImportWasKept(id string) (bool, error) {
	_, err := os.Stat(filepath.Join(s.beforeDir(id), "record.json"))
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("whether this restore wrote anything cannot be read: %w", err)
	}
	return err == nil, nil
}

// anImportIsToBePutBack is whether the restore sess may have written part of
// its archive here, on a device where that can be put back.
func (s *Service) anImportIsToBePutBack(sess Session) bool {
	kept, err := s.theImportWasKept(sess.ID)
	return sess.FreshMachine && (kept || err != nil)
}

// itsImportIsToBePutBack is anImportIsToBePutBack where the device holds nothing
// but what the restore rec itself wrote.
func (s *Service) itsImportIsToBePutBack(rec *sessionRecord) bool {
	s.mu.Lock()
	sess := rec.Session
	s.mu.Unlock()
	return s.anImportIsToBePutBack(sess) && s.refuseToPutBackWhatItDidNotWrite(rec) == nil
}

// keepWhatTheImportReplaces keeps, before the import writes anything, each
// file it is to write that exists now and the identity database, and records
// those it is to create. Kept once: an import asked again keeps the first.
func (s *Service) keepWhatTheImportReplaces(id string, checked *checkedPayload) error {
	dir := s.beforeDir(id)
	record := filepath.Join(dir, "record.json")
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		return err // it is there, or whether it is cannot be told now
	}
	if err := os.MkdirAll(filepath.Dir(whereACopyIsOnceBack(dir, "")), 0o700); err != nil {
		return fmt.Errorf("make room to keep what the restore replaces: %w", err)
	}
	// The witnessing key and the log signer's key are never in an archive, and
	// are made new once a restore is live; one made under the restored root
	// before an abandon goes with it.
	paths := []string{"login_relationships.json", "login_forgotten_parties.json", "backup_config.json",
		store.WitnessingKeyFile, "invocation_signer_key.json", store.BrowserKeySignInsFile,
		filepath.Join("secureenclave", "root_seed.key"), filepath.Join("secureenclave", "root_seed.origin")}
	// The activity log is kept whether or not the archive has one: what is
	// recorded in it while a recovery is under way is about the restored
	// identity.
	paths = append(paths, activitylog.FileName)
	archived := map[string][]byte{}
	for _, f := range checked.files {
		archived[f.rel] = f.raw
		if f.rel != activitylog.FileName {
			paths = append(paths, f.rel)
		}
	}
	// The copy of the messaging keys' key is written before the identity secret
	// can change, so that the change moves it too.
	letGo := sync.OnceFunc(secureenclave.KeepTheGateKey(s.DataDir))
	defer letGo()
	keysets, err := keysetfiles.SealedFiles(s.DataDir)
	if err != nil {
		return fmt.Errorf("read the messaging keys before the restore replaces them: %w", err)
	}
	// Beside the sealed keysets, the key they are under, and the file they were
	// kept in before: where that still holds them it is sealed and replaced
	// while the restore runs, whether or not the archive has one.
	messaging := append(slices.Clone(keysets), keysetfiles.DeviceKeyFile, keysetfiles.TogetherFile)
	paths = slices.DeleteFunc(paths, func(rel string) bool { return slices.Contains(messaging, rel) })
	slices.Sort(paths)
	paths = append(messaging, slices.Compact(paths)...)
	kept := whatTheImportReplaced{MessagingKeysets: true, Keysets: keysets,
		Folders: s.foldersToMake(paths), Written: map[string]string{}}
	for i, rel := range paths {
		if i == len(messaging) {
			letGo() // a database may be large, and is not under the gate
		}
		path := filepath.Join(s.DataDir, rel)
		body, carried := archived[rel]
		asADatabase := backup.IsADatabase(body)
		if asADatabase || backup.LooksLikeADatabase(path) {
			// Read before SQLite looks at the database: it may remove what is
			// beside one it cannot use, and so does the import.
			beside, err := whatIsBeside(path)
			if err != nil {
				return fmt.Errorf("keep what is beside %s: %w", rel, err)
			}
			snap, usable, err := backup.SnapshotDatabaseAt(path, dir)
			switch {
			case err != nil:
				return fmt.Errorf("keep %s before the restore replaces it: %w", rel, err)
			case usable && carried && !asADatabase:
				kept.Aside = append(kept.Aside, rel)
				continue
			case usable:
				if err := keepAFile(dir, rel, snap); err != nil {
					return err
				}
				kept.Databases = append(kept.Databases, rel)
				continue
			}
			for suffix, body := range beside {
				if err := keepAFile(dir, rel+suffix, body); err != nil {
					return err
				}
				kept.Existed = append(kept.Existed, rel+suffix)
			}
		}
		raw, err := os.ReadFile(path)
		switch {
		case err == nil:
			if err := keepAFile(dir, rel, raw); err != nil {
				return err
			}
			kept.Existed = append(kept.Existed, rel)
		case os.IsNotExist(err):
			kept.Created = append(kept.Created, rel)
			if asADatabase {
				kept.Written[rel] = markOf(body)
			}
		default:
			return fmt.Errorf("read %s before the restore replaces it: %w", rel, err)
		}
	}
	letGo() // the database may be large, and is not under the gate
	if sqlStore, ok := s.Store.(*store.SQLiteStore); ok {
		snap, err := backup.SnapshotSQLite(sqlStore.DB(), dir)
		if err != nil {
			return fmt.Errorf("keep the identity database before the restore writes it: %w", err)
		}
		if err := atomicfile.Write(filepath.Join(dir, "identity.db"), snap, 0o600); err != nil {
			return err
		}
		kept.Database = true
	}
	return kept.writeTo(dir)
}

func (kept *whatTheImportReplaced) writeTo(dir string) error {
	body, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, "record.json"), body, 0o600)
}

// markOf is the digest a file is recognised by.
func markOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// moveAside moves the database at rel out of the import's way, where the record
// of the session id says it is one to keep so (whatTheImportReplaced.Aside).
// The database goes last, so what is aside is whole once it is there.
func (s *Service) moveAside(id, rel string) error {
	dir := s.beforeDir(id)
	raw, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if os.IsNotExist(err) {
		return nil // a restore with no session
	}
	var kept whatTheImportReplaced
	if err == nil {
		err = json.Unmarshal(raw, &kept)
	}
	if err != nil {
		return fmt.Errorf("read what this restore replaces: %w", err)
	}
	aside := filepath.Join(dir, "aside", rel)
	if _, err := os.Lstat(aside); err == nil || !slices.Contains(kept.Aside, rel) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(aside), 0o700); err != nil {
		return err
	}
	for _, suffix := range append(slices.Clone(backup.BesideADatabase), "") {
		if err := os.Rename(filepath.Join(s.DataDir, rel+suffix), aside+suffix); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("move %s out of the restore's way: %w", rel, err)
		}
	}
	return nil
}

// moveBack puts the database moveAside moved back in its place.
func (s *Service) moveBack(dir, rel string) error {
	aside, path := filepath.Join(dir, "aside", rel), filepath.Join(s.DataDir, rel)
	if _, err := os.Lstat(aside); err == nil {
		// Nothing of it is back yet, so what is beside the path is not its own.
		for _, suffix := range backup.BesideADatabase {
			if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return moveTheDatabase(aside, path, os.Rename)
}

// moveTheDatabase moves the database at from, and what is beside it, to to.
// Where one of them cannot be moved, those that were go back: a database without
// its log lacks what the log holds, and whoever wrote to it would lose that too.
func moveTheDatabase(from, to string, rename func(from, to string) error) error {
	var moved []string
	for _, suffix := range append([]string{""}, backup.BesideADatabase...) {
		err := rename(from+suffix, to+suffix)
		if err == nil {
			moved = append(moved, suffix)
			continue
		}
		if os.IsNotExist(err) {
			continue
		}
		// The database last, and only once all the rest is back: where it is at
		// from, moveBack removes what is beside to.
		for _, back := range slices.Backward(moved) {
			if stays := rename(to+back, from+back); stays != nil {
				return errors.Join(err, stays)
			}
		}
		return err
	}
	return nil
}

// whatIsBeside are the files beside the database at path, by what they add to
// its name.
func whatIsBeside(path string) (map[string][]byte, error) {
	beside := map[string][]byte{}
	for _, suffix := range backup.BesideADatabase {
		body, err := os.ReadFile(path + suffix)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			beside[suffix] = body
		}
	}
	return beside, nil
}

// keepAFile keeps body as what the file at rel held, in dir.
func keepAFile(dir, rel string, body []byte) error {
	path := filepath.Join(dir, "files", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(path, body, 0o600); err != nil {
		return fmt.Errorf("keep %s before the restore replaces it: %w", rel, err)
	}
	return nil
}

// foldersToMake are the folders that writing paths makes, each before those in
// it.
func (s *Service) foldersToMake(paths []string) []string {
	missing := map[string]bool{}
	for _, rel := range paths {
		for dir := filepath.Dir(rel); dir != "." && !missing[dir]; dir = filepath.Dir(dir) {
			if _, err := os.Stat(filepath.Join(s.DataDir, dir)); !os.IsNotExist(err) {
				break
			}
			missing[dir] = true
		}
	}
	folders := make([]string, 0, len(missing))
	for dir := range missing {
		folders = append(folders, dir)
	}
	sort.Strings(folders)
	return folders
}

// Abandon ends a restore that has begun and not finished, and puts back what
// its import replaced. It refuses a restore that is running now, one that has
// not been activated (cancel ends that), one that began on a machine that
// already held an identity, one whose recovery rotation is made, and one that
// did not write the identity or the root seed this device holds now. One that
// ended, or stopped, before it wrote anything is only forgotten, and one whose
// put-back has begun is finished: until it is, no other is abandoned, since what
// another kept before its own import may be what this one is taking away.
func (s *Service) Abandon(id string) error {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return ErrNoSuchSession
	}
	if rec.Session.ApprovedTip != "" {
		// Its exchange learns of it from what the machine then holds
		// (abandoned).
		s.mu.Unlock()
		return s.EndApproved(id, AbandonedByAnOwner)
	}
	if s.activating[id] {
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: "it is being activated or put back now"}
	}
	if s.anotherIsRunningLocked(id) {
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: (&ErrAnotherRecoveryIsUnderWay{Running: true}).Error()}
	}
	if unfinished := s.thePutBackUnfinishedLocked(id); rec.Session.PuttingBack == "" && unfinished != nil {
		s.mu.Unlock()
		return &ErrCannotAbandon{Why: unfinished.Error()}
	}
	// No activation starts while this looks at the restore and puts it back,
	// so none makes the rotation in between.
	release := s.claimLocked(id)
	sess := rec.Session
	s.mu.Unlock()
	defer release()
	if sess.PuttingBack != "" {
		return s.putBackAndEnd(id, rec, sess.PuttingBack)
	}
	if !hasBegun(sess) && sess.State != SessionFailed {
		return &ErrCannotAbandon{Why: "it has not begun restoring anything; cancel it instead"}
	}
	if nothing, err := s.itWroteNothing(sess); err != nil {
		return fmt.Errorf("whether this restore wrote anything cannot be read: %w", err)
	} else if nothing {
		return s.endSession(id)
	}
	if _, err := s.whatAnAbandonPutsBack(rec, sess); err != nil {
		return err
	}
	return s.putBackAndEnd(id, rec, AbandonedByAnOwner)
}

// putBackAndEnd puts back what the restore rec wrote and ends it, for code.
// Whether it may be put back is settled first, with nothing changed where it may
// not. The code is then written to the session before anything is put back, so a
// machine that stops part way never carries the restore on: it finishes the
// put-back when it starts. The caller holds the session in activating.
func (s *Service) putBackAndEnd(id string, rec *sessionRecord, code string) (err error) {
	defer func() {
		if err == nil {
			return
		}
		ends := s.noteWhatEnds(rec)
		s.mu.Lock()
		begun := rec.Session.PuttingBack != "" && rec.Session.ApprovedTip == ""
		s.mu.Unlock()
		var refused *ErrCannotAbandon // which says it itself
		if begun && !errors.As(err, &refused) {
			err = fmt.Errorf("%w. To end it, %s", err, wayOut(ends))
		}
	}()
	s.mu.Lock()
	sess, archive := rec.Session, rec.Archive
	s.mu.Unlock()
	// Tried and never waited for, as in KeepAKeyChange: what records a key
	// change may itself wait for what the caller holds.
	if !s.keyChange.TryLock() {
		return &ErrCannotAbandon{Why: "a change of this identity's keys is being recorded now; ask again when that finishes"}
	}
	defer s.keyChange.Unlock()
	wasKept, err := s.theImportWasKept(id)
	if err != nil {
		return err
	}
	var kept *whatTheImportReplaced
	if wasKept {
		if !sess.FreshMachine {
			return &ErrCannotAbandon{Why: "this machine held an identity before this restore began, " +
				"and putting back could remove what was here"}
		}
		kept, err = s.whatIsPutBack(rec)
		if errors.Is(err, errTheRecordIsDamaged) && sess.PuttingBack != "" {
			// What it made where there was nothing is not known any more. Where
			// the device holds the identity or the root seed it wrote, only a
			// reset ends it. Where neither is here, what is not back yet is told
			// from the copies, as at a reset.
			if here, notNow := s.mayHoldWhatItWrote(rec); notNow != nil {
				return notNow
			} else if here {
				return fmt.Errorf("%w. This device may hold what the restore wrote", err)
			}
			kept, err = s.whatTheCopiesSay(s.beforeDir(id))
		}
		var refused *ErrCannotAbandon
		if errors.As(err, &refused) && sess.PuttingBack != "" && sess.ApprovedTip == "" {
			return &ErrCannotAbandon{Why: refused.Why + s.whatHelpsInstead(rec)}
		}
		if err != nil {
			return err
		}
	}
	if sess.PuttingBack == "" {
		// What it wrote is written down with it, for a session saved before
		// that was: from here on the device shows only what is left.
		if err := s.recordWhatAnEarlierVersionLeft(rec); err != nil {
			return err
		}
		s.mu.Lock()
		rec.Session.PuttingBack, rec.Archive = code, nil
		s.mu.Unlock()
		if err := s.writeSession(rec); err != nil {
			s.mu.Lock()
			rec.Session.PuttingBack, rec.Archive = "", archive
			s.mu.Unlock()
			return fmt.Errorf("could not record that this restore is being put back: %w", err)
		}
	}
	if err := s.theSeedKeptTakesItsPlace(rec, aPutBackOf); err != nil {
		return err
	}
	if kept != nil {
		if err := s.putBack(id, kept); err != nil {
			return err
		}
	}
	if err := s.theSeedHeldOpens(); err != nil && sess.ApprovedTip == "" {
		return err // its copy is lost, or it would have taken its place: a reset removes it
	}
	if err := s.theHardwareMayOpenItsSeedYet(rec); err != nil && sess.ApprovedTip == "" {
		return err
	}
	return s.endSessionBy(id, aPutBackOf)
}

// KeepAKeyChange has record write an event of the key log of the identity held
// here, with what goes with it, and refuses while a recovery is being put back
// or its put-back has begun and not finished. So an event is either recorded
// before a put-back looks at the key log, or not at all. Where a person began
// the recovery, a put-back that sees such an event refuses. A restore its owner
// approved and its exchange refused is put back whatever the key log holds
// (EndApproved).
//
// It is taken again inside itself, by a save within an act that holds it. That
// is safe only because nobody ever waits for it: both sides try and refuse. With
// a put-back that waited, the inner one would be refused half way through.
func (s *Service) KeepAKeyChange(record func() error) error {
	if !s.keyChange.TryRLock() {
		return &ErrAnotherRecoveryIsUnderWay{Running: true}
	}
	defer s.keyChange.RUnlock()
	s.mu.Lock()
	unfinished := s.thePutBackUnfinishedLocked("")
	s.mu.Unlock()
	if unfinished != nil {
		return unfinished
	}
	return record()
}

// KeepInAnotherLog is KeepAKeyChange for an event of any other key log than that
// of the identity held here. A put-back replaces those logs with the database and
// looks at none of them, so nothing is written in one while a recovery may still
// be put back.
func (s *Service) KeepInAnotherLog(record func() error) error {
	return s.KeepAKeyChange(func() error {
		if s.MayBePutBack() {
			return &ErrAnotherRecoveryIsUnderWay{}
		}
		return record()
	})
}

// MayBePutBack is whether a recovery that has begun its import here can still be
// put back. It asks what an abandon asks, not how far the recovery came: one that
// an abandon refuses for good, for its rotation, for an event the identity's key
// log has got since, for a record that is damaged, takes nothing away, and holds
// nothing up, even where it can never be finished either. What damage left of the
// root seed in use is no such reason, since the copy takes its place. Once its
// put-back has begun, a damaged record is none either: the next start puts back what
// the copies tell, and the database may be among it. While one is being
// activated it may, until its rotation is made: the import itself moves the key
// log then. One an owner approved may until it ends, whatever the key log holds.
// Where the answer cannot be read now, it may, until the recovery is finished. One
// whose session was not read when this Identity Agent started is asked about from
// its file: where that cannot be read now either it may, and where the file is
// damaged it is never read again, so it is not put back.
//
// Background work that writes in a key log by itself asks this first and waits.
func (s *Service) MayBePutBack() bool {
	type begun struct {
		rec     *sessionRecord
		sess    Session
		running bool
	}
	var all []begun
	ask := func(rec *sessionRecord, running bool) {
		if sess := rec.Session; sess.FreshMachine && (hasBegun(sess) || sess.State == SessionFailed) {
			all = append(all, begun{rec, sess, running})
		}
	}
	unread, err := s.sessionsNotInMemory()
	if err != nil {
		return true
	}
	for _, rec := range unread {
		ask(rec, false)
	}
	s.mu.Lock()
	for id, rec := range s.sessions {
		ask(rec, s.activating[id])
	}
	s.mu.Unlock()
	return slices.ContainsFunc(all, func(b begun) bool {
		// Before what it kept is asked: the import copies the database first and
		// records what it kept after that.
		if b.running {
			if made, err := s.theRecoveryRotationIsMade(b.sess); err != nil || !made {
				return true
			}
		}
		if !s.keptWhatItReplaced(b.sess.ID) {
			return false
		}
		var err error
		if b.sess.ApprovedTip != "" {
			_, err = s.whatIsPutBack(b.rec)
		} else {
			_, err = s.whatAnAbandonPutsBack(b.rec, b.sess)
		}
		var refused *ErrCannotAbandon
		if errors.Is(err, errTheRecordIsDamaged) {
			return b.sess.PuttingBack != ""
		}
		return !errors.As(err, &refused)
	})
}

// sessionsNotInMemory are the sessions that kept what they replaced and were not
// read when this Identity Agent started, as their files hold them now, and an error
// where one cannot be read. A file that is gone or damaged is none.
func (s *Service) sessionsNotInMemory() ([]*sessionRecord, error) {
	kept, err := os.ReadDir(s.sessionsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var unread []*sessionRecord
	for _, dir := range kept {
		id, ok := strings.CutSuffix(dir.Name(), ".before")
		if !ok || !s.keptWhatItReplaced(id) {
			continue
		}
		s.mu.Lock()
		_, held := s.sessions[id]
		s.mu.Unlock()
		if held {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.sessionsDir(), id+".json"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var p persistedSession
		if json.Unmarshal(raw, &p) == nil && p.Session.ID == id {
			unread = append(unread, &sessionRecord{Session: p.Session, Wrote: p.Wrote, SeedBefore: p.SeedBefore, SeedTaken: p.SeedTaken})
		}
	}
	return unread, nil
}

// mayHoldWhatItWrote is whether this device holds the identity the restore rec
// names, or a root seed that is not shown to be the one kept for it, or none while
// that is still to go back. Once that was put back, what damage left in its place is
// not what the restore wrote.
func (s *Service) mayHoldWhatItWrote(rec *sessionRecord) (bool, error) {
	held, _, err := s.theIdentityHeld()
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	aid := rec.Session.IdentityAID
	s.mu.Unlock()
	if held != "" && held == aid {
		return true, nil
	}
	h := s.theSeedsHere(rec)
	switch {
	case h.own:
		return false, nil
	case h.aside:
		return h.theRecoverys, nil
	case errors.Is(h.inUse, secureenclave.ErrNoRootSeed):
		return !errors.Is(h.kept, secureenclave.ErrNoRootSeed), nil
	}
	return true, nil
}

// whatAnAbandonPutsBack is what abandoning the restore rec puts back, or why it
// is not abandoned and what ends it instead. One whose put-back has begun was
// asked all this before it began, and is only finished.
func (s *Service) whatAnAbandonPutsBack(rec *sessionRecord, sess Session) (*whatTheImportReplaced, error) {
	if sess.PuttingBack != "" {
		return s.whatIsPutBack(rec)
	}
	made, err := s.theRecoveryRotationIsMade(sess)
	if err != nil {
		return nil, err
	}
	if made && aWitnessShowsAnotherHistory(sess) && s.mayNotBeEndedAsItIs(rec) != nil {
		return nil, &ErrCannotAbandon{Why: NeitherFinishedNorAbandoned}
	}
	if made {
		return nil, &ErrCannotAbandon{Why: "it has reached its recovery rotation, which only this machine sends " +
			"to the witnesses that do not hold it yet" + s.whatHelpsInstead(rec)}
	}
	if !sess.FreshMachine {
		return nil, &ErrCannotAbandon{Why: "this machine held an identity when this restore began or was gone on with, " +
			"and abandoning could remove what was here" + s.whatHelpsInstead(rec)}
	}
	kept, err := s.whatIsPutBack(rec)
	var refused *ErrCannotAbandon
	switch {
	case errors.As(err, &refused) && refused.instead != "":
		return nil, &ErrCannotAbandon{Why: refused.Why + refused.instead}
	case errors.As(err, &refused):
		return nil, &ErrCannotAbandon{Why: refused.Why + s.whatHelpsInstead(rec)}
	case errors.Is(err, errTheRecordIsDamaged):
		return nil, fmt.Errorf("%w%s", err, s.whatHelpsInstead(rec))
	case err != nil:
		return nil, fmt.Errorf("%w. Ask again", err)
	}
	return kept, nil
}

// theSeedsFile is the root seed's own file, and whereTheSeedIsKept where, in what
// a restore keeps, the copy of it is.
var (
	theSeedsFile       = filepath.Join("secureenclave", "root_seed.key")
	whereTheSeedIsKept = filepath.Join("files", theSeedsFile)
)

// That copy follows a change of the identity secret, otherwise it would not open
// once it is put back; and so it does once it is set aside, since a put-back that
// is asked again tells by it whose seed is here.
func init() {
	each := (&Service{}).beforeDir("*")
	secureenclave.RegisterACopyOfTheRootSeed(filepath.Join(each, whereTheSeedIsKept))
	secureenclave.RegisterACopyOfTheRootSeed(whereACopyIsOnceBack(each, whereTheSeedIsKept))
	secureenclave.RegisterACopyOfTheRootSeed(filepath.Join(each, whereSeedsAreSetAside, "*", filepath.Base(theSeedsFile)))
}

// holdTheSecretFor holds the identity secret as it is where rel is the root
// seed's file, until what it returns is called. A change of the secret beside a
// put-back would write a seed again that was just removed, or miss a copy on its
// way from one place to the other.
func (s *Service) holdTheSecretFor(rel string) func() {
	if rel != theSeedsFile {
		return func() {}
	}
	return secureenclave.KeepTheGateKey(s.DataDir)
}

// errTheRecordIsDamaged is a record of what an import replaced that is there
// and says nothing that can be put back. It never will.
var errTheRecordIsDamaged = errors.New("what this restore replaced is not recorded in a form that can be put back, " +
	"so nothing was put back")

// whatIsPutBack is the record of what the import of rec replaced, once it is
// one that may be put back: every path in it is inside the data directory, and
// the device holds no identity and no root seed this restore did not write.
func (s *Service) whatIsPutBack(rec *sessionRecord) (*whatTheImportReplaced, error) {
	kept, err := s.readWhatWasKept(rec.Session.ID)
	if err != nil {
		return nil, err
	}
	return kept, s.refuseToPutBackWhatItDidNotWrite(rec)
}

// putBack puts back everything an import replaced, from what was kept just
// before it wrote anything. What cannot be put back now never keeps the rest
// from it, and each thing leaves the record once it is back: asked again, only
// what is missing is put back, and what was written since stays.
//
// The identity database comes after the root seed and the files, so one that
// cannot be put back never leaves this machine holding the restored identity's
// seed. The activity log comes last, once nothing records in it as the restored
// identity any more.
func (s *Service) putBack(id string, kept *whatTheImportReplaced) error {
	dir := s.beforeDir(id)
	failed := s.putTheFilesBack(dir, kept, func(rel string) bool { return !isTheActivityLog(rel) })
	if kept.Database {
		err := s.putTheIdentityDatabaseBack(dir)
		if err == nil {
			kept.Database = false
			err = kept.writeTo(dir)
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("put the identity database back: %w", err))
		}
	}
	// What the act that replaced a machine's own seed set aside is taken up
	// again once the root seed that was here before is back with all the rest.
	// Whatever this process derived from the restored seed, or loaded under it,
	// is forgotten in any case.
	if len(failed) == 0 && s.TheRestoreWasPutBack != nil {
		s.TheRestoreWasPutBack(id)
	}
	if s.TheRootSeedChanged != nil {
		s.TheRootSeedChanged()
	}
	if !kept.Database {
		failed = append(failed, s.putTheFilesBack(dir, kept, isTheActivityLog)...)
	}
	// The innermost first. One that holds something else by now stays.
	for i := len(kept.Folders) - 1; i >= 0; i-- {
		_ = os.Remove(filepath.Join(s.DataDir, kept.Folders[i]))
	}
	return errors.Join(failed...)
}

// isTheActivityLog is whether rel is the activity log or a file beside it.
func isTheActivityLog(rel string) bool {
	rest, ok := strings.CutPrefix(rel, activitylog.FileName)
	return ok && (rest == "" || slices.Contains(backup.BesideADatabase, rest))
}

func (s *Service) putTheIdentityDatabaseBack(dir string) error {
	sqlStore, ok := s.Store.(*store.SQLiteStore)
	if !ok {
		return fmt.Errorf("there is none here")
	}
	if err := putBackOnce(dir, "identity.db", sqlStore.PutBack); err != nil {
		return err
	}
	return sqlStore.KeepNothingRemoved()
}

// putTheFilesBack puts back those of the files and databases an import replaced
// that are asked for, and removes those it made. What it removes and what it
// brings back as a database come first, since each takes what is beside a
// database with it, and the files that were beside one are put back after it.
func (s *Service) putTheFilesBack(dir string, kept *whatTheImportReplaced, asked func(rel string) bool) (failed []error) {
	defer s.holdTheLists()()
	if kept.MessagingKeysets && kept.Keysets == nil {
		// A record from before Keysets was written, of which nothing is back yet.
		for _, rel := range kept.Existed {
			if filepath.Dir(rel) == keysetfiles.Dir && rel != keysetfiles.DeviceKeyFile {
				kept.Keysets = append(kept.Keysets, rel)
			}
		}
	}
	// What the restore made of the messaging keys goes first, and nothing that was
	// here comes back before all of it is gone: the keys may be sealed again, and
	// others made, as soon as the lists are let go.
	isMessaging := func(rel string) bool {
		return rel == keysetfiles.TogetherFile || filepath.Dir(rel) == keysetfiles.Dir
	}
	if kept.MessagingKeysets && slices.ContainsFunc(
		append(slices.Clone(kept.Keysets), keysetfiles.DeviceKeyFile, keysetfiles.TogetherFile), asked) {
		err := s.removeTheRestoredKeysets(dir, kept)
		if err == nil {
			kept.MessagingKeysets = false
			kept.Created = slices.DeleteFunc(kept.Created, isMessaging)
			err = kept.writeTo(dir)
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("remove the restored messaging keys: %w", err))
		}
	}
	each := func(list *[]string, put func(rel string) error) {
		inOrder := slices.Sorted(slices.Values(*list))
		// Last, once the key and the keysets it is sealed beside are back.
		if i := slices.Index(inOrder, keysetfiles.TogetherFile); i >= 0 {
			inOrder = append(slices.Delete(inOrder, i, i+1), keysetfiles.TogetherFile)
		}
		for _, rel := range inOrder {
			if !asked(rel) {
				continue
			}
			if kept.MessagingKeysets && isMessaging(rel) {
				continue // said above
			}
			err := put(rel)
			if err == nil {
				*list = slices.DeleteFunc(*list, func(other string) bool { return other == rel })
				err = kept.writeTo(dir)
			}
			if err != nil {
				failed = append(failed, fmt.Errorf("put %s back: %w", rel, err))
			}
		}
	}
	each(&kept.Created, func(rel string) error {
		defer s.holdTheSecretFor(rel)()
		// Once taken away it is marked so: what is made there since stays.
		done := whereACopyIsOnceBack(dir, filepath.Join("made", rel))
		if _, err := os.Lstat(done); !os.IsNotExist(err) {
			return err
		}
		mark := func(path string) error {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			return os.WriteFile(path, nil, 0o600)
		}
		// A database that was emptied, and beside which something could then not
		// be cleared, is not emptied again: it stays, with what was written to it
		// since.
		emptied := whereACopyIsOnceBack(dir, filepath.Join("emptied", rel))
		var err error
		if _, there := os.Lstat(emptied); there == nil {
			// Where it is gone since, with its folder or alone, nothing is left to do.
			if _, gone := os.Lstat(filepath.Join(s.DataDir, rel)); !os.IsNotExist(gone) {
				err = backup.EmptyTheLogOf(s.DataDir, rel)
			}
		} else if rel == theSeedsFile {
			err = s.theSeedMadeGoes(dir)
		} else if err = s.takeAway(rel, kept.Written[rel]); errors.Is(err, backup.ErrItHoldsWhatItShould) {
			err = errors.Join(err, mark(emptied))
		}
		if err != nil {
			return err
		}
		return mark(done)
	})
	// The folder of what is put back may be gone: another restore that made it
	// took it away.
	for _, rel := range slices.Concat(kept.Databases, kept.Aside, kept.Existed) {
		if asked(rel) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(s.DataDir, rel)), 0o700); err != nil {
				failed = append(failed, err)
			}
		}
	}
	each(&kept.Databases, func(rel string) error {
		err := putBackOnce(dir, filepath.Join("files", rel), func(from string) error {
			if err := s.checkTheCopy(dir, filepath.Join("files", rel), true); err != nil {
				return err
			}
			snap, err := os.ReadFile(from)
			if err != nil {
				return err
			}
			return backup.RestoreFile(s.DataDir, rel, snap)
		})
		if err != nil {
			return err
		}
		return backup.EmptyTheLogOf(s.DataDir, rel)
	})
	each(&kept.Aside, func(rel string) error { return s.moveBack(dir, rel) })
	each(&kept.Existed, func(rel string) error {
		// What is beside a database waits until that is back, which removes it.
		for _, suffix := range backup.BesideADatabase {
			if of, beside := strings.CutSuffix(rel, suffix); beside && slices.Contains(kept.Existed, of) {
				return fmt.Errorf("%s is not back yet", of)
			}
		}
		if rel == keysetfiles.TogetherFile && slices.ContainsFunc(kept.Existed, func(other string) bool {
			return other != rel && isMessaging(other)
		}) {
			return errors.New("the messaging keys it is sealed beside are not back yet")
		}
		defer s.holdTheSecretFor(rel)()
		return putBackOnce(dir, filepath.Join("files", rel), func(from string) error {
			if rel == keysetfiles.DeviceKeyFile {
				return s.putTheMessagingKeysKeyBack(dir, from, kept.Keysets)
			}
			if rel == theSeedsFile {
				if err := s.checkTheCopy(dir, whereTheSeedIsKept, false); err != nil {
					return err
				}
				_, err := s.theRightSeedIsInUse(dir, aPutBackOf)
				return err
			}
			return s.putAFileBack(from, rel)
		})
	})
	return failed
}

// putTheMessagingKeysKeyBack puts back the key that keysets, the messaging
// keysets that were here, are sealed under, kept at from. The same key may be
// held another way by now (the identity secret was changed), and then only the
// file that is here opens, and stays.
func (s *Service) putTheMessagingKeysKeyBack(dir, from string, keysets []string) error {
	sealed := map[string][]byte{}
	for _, rel := range keysets {
		raw, err := os.ReadFile(theCopyKept(dir, filepath.Join("files", rel)))
		if os.IsNotExist(err) {
			continue // lost, and the key opens the others
		}
		if err != nil {
			return err
		}
		sealed[rel] = raw
	}
	if _, err := os.Stat(filepath.Join(s.DataDir, keysetfiles.DeviceKeyFile)); err == nil {
		switch opens, known := (keysetfiles.Files{DataDir: s.DataDir}).StillOpens(sealed); {
		case !known:
			return errors.New("whether the key that is here opens the messaging keys cannot be told now")
		case opens:
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Join(s.DataDir, keysetfiles.Dir), 0o700); err != nil {
		return err
	}
	// Read and written with no change of the secret in between.
	defer secureenclave.KeepTheGateKey(s.DataDir)()
	return s.putAFileBack(from, keysetfiles.DeviceKeyFile)
}

// removeTheRestoredKeysets removes the file messaging keysets were kept in
// before, every sealed one that was not here, and then the key they are under
// where there was none, and has the key that was here put back. Once: what is
// made after that is this device's own.
func (s *Service) removeTheRestoredKeysets(dir string, kept *whatTheImportReplaced) error {
	done := whereACopyIsOnceBack(dir, "keysets")
	if _, err := os.Lstat(done); !os.IsNotExist(err) {
		return err // done, or whether it is cannot be told now
	}
	now, err := keysetfiles.SealedFiles(s.DataDir)
	if err != nil {
		return err
	}
	now = slices.DeleteFunc(now, func(rel string) bool { return slices.Contains(kept.Keysets, rel) })
	now = append([]string{keysetfiles.TogetherFile}, now...)
	if slices.Contains(kept.Created, keysetfiles.DeviceKeyFile) {
		now = append(now, keysetfiles.DeviceKeyFile)
	}
	for _, rel := range now {
		if err := s.removeARestoredFile(rel); err != nil {
			return err
		}
	}
	if slices.Contains(kept.Existed, keysetfiles.DeviceKeyFile) {
		err := putBackOnce(dir, filepath.Join("files", keysetfiles.DeviceKeyFile), func(from string) error {
			return s.putTheMessagingKeysKeyBack(dir, from, kept.Keysets)
		})
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(done), 0o700); err != nil {
		return err
	}
	return os.WriteFile(done, nil, 0o600)
}

// removeARestoredFile removes a file the restore made, where there was none. A
// change of the identity secret beside it would write again, under the new gate
// key, what it had read before the file went.
func (s *Service) removeARestoredFile(rel string) error {
	defer secureenclave.KeepTheGateKey(s.DataDir)()
	if err := os.Remove(filepath.Join(s.DataDir, rel)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// putBackOnce has put put back the copy kept at the path copied in dir, and
// then sets that copy aside. So where the record of what is left cannot be
// written after it, the copy is not put back again over what was written since.
func putBackOnce(dir, copied string, put func(from string) error) error {
	done := whereACopyIsOnceBack(dir, copied)
	if _, err := os.Lstat(done); !os.IsNotExist(err) {
		return err // done, or whether it is cannot be told now
	}
	if err := os.MkdirAll(filepath.Dir(done), 0o700); err != nil {
		return err
	}
	from := filepath.Join(dir, copied)
	if err := put(from); err != nil {
		return err
	}
	return os.Rename(from, done)
}

func whereACopyIsOnceBack(dir, copied string) string {
	name := sha256.Sum256([]byte(filepath.ToSlash(copied)))
	return filepath.Join(dir, "back", hex.EncodeToString(name[:]))
}

// theCopyKept is where the copy kept at the path copied in dir is now. Where that
// cannot be told, it is said to be set aside, and to read it there says why not.
func theCopyKept(dir, copied string) string {
	done := whereACopyIsOnceBack(dir, copied)
	if _, err := os.Lstat(done); !os.IsNotExist(err) {
		return done
	}
	return filepath.Join(dir, copied)
}

// putAFileBack puts back at rel what was kept as a file at from.
func (s *Service) putAFileBack(from, rel string) error {
	body, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	path := filepath.Join(s.DataDir, rel)
	if backup.LooksLikeADatabase(path) {
		// Written by the import, where there was none SQLite could use.
		return backup.ReplaceDatabaseWithFile(s.DataDir, rel, body)
	}
	return atomicfile.Write(path, body, 0o600)
}

// takeAway removes the file at rel. A database somebody has open is emptied and
// left there instead (backup.TakeDatabaseAway); written is the digest of what
// the import put there.
func (s *Service) takeAway(rel, written string) error {
	path := filepath.Join(s.DataDir, rel)
	if backup.LooksLikeADatabase(path) {
		now, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return backup.TakeDatabaseAway(s.DataDir, rel, written != "" && markOf(now) != written)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// endSession forgets a session and what was kept for it. The record goes
// first, so what is left of the rest is never put back from, and the session
// last, so one that stops here is ended when it is asked again.
//
// What it kept of root seeds stays where that may be needed (seedsUnderTheRule).
func (s *Service) endSession(id string) error { return s.endSessionBy(id, aCancelOf) }

func (s *Service) endSessionBy(id string, act anActOnSeeds) error {
	stays, err := s.whatStaysOfItsSeeds(id, act)
	if err != nil {
		return err
	}
	return s.endSessionBut(id, stays...)
}

// endSessionBut is endSession that leaves the files but, and removes all else.
func (s *Service) endSessionBut(id string, but ...string) error {
	if err := s.forgetWhatWasKept(id, but...); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	s.Rotation.Forget(id)
	s.forgetSession(id)
	return nil
}

// forgetWhatWasKept removes what the session id kept before its import. A
// database that was moved aside, with nothing in its place because the import
// stopped there, is moved back first: this is its only copy.
func (s *Service) forgetWhatWasKept(id string, but ...string) error {
	dir := s.beforeDir(id)
	record := filepath.Join(dir, "record.json")
	raw, err := os.ReadFile(record)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var kept whatTheImportReplaced
	if err == nil && json.Unmarshal(raw, &kept) == nil {
		for _, rel := range kept.Aside {
			if !filepath.IsLocal(rel) {
				continue
			}
			// Where only the log beside it was moved yet, that goes back too.
			_, moved := os.Lstat(filepath.Join(dir, "aside", rel))
			if _, there := os.Lstat(filepath.Join(s.DataDir, rel)); moved == nil && !os.IsNotExist(there) {
				continue
			}
			if err := s.moveBack(dir, rel); err != nil {
				return fmt.Errorf("move %s back: %w", rel, err)
			}
		}
	}
	if err := os.Remove(record); err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(but) > 0 {
		return removeAllBut(dir, but)
	}
	return os.RemoveAll(dir)
}

// ForgetWhatAFinishedRestoreKept removes what the import of the session id
// replaced, where the device stopped after its restore was finished and before
// this was removed.
//
// What it left of root seeds as it finished stays (whatStaysAtAFinish).
func (s *Service) ForgetWhatAFinishedRestoreKept(id string) error {
	left := whereItIsSaidWhatIsLeft(s.beforeDir(id))
	if _, err := os.Lstat(left); isNotThere(err) {
		return s.forgetWhatWasKept(id)
	}
	letGo := s.holdTheSecretFor(theSeedsFile)
	r, err := s.theSeedsUnderTheRule(s.beforeDir(id), aStartAfter)
	letGo()
	if err != nil {
		return err
	}
	return s.forgetWhatWasKept(id, append(r.kept(), left)...)
}
