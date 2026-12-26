package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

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

// whatTheImportReplaced is the record kept before an import writes anything.
type whatTheImportReplaced struct {
	// Existed are the files (relative to the data directory) the import was
	// to write that existed before, kept beside this record; Created those
	// that did not.
	Existed []string `json:"existed"`
	Created []string `json:"created"`
	// Database is that the identity database was kept, as identity.db here.
	Database bool `json:"database"`
	// MessagingKeysets is that the sealed messaging keysets are among Existed.
	// The archive's are sealed beside them after they are written, so putting
	// back removes every one that is not.
	MessagingKeysets bool `json:"messaging_keysets"`
}

func (s *Service) beforeDir(id string) string { return filepath.Join(s.sessionsDir(), id+".before") }

// keepWhatTheImportReplaces keeps, before the import writes anything, each
// file it is to write that exists now and the identity database, and records
// those it is to create. Kept once: an import asked again keeps the first.
func (s *Service) keepWhatTheImportReplaces(id string, checked *checkedPayload) error {
	dir := s.beforeDir(id)
	record := filepath.Join(dir, "record.json")
	if _, err := os.Stat(record); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make room to keep what the restore replaces: %w", err)
	}
	// The witnessing key and the log signer's key are never in an archive, and
	// are made new once a restore is live; one made under the restored root
	// before an abandon goes with it.
	paths := []string{"login_relationships.json", "login_forgotten_parties.json", "backup_config.json",
		store.WitnessingKeyFile, "invocation_signer_key.json", store.BrowserKeySignInsFile,
		filepath.Join("secureenclave", "root_seed.key"), filepath.Join("secureenclave", "root_seed.origin")}
	for _, f := range checked.files {
		paths = append(paths, f.rel)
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
	paths = append(paths, keysets...)
	paths = append(paths, keysetfiles.DeviceKeyFile, keysetfiles.TogetherFile)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	kept := whatTheImportReplaced{MessagingKeysets: true}
	for _, rel := range paths {
		raw, err := os.ReadFile(filepath.Join(s.DataDir, rel))
		switch {
		case err == nil:
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, "files", rel)), 0o700); err != nil {
				return err
			}
			if err := atomicfile.Write(filepath.Join(dir, "files", rel), raw, 0o600); err != nil {
				return fmt.Errorf("keep %s before the restore replaces it: %w", rel, err)
			}
			kept.Existed = append(kept.Existed, rel)
		case os.IsNotExist(err):
			kept.Created = append(kept.Created, rel)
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
	body, _ := json.Marshal(kept)
	return atomicfile.Write(record, body, 0o600)
}

// Abandon ends a restore that has begun and not finished, and puts back what
// its import replaced, nothing where it stopped before it wrote anything. It
// refuses a restore that is running now, one that has not begun its import
// (cancel ends that), one that began on a machine that already held an
// identity, one whose recovery rotation is made, and one that did not write the
// identity or the root seed this device holds now.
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
	// No activation starts while this looks at the restore and puts it back,
	// so none makes the rotation in between.
	release := s.claimLocked(id)
	sess := rec.Session
	s.mu.Unlock()
	defer release()
	if !hasBegun(sess) {
		return &ErrCannotAbandon{Why: "it has not begun restoring anything; cancel it instead"}
	}
	if nothing, err := s.itWroteNothing(sess); err != nil {
		return fmt.Errorf("whether this restore wrote anything cannot be read: %w", err)
	} else if nothing {
		return s.endSession(id)
	}
	kept, err := s.whatAnAbandonPutsBack(rec, sess)
	if err != nil {
		return err
	}
	if err := s.putBack(id, *kept); err != nil {
		return err
	}
	return s.endSession(id)
}

// whatAnAbandonPutsBack is what abandoning the restore rec puts back, or why it
// is not abandoned and what ends it instead.
func (s *Service) whatAnAbandonPutsBack(rec *sessionRecord, sess Session) (*whatTheImportReplaced, error) {
	made, err := s.theRecoveryRotationIsMade(sess)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	return kept, nil
}

// theSeedIsTheOneKept is whether the root seed stored now is the one kept for
// the session id before its import: a put-back that stopped has put it back
// already, or the import stopped before it replaced it.
func (s *Service) theSeedIsTheOneKept(id string) bool {
	return secureenclave.TheSeedKeptAtIsTheOneStored(s.DataDir, filepath.Join(s.beforeDir(id), whereTheSeedIsKept))
}

// whereTheSeedIsKept is where, in what a restore keeps, the copy of the root
// seed's file is.
var whereTheSeedIsKept = filepath.Join("files", "secureenclave", "root_seed.key")

// That copy follows a change of the identity secret. Otherwise it would not open
// once it is put back.
func init() {
	secureenclave.RegisterACopyOfTheRootSeed(filepath.Join((&Service{}).beforeDir("*"), whereTheSeedIsKept))
}

// errTheRecordIsDamaged is a record of what an import replaced that is there
// and says nothing that can be put back. It never will.
var errTheRecordIsDamaged = errors.New("what this restore replaced is not recorded in a form that can be put back, " +
	"so nothing was put back")

// whatIsPutBack is the record of what the import of rec replaced, once it is
// one that may be put back: every path in it is inside the data directory, and
// the device holds no identity and no root seed this restore did not write.
func (s *Service) whatIsPutBack(rec *sessionRecord) (*whatTheImportReplaced, error) {
	raw, err := os.ReadFile(filepath.Join(s.beforeDir(rec.Session.ID), "record.json"))
	kept := &whatTheImportReplaced{}
	switch {
	case os.IsNotExist(err), err == nil && json.Unmarshal(raw, kept) != nil:
		return nil, errTheRecordIsDamaged
	case err != nil:
		return nil, fmt.Errorf("what this restore replaced cannot be read, so nothing was put back: %w", err)
	}
	for _, rel := range append(append([]string{}, kept.Existed...), kept.Created...) {
		if !filepath.IsLocal(rel) {
			return nil, errTheRecordIsDamaged
		}
	}
	return kept, s.refuseToPutBackWhatItDidNotWrite(rec)
}

// putBack puts back everything an import replaced, from what was kept just
// before it wrote anything.
func (s *Service) putBack(id string, kept whatTheImportReplaced) error {
	dir := s.beforeDir(id)
	if err := s.putTheFilesBack(dir, kept); err != nil {
		return err
	}
	// The database last: the root seed and the files are put back first, so
	// a database that cannot be put back never leaves this machine holding the
	// restored identity's seed.
	if kept.Database {
		sqlStore, ok := s.Store.(*store.SQLiteStore)
		if !ok {
			return fmt.Errorf("the identity database cannot be put back here")
		}
		if err := sqlStore.PutBack(filepath.Join(dir, "identity.db")); err != nil {
			return fmt.Errorf("put the identity database back: %w", err)
		}
	}
	// The root seed that was here before is back. What the act that replaced
	// a machine's own seed set aside is taken up again, and then whatever
	// this process derived from the restored seed, or loaded under it, is
	// forgotten: after the files are back, so that what is read next is what
	// is on disk now.
	if s.TheRestoreWasPutBack != nil {
		s.TheRestoreWasPutBack(id)
	}
	if s.TheRootSeedChanged != nil {
		s.TheRootSeedChanged()
	}
	return nil
}

// putTheFilesBack puts back the files an import replaced, and removes those it
// made.
func (s *Service) putTheFilesBack(dir string, kept whatTheImportReplaced) error {
	defer s.holdTheLists()()
	sealed := map[string][]byte{}
	for _, rel := range kept.Existed {
		if filepath.Dir(rel) == keysetfiles.Dir && rel != keysetfiles.DeviceKeyFile {
			raw, err := os.ReadFile(filepath.Join(dir, "files", rel))
			if err != nil {
				return fmt.Errorf("put %s back: %w", rel, err)
			}
			sealed[rel] = raw
		}
	}
	for _, rel := range kept.Existed {
		if rel == keysetfiles.DeviceKeyFile {
			// The same key may be held another way by now (the identity secret
			// was changed), and then only the file that is here opens.
			_, serr := os.Stat(filepath.Join(s.DataDir, rel))
			opens, known := (keysetfiles.Files{DataDir: s.DataDir}).StillOpens(sealed)
			if serr == nil && (opens || !known) {
				continue
			}
		}
		if err := s.putAFileBack(dir, rel); err != nil {
			return fmt.Errorf("put %s back: %w", rel, err)
		}
	}
	for _, rel := range kept.Created {
		if err := s.removeARestoredFile(rel); err != nil {
			return fmt.Errorf("remove %s: %w", rel, err)
		}
	}
	if !kept.MessagingKeysets {
		return nil
	}
	now, err := keysetfiles.SealedFiles(s.DataDir)
	if err != nil {
		return fmt.Errorf("remove the restored messaging keys: %w", err)
	}
	for _, rel := range now {
		if slices.Contains(kept.Existed, rel) {
			continue
		}
		if err := s.removeARestoredFile(rel); err != nil {
			return fmt.Errorf("remove %s: %w", rel, err)
		}
	}
	return nil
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

// putAFileBack puts back one file an import replaced. The identity secret does not
// change between the read and the write: the copy read would be under the gate key
// that goes, and what it replaces under the new one.
func (s *Service) putAFileBack(dir, rel string) error {
	defer secureenclave.KeepTheGateKey(s.DataDir)()
	body, err := os.ReadFile(filepath.Join(dir, "files", rel))
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.DataDir, rel), body, 0o600)
}

// endSession forgets a session and what was kept for it.
func (s *Service) endSession(id string) error {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	s.Rotation.Forget(id)
	s.forgetSession(id)
	return os.RemoveAll(s.beforeDir(id))
}
