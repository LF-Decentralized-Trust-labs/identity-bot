package recovery

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"identity-agent-core/secureenclave"
	"identity-agent-core/sqlitedb"
	"identity-agent-core/store"
)

// A put-back removes the identity and the root seed its own restore wrote, and
// no other.
//
// What a restore writes is recorded beside its session, and a put-back compares
// it with what the device holds. Where the device holds anything else, or it
// cannot be told, nothing is put back and nothing is changed.
//
// And one recovery at a time brings an identity onto a device: while one has
// begun and may still be put back, no other begins, no root seed is taken and
// no identity is founded. One that has begun is always gone on with, whatever
// else is held, and one that finishes ends every other.
//
// So each that has begun has a next step. By where it stopped, for a recovery
// by the words, held alone or beside others ("earlier" is a session saved
// before what it wrote was recorded):
//
//	stopped                       Abandon          EndBegun         Activate
//	before it kept what it        ends it          ends it          begins again, unless
//	  replaces                                                        another has begun
//	in its import                 puts back        says abandon     goes on
//	  earlier, its seed stored    says activate    ends it, and     goes on (1)
//	                                                 the seed stays
//	  earlier, identity recorded  says activate    says activate    goes on (1)
//	import done, no rotation      puts back        says abandon     goes on, without words
//	the device held the identity  refuses          says activate    goes on
//	  before
//	rotation made                 says activate    says activate    finishes once the
//	                                                                  witnesses answer
//	and since then the device holds
//	another identity or none      says cancel (2)  ends it          says cancel, or refuses
//	its identity, rotated since   says cancel      ends it          finishes, and imports
//	                                                                  nothing again
//	in its put-back               finishes it      says abandon     says abandon again
//	                                                 again
//
// While one is being put back no other is abandoned or activated: each says to
// finish that first, which waits for no other. It is always finished, but where
// the device has come to hold another identity, or this one with a rotation made
// since: it is then cancelled.
//
// (1) What its archive holds is recorded as soon as it is open, before the
// witnesses are asked. If it stops again before its rotation, whatever they
// answered, it is abandoned as one of this version is. Where the front end that
// signs for the identity holds its key, no rotation is made here, so the key log
// shows nothing, and it is finished instead.
// (2) Before its rotation, where the device holds nothing, or what it held
// before, it puts back.
//
// Five wait or need more than these. One that put its identity over the same
// one waits for the witnesses before its rotation, and one whose rotation is
// made waits for them after it. One that stopped or failed while it took events
// from them is neither abandoned nor cancelled where the key log has grown
// since it last noted its end, and finishes once they answer; if they can never
// be found from there, the backup is recovered on a device that can find them.
// One whose device cannot read its root seed goes on once it can; if it never
// can, the device's data is reset.
// One by the words whose rotation is made, on a device that holds no root seed any
// more, is not finished: another recovery of the same backup ends it
// (ErrRootSeedNotHeld).

// whatTheRestoreWrote is what a restore wrote that a put-back takes away, with
// the identifier its session names. It is kept in the session's file and never
// answered to anybody.
type whatTheRestoreWrote struct {
	// Seed is a fingerprint of the root seed, never the seed (seedMark).
	Seed string `json:"seed,omitempty"`
	// Tip is the digest of the newest event the restore left in the
	// identity's key log: the archive's own, written down before the import
	// begins, and then what the witnesses hold beyond it. Where the device
	// held the identity before, it is the newest event it held then.
	Tip string `json:"tip,omitempty"`
	// Taking is that events the witnesses hold beyond Tip are being taken, until
	// Tip is moved to the last of them. It stays set where the program stops
	// first, or taking them fails part way: whose the events after Tip are is
	// then not known, so none is put back, and this recovery is not cancelled
	// for a rotation among them.
	Taking bool `json:"taking,omitempty"`
}

// seedMark is the fingerprint a root seed is recognised by, "" for none.
func seedMark(seed []byte) string {
	if len(seed) == 0 {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("the root seed a restore wrote\x00"))
	h.Write(seed)
	return hex.EncodeToString(h.Sum(nil))
}

// digestOf is the digest an event of a key log names itself by.
func digestOf(ev store.EventRecord) string {
	var body struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal([]byte(ev.EventJSON), &body)
	return body.D
}

// priorOf is the digest of the event that ev follows, by its own account.
func priorOf(ev store.EventRecord) string {
	var body struct {
		P string `json:"p"`
	}
	_ = json.Unmarshal([]byte(ev.EventJSON), &body)
	return body.P
}

// tipOfTheArchive is the digest of the newest event of the key log payload
// carries, "" where it carries none.
func tipOfTheArchive(payload *RestoredPayload) string {
	tip, at := "", -1
	for _, ev := range payload.KelEvents {
		if ev.SequenceNumber > at {
			tip, at = digestOf(ev), ev.SequenceNumber
		}
	}
	return tip
}

// noteWhatItWrote records what the import of rec wrote, for a session saved
// before that was, as soon as its archive is open: whatever the witnesses then
// answer, it can be told from another recovery's.
func (s *Service) noteWhatItWrote(rec *sessionRecord, payload *RestoredPayload, aid string) error {
	s.mu.Lock()
	sess, noted := rec.Session, rec.Wrote != nil
	s.mu.Unlock()
	if noted || !hasBegun(sess) || !s.keptWhatItReplaced(sess.ID) {
		return nil
	}
	held, _, err := s.theIdentityHeld()
	if err != nil || (held != "" && s.theKeyIsElsewhere()) {
		return err
	}
	wrote := s.whatTheArchiveBrings(payload)
	if !sess.FreshMachine {
		tip, err := s.theTipKept(sess.ID, aid)
		if err != nil {
			return err
		}
		if tip != "" {
			wrote.Tip = tip
		}
	}
	s.mu.Lock()
	rec.Wrote = wrote
	s.mu.Unlock()
	return s.writeSession(rec)
}

// whatTheArchiveBrings is what an import of payload writes.
func (s *Service) whatTheArchiveBrings(payload *RestoredPayload) *whatTheRestoreWrote {
	return &whatTheRestoreWrote{Seed: seedMark(payload.seedARestoreStores(s.Kind)), Tip: tipOfTheArchive(payload)}
}

// theTipKept is the digest of the newest event of aid's key log in the database
// the session id kept before its import, "" where it kept none.
func (s *Service) theTipKept(id, aid string) (string, error) {
	path := theCopyKept(s.beforeDir(id), "identity.db")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return "", nil
	}
	db, err := sqlitedb.Open(path, sqlitedb.Settings{})
	if err != nil {
		return "", fmt.Errorf("the key log kept before the restore cannot be read: %w", err)
	}
	defer db.Close()
	var ev store.EventRecord
	err = db.QueryRow(`SELECT event_json FROM kel WHERE aid = ? ORDER BY seq_num DESC LIMIT 1`, aid).Scan(&ev.EventJSON)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("the key log kept before the restore cannot be read: %w", err)
	}
	return digestOf(ev), nil
}

// noteWhatWasTaken moves the tip of rec to the last of the events the witnesses
// gave (beyond, nil for none), and never to one written here meanwhile. It
// answers whether that is to be written down. Where the events after the tip
// are not exactly those, or taking them failed part way, whose they are is not
// known: the tip stays, and so does Taking.
func (s *Service) noteWhatWasTaken(rec *sessionRecord, aid string, beyond *BeyondBackup, failed error) bool {
	events, err := s.Store.GetEvents(aid)
	if err != nil {
		log.Printf("[recovery] what the witnesses gave was not noted: %v", err)
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	was := slices.IndexFunc(events, func(ev store.EventRecord) bool { return digestOf(ev) == rec.Wrote.Tip })
	now := was
	if failed == nil && beyond != nil {
		now += beyond.Events
	}
	switch {
	case was < 0 || now >= len(events), failed != nil && was != len(events)-1:
		return false
	case now > was && digestOf(events[now]) != beyond.Last:
		return false
	}
	for i := was + 1; i <= now; i++ {
		if priorOf(events[i]) != digestOf(events[i-1]) {
			return false // written here at the place of one of them
		}
	}
	rec.Wrote = &whatTheRestoreWrote{Seed: rec.Wrote.Seed, Tip: digestOf(events[now])}
	return true
}

// theTipItLeft is the digest of the newest event the restore sess left in the
// key log events, "" where that is not known. A session saved before what a
// restore wrote was recorded names the event its rotation was to follow, or how
// many its archive held.
func theTipItLeft(sess Session, wrote *whatTheRestoreWrote, events []store.EventRecord) string {
	switch n := sess.ArchiveEvents; {
	case wrote != nil:
		return wrote.Tip
	case sess.RotateFrom != "":
		return sess.RotateFrom
	case n > 0 && n <= len(events):
		return digestOf(events[n-1])
	}
	return ""
}

// rotatedAfter is whether events hold a rotation after the event named tip.
func rotatedAfter(events []store.EventRecord, tip string) bool {
	past := false
	for _, ev := range events {
		if past && ev.EventType == "rot" {
			return true
		}
		past = past || (tip != "" && digestOf(ev) == tip)
	}
	return false
}

// theIdentityHeld is the identifier this device holds and its key log, "" where
// it holds none.
func (s *Service) theIdentityHeld() (string, []store.EventRecord, error) {
	if s.Store == nil {
		return "", nil, nil
	}
	id, err := s.Store.GetIdentity()
	if err != nil {
		return "", nil, fmt.Errorf("the identity this device holds cannot be read: %w", err)
	}
	if id == nil {
		return "", nil, nil
	}
	events, err := s.Store.GetEvents(id.AID)
	if err != nil {
		return "", nil, fmt.Errorf("the key log this device holds cannot be read: %w", err)
	}
	return id.AID, events, nil
}

// refuseToPutBackWhatItDidNotWrite answers why the restore rec is not put
// back: the identity or the root seed this device holds is not shown to be the
// one it wrote.
//
// A session saved before what a restore wrote was recorded is judged by what
// the device holds. The identity is its own where its key log has not moved
// since the restore stopped: a recovery by the words that finished has made a
// rotation in it. Where the key is held by the front end that signs for the identity
// no rotation is made here, so that shows nothing. A restore an owner approved
// needs no such comparison: it runs only on a machine that holds no identity,
// and until it ends that machine takes no other.
func (s *Service) refuseToPutBackWhatItDidNotWrite(rec *sessionRecord) error {
	s.mu.Lock()
	sess, wrote := rec.Session, rec.Wrote
	s.mu.Unlock()
	approved := sess.ApprovedTip != ""

	held, events, err := s.theIdentityHeld()
	if err != nil {
		return fmt.Errorf("%w, so nothing was put back", err)
	}
	if held != "" && held != sess.IdentityAID {
		return &ErrCannotAbandon{Why: "this device holds another identity than the one it restored" + nothingChanged}
	}

	if err := s.refuseASeedItDidNotWrite(rec); err != nil {
		return err
	}

	if held == "" || approved {
		return nil
	}
	left := theTipItLeft(sess, wrote, events)
	if sess.PuttingBack != "" && wrote != nil && left != "" && !rotatedAfter(events, left) {
		return nil // it was as it left it when its put-back began, and only that goes on
	}
	if left == "" || len(events) == 0 || digestOf(events[len(events)-1]) != left ||
		(wrote == nil && s.theKeyIsElsewhere()) {
		return &ErrCannotAbandon{Why: "the identity this device holds is not shown to be as it left it" + nothingChanged}
	}
	return nil
}

// refuseASeedItDidNotWrite is refuseToPutBackWhatItDidNotWrite for the root seed
// alone. What damage left of one is no root seed, so what is put back takes its
// place (theSeedsHere); it stays where no sound copy does, which is refused.
func (s *Service) refuseASeedItDidNotWrite(rec *sessionRecord) error {
	s.mu.Lock()
	sess, wrote := rec.Session, rec.Wrote
	s.mu.Unlock()
	h := s.theSeedsHere(rec)
	switch {
	case cannotBeReadNow(h.inUse):
		return theSeedCannotBeRead(h.inUse)
	case h.inUse != nil, h.own, h.theRecoverys:
		return nil
	case h.notTold != nil:
		return theSeedCannotBeRead(h.notTold)
	case wrote == nil && sess.Stage == "":
		return &ErrCannotAbandon{Why: "the root seed this device holds is not shown to be the one it wrote" + nothingChanged,
			instead: ". Activate it again with its words: it then finishes, or, where it stops again, it can be " +
				"abandoned, which takes its root seed away too. Or cancel it: the root seed then stays, and this " +
				"device takes only the identity that seed makes"}
	case !h.makesAKey && h.kept == nil:
		return nil // what damage left, and the copy takes its place
	case !h.makesAKey && (cannotBeReadNow(h.kept) || refusedByTheHardware(h.kept)):
		return fmt.Errorf("the copy of the root seed this device had cannot be read now, so nothing was put back: %w", h.kept)
	}
	return &ErrCannotAbandon{Why: "the root seed this device holds is not shown to be the one it wrote" + nothingChanged}
}

// nothingChanged ends the reason of every refusal to put back.
const nothingChanged = ", so nothing was put back and nothing here was changed"

// theSeedCannotBeRead is the refusal to put back where the root seed held cannot
// be read now.
func theSeedCannotBeRead(err error) error {
	return fmt.Errorf("the root seed this device holds cannot be read, so nothing was put back (%w)", err)
}

func (s *Service) theKeyIsElsewhere() bool { return s.KeyIsElsewhere != nil && s.KeyIsElsewhere() }

// recordWhatAnEarlierVersionLeft records, for the restore rec past its import,
// what a session saved before that was recorded shows it to have written,
// before it is gone on with: what goes on moves the key log and the session's
// own account of it.
func (s *Service) recordWhatAnEarlierVersionLeft(rec *sessionRecord) error {
	s.mu.Lock()
	sess, wrote := rec.Session, rec.Wrote
	s.mu.Unlock()
	if wrote != nil || sess.ApprovedTip != "" || s.theKeyIsElsewhere() {
		return nil
	}
	_, events, err := s.theIdentityHeld()
	if err != nil {
		return err
	}
	left := &whatTheRestoreWrote{Tip: theTipItLeft(sess, nil, events)}
	var refused *ErrCannotAbandon
	if err := s.refuseToPutBackWhatItDidNotWrite(rec); err == nil {
		seed, err := secureenclave.LoadRootSeed(s.DataDir)
		if err != nil && !errors.Is(err, secureenclave.ErrNoRootSeed) {
			return err
		}
		left.Seed = seedMark(seed)
		clear(seed)
	} else if !errors.As(err, &refused) {
		return err
	}
	s.mu.Lock()
	rec.Wrote = left
	s.mu.Unlock()
	return s.writeSession(rec)
}

// whatItBeginsWith is what an import of payload by the restore rec records
// before it writes: whether what the device holds can be put back afterwards,
// and what the import writes. moved is that the identity the restore wrote
// before it stopped, or wrote over, has since made a rotation, so it is not
// imported again.
//
// An import gone on with is one whose record of what it replaced was made. It
// finds what it wrote itself, so what the device held is not asked again; the
// device holds only that where the key log ends as the archive's does.
func (s *Service) whatItBeginsWith(rec *sessionRecord, payload *RestoredPayload, aid string) (fresh, moved bool, _ *whatTheRestoreWrote, err error) {
	wrote := s.whatTheArchiveBrings(payload)
	held, events, err := s.theIdentityHeld()
	if err != nil {
		return false, false, nil, err
	}
	s.mu.Lock()
	sess, noted := rec.Session, rec.Wrote
	s.mu.Unlock()
	if !hasBegun(sess) || !s.keptWhatItReplaced(sess.ID) {
		// What an earlier attempt that was refused kept is not what is here
		// now.
		if s.keptWhatItReplaced(sess.ID) {
			stays, err := s.whatStaysOfItsSeeds(sess.ID, aCancelOf)
			if err == nil && len(stays) > 0 {
				err = errors.New("a root seed this device had is kept with this recovery: cancel it, and recover again")
			}
			if err == nil {
				err = os.RemoveAll(s.beforeDir(sess.ID))
			}
			if err != nil {
				return false, false, nil, err
			}
		}
		if held == aid && len(events) > 0 {
			wrote.Tip = digestOf(events[len(events)-1])
		}
		return s.nothingHereIsLostByPuttingBack(), false, wrote, nil
	}
	if !sess.FreshMachine {
		if noted == nil {
			return false, false, wrote, nil
		}
		return false, held == aid && rotatedAfter(events, noted.Tip), noted, nil
	}
	var refused *ErrCannotAbandon
	err = s.refuseToPutBackWhatItDidNotWrite(rec)
	if err != nil && !errors.As(err, &refused) {
		return false, false, nil, err
	}
	return err == nil, held == aid && rotatedAfter(events, wrote.Tip), wrote, nil
}

// keptWhatItReplaced is whether the import of the session id got as far as
// recording what it replaces, which it does before it writes anything, or may have.
func (s *Service) keptWhatItReplaced(id string) bool {
	_, err := os.Stat(filepath.Join(s.beforeDir(id), "record.json"))
	return !isNotThere(err)
}

// isNotThere is whether err says that a file or folder is not there, and not that it
// cannot be read.
func isNotThere(err error) bool { return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) }

// hasBegun is whether a restore may have written something.
func hasBegun(sess Session) bool { return sess.State == SessionActivating || sess.Stage != "" }

// itWroteNothing is whether the restore sess, which was to begin its import,
// stopped before it wrote anything: before it recorded what it replaces.
func (s *Service) itWroteNothing(sess Session) (bool, error) {
	if sess.Stage != "" {
		return false, nil
	}
	_, err := os.Stat(filepath.Join(s.beforeDir(sess.ID), "record.json"))
	if os.IsNotExist(err) {
		return true, nil
	}
	return false, err
}

// ErrAnotherRecoveryIsUnderWay refuses to bring an identity or a root seed onto
// a device while a recovery has begun restoring onto it and has not ended.
type ErrAnotherRecoveryIsUnderWay struct {
	PuttingBack bool
	// OnlyAReset is that what the put-back needs is missing or damaged, so that
	// only a reset ends it (noteWhatEnds).
	OnlyAReset bool
	// OnceTheSeedIsRead is that not even a reset ends it before the root seed in use
	// can be read again.
	OnceTheSeedIsRead bool
	// OrAReset is that asking again may finish it, and that a reset ends it where
	// that does not.
	OrAReset bool
	// OnlyACancel is that this device holds something the recovery did not write,
	// so nothing is put back over it, and a cancel ends the recovery.
	OnlyACancel bool
	// Running is that the other is being activated or ended at this moment.
	Running bool
}

func (e *ErrAnotherRecoveryIsUnderWay) Error() string {
	switch {
	case e.Running:
		return "another recovery is being activated or ended on this device now: ask again when that finishes"
	case e.OnlyAReset:
		return "an earlier recovery can no longer be put back on this device, since what it kept for that is missing or damaged: " +
			eraseItsData
	case e.OnceTheSeedIsRead:
		return "an earlier recovery is not put back on this device: " + wayOut(aResetOnceTheSeedIsRead)
	case e.OnlyACancel:
		return "an earlier recovery is not put back on this device, which holds something that recovery did not write: " +
			cancelIt + ", and then go on here"
	case e.OrAReset:
		return "an earlier recovery is being put back on this device: " + wayOut(askingAgainOrAReset)
	case e.PuttingBack:
		return "an earlier recovery is being put back on this device: " + abandonItAgain + ", and then go on here"
	}
	return "an earlier recovery has begun restoring onto this device and has not ended: finish it by activating it " +
		"again, or abandon it to put this device back as it was, or cancel it where it cannot be put back, and then go on here"
}

// AnotherIsUnderWay answers *ErrAnotherRecoveryIsUnderWay where a recovery
// other than the session except is being activated, has begun its import, or is
// being put back.
func (s *Service) AnotherIsUnderWay(except string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.anotherIsUnderWayLocked(except, false)
}

// anotherIsUnderWayLocked is AnotherIsUnderWay. For one that would itself
// restore, a recovery whose rotation is made does not count: it is never put
// back, so it takes nothing away, and the key log it left stays.
func (s *Service) anotherIsUnderWayLocked(except string, toRestore bool) error {
	underWay := false
	for id, rec := range s.sessions {
		switch sess := rec.Session; {
		case id == except:
		case sess.PuttingBack != "":
			return s.thePutBackUnfinishedLocked(except)
		case s.activating[id]:
			return &ErrAnotherRecoveryIsUnderWay{Running: true}
		case hasBegun(sess):
			if toRestore {
				if made, err := s.theRecoveryRotationIsMade(sess); err == nil && made {
					continue
				}
			}
			underWay = true
		}
	}
	if underWay {
		return &ErrAnotherRecoveryIsUnderWay{}
	}
	return nil
}

// anotherIsRunningLocked is whether a recovery other than id is being
// activated, put back or ended now: two never write at once.
func (s *Service) anotherIsRunningLocked(id string) bool {
	for other := range s.activating {
		if other != id {
			return true
		}
	}
	return false
}

// endEveryOther ends every session but id, whose recovery has finished, and
// removes what was kept for each, on disk too where a session was not read when
// this Identity Agent started: none of them may put anything back over the
// identity that is live now. None of those held in memory is being put back: this
// one would not have been carried on.
//
// The files stays has for a session are root seeds that stay (whatStaysAtAFinish).
func (s *Service) endEveryOther(id string, stays map[string][]string) {
	for _, other := range s.everyOther(id) {
		if err := s.endSessionBut(other, stays[other]...); err != nil {
			log.Printf("[recovery] could not remove what session %s kept before its import: %v", other, err)
		}
	}
}

// everyOther are the sessions but id that are not being worked on, on disk too.
func (s *Service) everyOther(id string) []string {
	others := map[string]bool{}
	entries, err := os.ReadDir(s.sessionsDir())
	if err != nil && !os.IsNotExist(err) {
		log.Printf("[recovery] the other recoveries kept on disk could not be listed: %v", err)
	}
	for _, e := range entries {
		of, isASession := strings.CutSuffix(e.Name(), ".json")
		if !isASession {
			of, isASession = strings.CutSuffix(e.Name(), ".before")
		}
		if isASession && acceptableSessionID(of) == nil {
			others[of] = true
		}
	}
	s.mu.Lock()
	for other := range s.sessions {
		others[other] = true
	}
	for other := range s.activating {
		delete(others, other)
	}
	s.mu.Unlock()
	delete(others, id)
	return slices.Sorted(maps.Keys(others))
}

// ErrHasBegun refuses to cancel a recovery that has begun restoring, or to end
// one as it is (EndBegun), saying what to do instead.
type ErrHasBegun struct{ Instead string }

func (e *ErrHasBegun) Error() string {
	return "this recovery has begun restoring the identity, so it can no longer be cancelled: " + e.Instead
}

const (
	activateItAgain = "activate it again to finish it"
	abandonItAgain  = "abandon it again to finish that, or start this Identity Agent again"
	eraseItsData    = "reset this device's Identity Agent data to begin again"
	cancelIt        = "cancel it to end it and keep what this device holds"
	abandonIt       = "abandon it, which puts this device back as it was, or activate it again to finish it"
)

// wayOut names what ends a put-back that has not finished.
func wayOut(ends whatEndsThePutBack) string {
	switch ends {
	case askingAgainOrAReset:
		return abandonItAgain + "; where that does not help, reset this device's Identity Agent data, " +
			"which puts back the root seed it had, if it had one and that opens"
	case aReset:
		return eraseItsData
	case aResetOnceTheSeedIsRead:
		return "once its root seed can be read, " + eraseItsData +
			"; if it never can be, only removing that data by hand ends this"
	case aCancel:
		return cancelIt
	}
	return abandonItAgain
}

// sentence is s as a sentence begins.
func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// mayNotBeEndedAsItIs answers why the restore rec, which has begun, is not
// ended as it is, nil where it may be. The identity it wrote is never left
// without its recovery rotation: it is ended only where this device holds no
// identity, or another, or this one with a rotation made since. And one that
// can be put back is abandoned instead, which leaves nothing of it behind.
func (s *Service) mayNotBeEndedAsItIs(rec *sessionRecord) error {
	s.mu.Lock()
	sess, wrote := rec.Session, rec.Wrote
	canStillBeActivated := sess.Stage != "" || len(rec.Archive) > 0
	s.mu.Unlock()
	if nothing, err := s.itWroteNothing(sess); err != nil || nothing {
		return err
	}
	if sess.PuttingBack != "" {
		return s.mayNotEndInItsPutBack(rec, sess)
	}
	made, err := s.theRecoveryRotationIsMade(sess)
	if err != nil {
		return err
	}
	held, events, err := s.theIdentityHeld()
	if err != nil {
		return err
	}
	if made && held == sess.IdentityAID {
		return &ErrHasBegun{Instead: activateItAgain}
	}
	if sess.FreshMachine && !made {
		_, err := s.whatIsPutBack(rec)
		var refused *ErrCannotAbandon
		switch {
		case err == nil:
			return &ErrHasBegun{Instead: abandonIt}
		case !errors.As(err, &refused) && !errors.Is(err, errTheRecordIsDamaged):
			return fmt.Errorf("%w. Ask again", err)
		}
	}
	if !canStillBeActivated {
		return nil // as one that failed, which it was before it was found to have written something
	}
	if held == sess.IdentityAID && (wrote != nil && wrote.Taking || !rotatedAfter(events, theTipItLeft(sess, wrote, events))) {
		return &ErrHasBegun{Instead: activateItAgain}
	}
	return nil
}

// mayNotEndInItsPutBack is mayNotBeEndedAsItIs for a restore whose put-back has
// begun: it is finished, and ended as it is only where that is refused, or where
// nothing is left to put back.
func (s *Service) mayNotEndInItsPutBack(rec *sessionRecord, sess Session) error {
	if kept, err := s.theImportWasKept(sess.ID); err != nil || !kept {
		return err
	}
	_, err := s.whatIsPutBack(rec)
	var refused *ErrCannotAbandon
	switch {
	case err == nil:
		s.mu.Lock()
		ends := rec.ends
		s.mu.Unlock()
		return &ErrHasBegun{Instead: "it is being put back; " + wayOut(ends)}
	case errors.As(err, &refused):
		return nil
	case !errors.Is(err, errTheRecordIsDamaged):
		s.mu.Lock()
		ends := rec.ends
		s.mu.Unlock()
		return fmt.Errorf("%w. To end it, %s", err, wayOut(ends))
	}
	if s.anIdentityStays(rec) {
		return nil // which a reset would clear
	}
	if here, err := s.mayHoldWhatItWrote(rec); err != nil || !here {
		return err
	}
	if errors.As(s.whatAResetFinds(rec).err, &refused) {
		return nil // a reset does not end it either
	}
	s.mu.Lock()
	ends := rec.ends
	s.mu.Unlock()
	return &ErrHasBegun{Instead: "what it replaced cannot be put back; " + wayOut(ends)}
}

// whatHelpsInstead ends the reason a restore is not abandoned with what ends it.
func (s *Service) whatHelpsInstead(rec *sessionRecord) string {
	if s.mayNotBeEndedAsItIs(rec) == nil {
		return ". " + sentence(cancelIt)
	}
	s.mu.Lock()
	puttingBack := rec.Session.PuttingBack != ""
	s.mu.Unlock()
	if puttingBack {
		return ". Abandon it again to finish putting it back"
	}
	return ". Activate it again to finish it"
}

// EndBegun ends a restore by the words that has begun and removes nothing else,
// where nothing it wrote is then left live without its recovery rotation
// (mayNotBeEndedAsItIs). It says where a root seed stays with no identity.
func (s *Service) EndBegun(id string) (*Session, error) {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	switch {
	case !ok:
		s.mu.Unlock()
		return nil, ErrNoSuchSession
	case rec.Session.ApprovedTip != "":
		s.mu.Unlock()
		return nil, ErrDrivenByItsExchange
	case s.activating[id]:
		s.mu.Unlock()
		return nil, ErrActivationInProgress
	case s.anotherIsRunningLocked(id):
		s.mu.Unlock()
		return nil, &ErrAnotherRecoveryIsUnderWay{Running: true}
	}
	release := s.claimLocked(id)
	sess := rec.Session
	s.mu.Unlock()
	defer release()
	if err := s.mayNotBeEndedAsItIs(rec); err != nil {
		return nil, err
	}
	if err := s.theSeedAtACancel(rec, true); err != nil {
		return nil, err
	}
	if held, _, err := s.theIdentityHeld(); err == nil && held == "" {
		seed, err := secureenclave.LoadRootSeed(s.DataDir)
		clear(seed)
		if !errors.Is(err, secureenclave.ErrNoRootSeed) {
			sess.Warnings = append(slices.Clone(sess.Warnings), "A root seed stays on this device, which takes only the "+
				"identity that seed makes. A reset does not remove it.")
		}
	}
	if err := s.endSession(id); err != nil {
		return nil, err
	}
	sess.State = SessionCancelled
	return &sess, nil
}

// claimLocked marks the session id as being worked on, with s.mu held, and
// answers what ends that.
func (s *Service) claimLocked(id string) (release func()) {
	if s.activating == nil {
		s.activating = map[string]bool{}
	}
	s.activating[id] = true
	return func() {
		s.mu.Lock()
		delete(s.activating, id)
		s.mu.Unlock()
	}
}
