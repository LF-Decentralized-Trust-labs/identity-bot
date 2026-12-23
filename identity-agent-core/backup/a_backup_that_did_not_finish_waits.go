package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
)

// A BACKUP THAT DID NOT FINISH WAITS BEFORE IT IS TRIED AGAIN.
//
// A backup is owed by what is on the disk: the copy kept on this device when
// it is behind or a day old, a destination when its last archive is a day
// old. That is what lets a machine that restarts often still back up. It
// also means a backup that was interrupted is owed again at the very next
// start, whatever interrupted it, and one interrupted every time would be
// begun at every start.
//
// So before a backup of any kind is begun it is written to the disk that it
// began, and when it ends, well or badly, that it ended. A start that finds
// one that began and never ended knows it did not finish, and counts that as a
// failure of that backup:
//
//   - the next is not begun before a wait is over: ten minutes the first
//     time, doubling each time running, up to a day;
//   - a person who asks for it is given one try within the wait, since a
//     person may know what changed; whatever asks without a person is refused,
//     with the reason and the time of the next try;
//   - status says that it did not finish, how often, and when it is tried
//     next;
//   - one that finishes clears it.
//
// A backup that fails with an error ended, and is not this: the process
// lived, and whatever tries it again has its own wait.
//
// The record describes this machine and one run of its software. It is kept
// in the data directory and carried in no backup (skipReason).

// WhoAsked is whether a person asked for a backup, or the Identity Agent or a
// front end began it by itself.
type WhoAsked int

const (
	// NobodyAsked is a backup begun by a timer, by a change, or by a front
	// end with no person pressing anything.
	NobodyAsked WhoAsked = iota
	// APersonAsked is a backup a person asked for.
	APersonAsked
)

// The kinds of backup the record tells apart. Each waits for itself: a copy
// to carry that did not finish does not hold back the copy kept here.
const (
	// KindCopyOnThisDevice is the copy kept on this device.
	KindCopyOnThisDevice = "copy_on_this_device"
	// KindCopyToCarry is the copy an owner's device carries away.
	KindCopyToCarry = "owners_copy"
	// KindToDestinations is a backup sent to the destinations.
	KindToDestinations = "to_destinations"
)

func kindOf(reason string) string {
	switch reason {
	case ReasonToCarry:
		return KindCopyToCarry
	case ReasonAskedFor:
		return KindCopyOnThisDevice
	}
	return KindToDestinations
}

// whatIsUnderWayFile is the record's name in the data directory.
const whatIsUnderWayFile = "backup_under_way.json"

// The wait after a backup that did not finish: the first, and the longest.
const (
	firstWaitAfterNotFinishing   = 10 * time.Minute
	longestWaitAfterNotFinishing = 24 * time.Hour
)

// DidNotFinish is a backup that began and never ended: an earlier run of
// the Identity Agent left it unfinished.
type DidNotFinish struct {
	Kind string `json:"kind"`
	// BeganAt is when the last one that did not finish began.
	BeganAt string `json:"began_at"`
	// Times is how many running did not finish.
	Times int `json:"times"`
	// NextTryAt is when one is next begun without a person asking.
	NextTryAt string `json:"next_try_at"`
	// APersonTried is that the one try a person has within the wait is used.
	APersonTried bool `json:"a_person_tried,omitempty"`
}

// TheOwnersCopy is what status says of the copy an owner's device carries
// away. "Handed over" is that every byte was written to whoever asked; only
// that device knows whether it kept them.
type TheOwnersCopy struct {
	LastHandedOverAt string `json:"last_handed_over_at,omitempty"`
	LastFailedAt     string `json:"last_failed_at,omitempty"`
	// LastFailure is why the last one that failed did, and LastFailureCode
	// its code where it has one. Both are empty once one is handed over.
	LastFailure     string `json:"last_failure,omitempty"`
	LastFailureCode string `json:"last_failure_code,omitempty"`
}

// NoRoomForACopy is what status says when the copy kept on this device could
// not be made again for want of room: the one before is still there.
type NoRoomForACopy struct {
	At          string `json:"at"`
	NeededBytes int64  `json:"needed_bytes"`
	FreeBytes   int64  `json:"free_bytes"`
}

type whatIsUnderWay struct {
	// UnderWay is, by kind, when the one being made now began.
	UnderWay     map[string]string        `json:"under_way,omitempty"`
	DidNotFinish map[string]*DidNotFinish `json:"did_not_finish,omitempty"`
	OwnersCopy   *TheOwnersCopy           `json:"owners_copy,omitempty"`
	NoRoom       *NoRoomForACopy          `json:"copy_on_device_has_no_room,omitempty"`
}

// underWay is the record and what this process itself has begun.
type underWay struct {
	mu sync.Mutex
	// here is what this process has under way, by kind. What the file says
	// is under way and this does not was begun by an earlier run.
	here map[string]int
	read bool
}

// ErrABackupDidNotFinish refuses a backup begun again too soon after one of
// its kind did not finish.
type ErrABackupDidNotFinish struct {
	Kind      string
	Times     int
	NextTryAt time.Time
}

func (e *ErrABackupDidNotFinish) Error() string {
	return fmt.Sprintf("the last time this backup was begun it did not finish "+
		"(%d time(s) running), so it is not begun again before %s",
		e.Times, e.NextTryAt.UTC().Format(time.RFC3339))
}

func (s *Service) underWayPath() string { return filepath.Join(s.DataDir, whatIsUnderWayFile) }

func (s *Service) loadUnderWayLocked() whatIsUnderWay {
	var w whatIsUnderWay
	if s.DataDir == "" {
		return whatIsUnderWay{UnderWay: map[string]string{}, DidNotFinish: map[string]*DidNotFinish{}}
	}
	if raw, err := os.ReadFile(s.underWayPath()); err == nil {
		// One that does not parse is started again: forgetting it costs one
		// try, and never holds a backup back.
		if json.Unmarshal(raw, &w) != nil {
			w = whatIsUnderWay{}
		}
	}
	if w.UnderWay == nil {
		w.UnderWay = map[string]string{}
	}
	if w.DidNotFinish == nil {
		w.DidNotFinish = map[string]*DidNotFinish{}
	}
	// An entry that says nothing, in a file somebody changed, is none.
	for kind, d := range w.DidNotFinish {
		if d == nil {
			delete(w.DidNotFinish, kind)
		}
	}
	if !s.underWay.read {
		// The first reading by this process: whatever the file says is under
		// way was begun by an earlier run.
		s.underWay.read = true
		s.underWay.here = map[string]int{}
		if s.countWhatDidNotFinishLocked(&w, time.Now()) {
			s.saveUnderWayLocked(w)
		}
	}
	return w
}

// countWhatDidNotFinishLocked turns each backup the record says is under way,
// and this process has not begun, into one that did not finish.
func (s *Service) countWhatDidNotFinishLocked(w *whatIsUnderWay, now time.Time) bool {
	changed := false
	for kind, began := range w.UnderWay {
		if s.underWay.here[kind] > 0 {
			continue
		}
		d := w.DidNotFinish[kind]
		if d == nil {
			d = &DidNotFinish{Kind: kind}
			w.DidNotFinish[kind] = d
		}
		d.Times++
		d.BeganAt = began
		d.APersonTried = false
		d.NextTryAt = now.Add(waitAfterNotFinishing(d.Times)).UTC().Format(time.RFC3339)
		delete(w.UnderWay, kind)
		changed = true
		log.Printf("[backup] a backup (%s) that began at %s never ended: it did not finish. "+
			"That is %d time(s) running; it is not begun again before %s unless a person asks",
			kind, began, d.Times, d.NextTryAt)
	}
	return changed
}

func waitAfterNotFinishing(times int) time.Duration {
	wait := firstWaitAfterNotFinishing
	for i := 1; i < times && wait < longestWaitAfterNotFinishing; i++ {
		wait *= 2
	}
	if wait > longestWaitAfterNotFinishing {
		wait = longestWaitAfterNotFinishing
	}
	return wait
}

func (s *Service) saveUnderWayLocked(w whatIsUnderWay) error {
	if s.DataDir == "" {
		return nil
	}
	raw, err := json.MarshalIndent(w, "", "  ")
	if err == nil {
		err = writeWhatIsUnderWay(s.underWayPath(), raw)
	}
	if err != nil {
		log.Printf("[backup] what is under way could not be recorded: %v", err)
	}
	return err
}

// writeWhatIsUnderWay writes the record; a test stands in for a volume that
// cannot take it.
var writeWhatIsUnderWay = func(path string, raw []byte) error {
	return atomicfile.Write(path, raw, 0o600)
}

// ErrItCouldNotBeRecordedThatABackupBegan is that a backup nobody asked for
// was not begun, since that it began could not be written to the disk.
var ErrItCouldNotBeRecordedThatABackupBegan = errors.New("that a backup began could not be recorded, so it is not begun")

// itDidNotReturn is given to what begins answers when the backup ended by a
// panic. The record that it began is left as it is.
var itDidNotReturn = errors.New("the backup did not return")

// nextTry is when a backup that did not finish is next begun by itself. A
// time that cannot be read, or one further ahead than the longest wait (the
// clock was put back since), is now.
func (d *DidNotFinish) nextTry(now time.Time) time.Time {
	at, err := time.Parse(time.RFC3339, d.NextTryAt)
	if err != nil || at.Sub(now) > longestWaitAfterNotFinishing {
		return now
	}
	return at
}

// begins records that a backup of this kind is begun, and answers what
// records that it ended: with nil when it finished, with why when it did not.
// It refuses one begun within the wait after one that did not finish
// (ErrABackupDidNotFinish), but for the one try a person has.
func (s *Service) begins(kind string, asked WhoAsked) (ended func(error), err error) {
	if s.DataDir == "" {
		return func(error) {}, nil
	}
	u := &s.underWay
	u.mu.Lock()
	defer u.mu.Unlock()
	w := s.loadUnderWayLocked()
	now := time.Now()
	if d := w.DidNotFinish[kind]; d != nil {
		if at := d.nextTry(now); now.Before(at) {
			if asked != APersonAsked || d.APersonTried {
				return nil, &ErrABackupDidNotFinish{Kind: kind, Times: d.Times, NextTryAt: at}
			}
			d.APersonTried = true
		}
	}
	if _, already := w.UnderWay[kind]; !already {
		w.UnderWay[kind] = now.UTC().Format(time.RFC3339)
	}
	// A person who asks is given the try; whatever asks by itself is not,
	// where nothing could be written to say it began.
	if serr := s.saveUnderWayLocked(w); serr != nil && asked != APersonAsked {
		return nil, fmt.Errorf("%w: %v", ErrItCouldNotBeRecordedThatABackupBegan, serr)
	}
	u.here[kind]++
	return func(err error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		if err == itDidNotReturn {
			// It is no longer being made here, and the record still says it
			// began: a start that finds it knows it never ended. One that
			// finishes later clears it.
			if u.here[kind]--; u.here[kind] <= 0 {
				delete(u.here, kind)
			}
			return
		}
		w := s.loadUnderWayLocked()
		if u.here[kind]--; u.here[kind] <= 0 {
			delete(u.here, kind)
			delete(w.UnderWay, kind)
		}
		if err == nil {
			delete(w.DidNotFinish, kind)
		}
		s.saveUnderWayLocked(w)
	}, nil
}

// WhatDidNotFinish lists the backups that did not finish and wait.
func (s *Service) WhatDidNotFinish() []DidNotFinish {
	u := &s.underWay
	u.mu.Lock()
	defer u.mu.Unlock()
	w := s.loadUnderWayLocked()
	out := []DidNotFinish{}
	for _, d := range w.DidNotFinish {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// changeWhatIsRecorded changes the facts kept beside what is under way.
func (s *Service) changeWhatIsRecorded(change func(*whatIsUnderWay)) {
	u := &s.underWay
	u.mu.Lock()
	defer u.mu.Unlock()
	w := s.loadUnderWayLocked()
	change(&w)
	s.saveUnderWayLocked(w)
}

// TheOwnersCopyWasHandedOver records that a copy for an owner's device was
// written whole to whoever asked.
func (s *Service) TheOwnersCopyWasHandedOver() {
	s.changeWhatIsRecorded(func(w *whatIsUnderWay) {
		w.OwnersCopy = &TheOwnersCopy{LastHandedOverAt: time.Now().UTC().Format(time.RFC3339)}
	})
}

// TheOwnersCopyFailed records why a copy for an owner's device was not made
// or not handed over whole.
func (s *Service) TheOwnersCopyFailed(why error) {
	s.changeWhatIsRecorded(func(w *whatIsUnderWay) {
		if w.OwnersCopy == nil {
			w.OwnersCopy = &TheOwnersCopy{}
		}
		w.OwnersCopy.LastFailedAt = time.Now().UTC().Format(time.RFC3339)
		w.OwnersCopy.LastFailure = why.Error()
		w.OwnersCopy.LastFailureCode = RefusalCode(why)
	})
}

// howBackupsStand reads the facts status gives from the record.
func (s *Service) howBackupsStand() whatIsUnderWay {
	u := &s.underWay
	u.mu.Lock()
	defer u.mu.Unlock()
	return s.loadUnderWayLocked()
}
