package server

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// A COPY IS MADE WHEN WHAT IT MUST HOLD CHANGES.
//
// Some of what an Identity Agent holds comes back from nothing but a backup,
// and a copy made before it changed is behind
// (backup/a_copy_on_the_device_holds_what_the_device_holds.go). A person who
// founds an organisation, loses their device the same day, and restores from
// the copy made that morning is not the organisation's owner: the owner
// identity was made after that copy.
//
// So the Identity Agent does not wait to be asked. It compares the newest
// copy on this device with what a copy must hold now, and writes a new one
// when that copy is behind. It compares:
//
//   - after anything is written to its store, whichever part of it wrote:
//     a request, a message that came in, work in the background
//     (store.WhenSomethingIsWritten). No write has to remember to say so;
//   - after a request that was not a read and was not refused, for what is
//     kept in files and not in the store;
//   - once when its work starts, so a device that stopped between a change
//     and its copy writes the copy when it starts again;
//   - and at a slow, steady interval while it runs, which catches what none
//     of the above did.
//
// A copy a day old is written again at the same comparison, though nothing in
// the marker changed: nobody sits at an organisation's machine to ask for one,
// and what the marker does not see would otherwise be as old as its last
// change.
//
// It is the Identity Agent that does this,
// and not each front end at each of its screens, because the change is made
// here and a front end that forgot one would leave a copy that looks current.
//
// The comparison is a digest read, so it is asked freely. It waits for a
// moment with nothing further first: a founding is several requests, and one
// copy after the last of them holds what all of them made. The wait is
// bounded: however much arrives, the comparison is made no later than
// copyIsCheckedNoLaterThan after the first thing that asked for it, so a busy
// Identity Agent, or a party that keeps sending, does not put it off.
//
// The copy is written to this device only, as the export route writes one,
// and goes to no destination. Whether it leaves the device is the person's
// act, or the schedule's.

// copyIsCheckedAfter is how long after the last thing that may have changed
// something the copy on this device is compared.
var copyIsCheckedAfter = settingOf(2 * time.Second)

// copyIsCheckedNoLaterThan is the longest the comparison waits after the
// first thing that asked for it, whatever arrives in the meantime.
var copyIsCheckedNoLaterThan = settingOf(10 * time.Second)

// copyIsCheckedEvery is how often the copy is compared while the Identity
// Agent runs, with nothing asking.
var copyIsCheckedEvery = settingOf(time.Minute)

// copyIsTriedAgainAfter is how long after a copy that could not be written
// the next is tried, so a device that cannot write one does not try at every
// request.
var copyIsTriedAgainAfter = settingOf(10 * time.Minute)

// copyIsComparedAgainAfter is how long after a comparison that could not be
// made, or was made while a founding was under way, the next is made.
var copyIsComparedAgainAfter = 30 * time.Second

// theCopyKeeper is what keeps the copy on this device from falling behind.
type theCopyKeeper struct {
	mu sync.Mutex
	// keeping is true from when the work that needs the identity's key
	// starts until a lock or a stop ends it.
	keeping bool
	soon    *time.Timer
	// due is when soon fires; firstAsked is when the comparison soon stands
	// for was first asked for, zero when none is waiting.
	due        time.Time
	firstAsked time.Time
	// notBefore is set after a copy that could not be written.
	notBefore time.Time
	// steady ends the comparison made at an interval.
	steady chan struct{}
}

// keepTheCopyOnThisDeviceCurrent begins the keeping, and compares once: a
// core stopped before a copy was written finds it owed when it starts again.
func (s *CoreServer) keepTheCopyOnThisDeviceCurrent() {
	k := &s.copyKeeper
	k.mu.Lock()
	if k.keeping {
		k.mu.Unlock()
		return
	}
	k.keeping = true
	// A start is a new try, whatever went wrong before the lock or the stop.
	k.notBefore = time.Time{}
	steady := make(chan struct{})
	k.steady = steady
	k.mu.Unlock()

	if told, ok := s.DataStore.(interface{ WhenSomethingIsWritten(func()) }); ok {
		told.WhenSomethingIsWritten(s.compareTheCopyOnThisDeviceSoon)
	}
	s.inBackground(func(ctx context.Context) {
		every := time.NewTicker(copyIsCheckedEvery.get())
		defer every.Stop()
		for {
			select {
			case <-every.C:
				s.compareTheCopyOnThisDeviceSoon()
			case <-steady:
				return
			case <-ctx.Done():
				return
			}
		}
	})
	s.compareTheCopyOnThisDeviceSoon()
}

// stopKeepingTheCopyOnThisDevice ends the keeping: nothing is compared, and
// no copy is begun, until it is begun again. A copy being written is the
// seed work's to wait for.
func (s *CoreServer) stopKeepingTheCopyOnThisDevice() {
	k := &s.copyKeeper
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keeping = false
	if k.soon != nil {
		k.soon.Stop()
		k.soon = nil
	}
	k.firstAsked = time.Time{}
	if k.steady != nil {
		close(k.steady)
		k.steady = nil
	}
}

// compareTheCopyOnThisDeviceSoon compares after copyIsCheckedAfter with
// nothing further asking, and no later than copyIsCheckedNoLaterThan after
// the first that asked. It only sets a timer, so it may be called from
// inside a write to the store.
func (s *CoreServer) compareTheCopyOnThisDeviceSoon() {
	s.compareTheCopyOnThisDeviceAfter(copyIsCheckedAfter.get(), true)
}

// compareTheCopyOnThisDeviceAfter sets the comparison for wait from now.
// Where something happened, a comparison already waiting is put off to then,
// within its bound, so that what happens together is compared once. Where
// nothing did (a try again), a waiting comparison is only ever brought
// forward.
func (s *CoreServer) compareTheCopyOnThisDeviceAfter(wait time.Duration, somethingHappened bool) {
	k := &s.copyKeeper
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.keeping {
		return
	}
	now := time.Now()
	at := now.Add(wait)
	if k.soon != nil {
		if somethingHappened {
			// Put off, and no further than the bound from the first asking.
			if latest := k.firstAsked.Add(copyIsCheckedNoLaterThan.get()); at.After(latest) {
				at = latest
			}
		} else if !at.Before(k.due) {
			return // one is already waiting, and sooner
		}
		k.soon.Stop()
	} else {
		k.firstAsked = now
	}
	// After a copy that could not be written, nothing is compared before the
	// next try is due, whatever asks.
	if at.Before(k.notBefore) {
		at = k.notBefore
	}
	k.due = at
	var mine *time.Timer
	mine = time.AfterFunc(time.Until(at), func() {
		k.mu.Lock()
		if k.soon != mine {
			// Another was set in its place, and is the one that compares.
			k.mu.Unlock()
			return
		}
		keeping := k.keeping
		wait := time.Until(k.notBefore)
		k.soon = nil
		k.firstAsked = time.Time{}
		k.mu.Unlock()
		if !keeping {
			return
		}
		if wait > 0 {
			// A copy could not be written since this was set: nothing is
			// compared before the next try is due.
			s.compareTheCopyOnThisDeviceAfter(wait, false)
			return
		}
		// With the work that needs the identity's key, so a lock waits for it
		// and nothing is read from a locked identity.
		s.runSeedWork(func(_ context.Context, stop <-chan struct{}) { s.writeACopyIfTheOneHereIsBehind(stop) })
	})
	k.soon = mine
}

// errTheIdentityWasLocked is why a copy was not begun: the work that needs
// the identity's key was told to end before the seed was read.
var errTheIdentityWasLocked = errors.New("the identity was locked before the copy was begun")

// writeACopyIfTheOneHereIsBehind writes a copy on this device when the
// newest is behind what a copy must hold or a day old, or there is none and
// there is something only a copy brings back. stop is the seed work's: once it closes
// no seed is read and no copy is begun. A copy already being written when it
// closes is finished, as a scheduled backup already running is.
func (s *CoreServer) writeACopyIfTheOneHereIsBehind(stop <-chan struct{}) {
	if hasStopped(stop) || s.theNextTryIsNotDue() {
		return
	}
	svc := s.backupService()
	if svc.BeingFounded() {
		// Nothing is written while a founding is under way, and its end may
		// write nothing more: look again. An Identity Agent with no identity
		// yet has nothing to look at; its founding writes to the store.
		if id, err := s.DataStore.GetIdentity(); err == nil && id != nil {
			s.compareTheCopyOnThisDeviceAfter(copyIsComparedAgainAfter, false)
		}
		return
	}
	name := "changed-" + time.Now().UTC().Format("20060102-150405") + ".iab"
	wrote, err := svc.WriteACopyIfTheOneHereIsBehind(name, s.theSeedForACopyUntil(stop))
	var didNotFinish *backup.ErrABackupDidNotFinish
	switch {
	case err == nil:
		if wrote {
			log.Printf("[backup] the copy on this device was behind or a day old, so a new one was written")
		}
	case errors.Is(err, errTheIdentityWasLocked):
		// The next start compares again.
	case errors.Is(err, errTheNextTryIsNotDue):
		// A copy failed while this one waited its turn. The timer set then
		// tries when the wait is over.
	case errors.Is(err, backup.ErrTheCopyCouldNotBeCompared), errors.Is(err, backup.ErrBeingFounded):
		// Nothing was tried, so nothing failed: look again soon.
		log.Printf("[backup] the copy on this device could not be compared with what it must hold: %v", err)
		s.compareTheCopyOnThisDeviceAfter(copyIsComparedAgainAfter, false)
	case errors.As(err, &didNotFinish):
		// The last copy began and did not finish
		// (backup/a_backup_that_did_not_finish_waits.go). The next is
		// tried when that wait is over, and not at every comparison.
		k := &s.copyKeeper
		k.mu.Lock()
		k.notBefore = didNotFinish.NextTryAt
		k.mu.Unlock()
		log.Printf("[backup] a new copy is owed on this device and is not begun yet: %v", err)
		s.compareTheCopyOnThisDeviceAfter(time.Until(didNotFinish.NextTryAt), false)
	default:
		k := &s.copyKeeper
		k.mu.Lock()
		k.notBefore = time.Now().Add(copyIsTriedAgainAfter.get())
		k.mu.Unlock()
		// Status goes on saying the copy is behind, which is what a front end
		// shows; the reason is here. It is tried again without anybody asking.
		log.Printf("[backup] a new copy is owed on this device and could not be written: %v", err)
		s.compareTheCopyOnThisDeviceAfter(copyIsTriedAgainAfter.get(), false)
	}
}

// errTheNextTryIsNotDue is why a copy was not begun: one could not be
// written a moment ago, and the wait before the next try is not over.
var errTheNextTryIsNotDue = errors.New("a copy could not be written, and the next try is not due yet")

// theNextTryIsNotDue is that a copy could not be written and the wait before
// the next try is not over. Asked where a copy is about to be begun, so that
// comparisons that were waiting their turn behind the copy that failed do
// not each try it again at once.
func (s *CoreServer) theNextTryIsNotDue() bool {
	k := &s.copyKeeper
	k.mu.Lock()
	defer k.mu.Unlock()
	return time.Now().Before(k.notBefore)
}

func hasStopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// theSeedForACopyUntil gives the seed a copy is sealed with, for as long as
// the work that needs the identity's key has not been told to end. It is
// asked once nothing else is writing a copy, which may be some time after
// the comparison began, so the identity may have been locked in between.
func (s *CoreServer) theSeedForACopyUntil(stop <-chan struct{}) func() (string, error) {
	return func() (string, error) {
		if hasStopped(stop) {
			return "", errTheIdentityWasLocked
		}
		if s.theNextTryIsNotDue() {
			return "", errTheNextTryIsNotDue
		}
		seed, err := secureenclave.LoadRootSeed(s.DataDir)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(seed), nil
	}
}

// compareTheCopyAfterAChange is the middleware that asks for the comparison
// after a request that is not a read and was not refused. What is kept in
// the store asks for itself when it is written; this is for what is kept in
// files. Which requests change what a copy must hold is not listed: the
// comparison is cheap, and a list would be one more thing a new route could
// be left out of. A request that was refused changed nothing, so it asks for
// nothing. A request anybody may make and that is served asks like any
// other: it can cause a comparison, never a copy, and can put one off no
// further than the bound.
func (s *CoreServer) compareTheCopyAfterAChange(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		if status := ww.Status(); status == 0 || status < 400 {
			s.compareTheCopyOnThisDeviceSoon()
		}
	})
}
