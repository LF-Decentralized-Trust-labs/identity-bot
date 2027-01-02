package watcher

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"identity-agent-core/sqlitedb"
)

// An alert is held in memory from before its write until the store has it.
//
// The open duplicity alert is what holds an identifier at the checks after the
// one that found the fork. So a write the store refuses must not cost the
// alert: it is offered again before the next check of that identifier is
// answered, and about every minute besides, and until it is stored that
// identifier is refused. What is held here does not outlast the program.

// An alert the store refuses because it is busy or locked is offered again at
// once, for alertWriteBudget counted from the first refusal. That does not
// bound an attempt: the store's own busy timeout does. With a store that waits
// five seconds before refusing, a check whose alert cannot be written ends
// after about ten seconds, and never later than two busy timeouts and the
// budget.
const (
	alertWriteBudget   = 2 * time.Second
	alertWriteRetry    = 10 * time.Millisecond
	alertWriteMaxRetry = 100 * time.Millisecond
)

// maxOpenAlerts bounds the open alerts kept about one identity: that many
// proven forks, and that many answers of any one watcher that did not hold up.
// One open alert holds an identifier, and whoever can sign one second event can
// sign any number, so more of them say nothing more and would only fill the
// store. The first ones are the ones kept. What is past the bound is refused
// like any other fork, and is kept if it is met again once the owner has
// resolved one. A witness's finding is met again by itself: RecordProvenFork
// says that it was not kept (ErrForkNotKept), and its caller judges it again.
//
// An alert raised without proof (before alerts held any) does not count, so it
// cannot take the place of a proof. Recovery alerts are not bounded: each names
// a rotation that a key log kept here has to take up, and none may be missed.
const maxOpenAlerts = 8

// ErrForkNotKept is a proven fork about which no alert was kept, because as many
// as are kept about its identity are open. They hold the identity.
var ErrForkNotKept = errors.New("as many alerts as are kept about this identity are open already")

// errAlertChanged is an alert that was resolved, or given a proof, between
// being read and being given one. It is looked for again.
var errAlertChanged = errors.New("the alert changed while a proof was added to it")

// heldAlert is an alert not known to be stored yet.
type heldAlert struct {
	alert DuplicityAlert
	// stored is the row that stands for the alert once there is one, and wrote
	// whether it is this alert's own. Both are read and written under
	// Service.keeping.
	stored *DuplicityAlert
	wrote  bool
	// pastBound is set where stored is only the first of as many as are kept,
	// and nothing stored is about this alert's own fork.
	pastBound bool
	// kept, when set, reports the alert, once, when it is stored as a new one.
	kept func()
}

// keepAlert is the one way an alert is kept: a duplicity, whoever proved it (a
// check of a presented log, or a witness that handed over the second event), a
// recovery rotation a witness holds, and a watcher whose answer did not hold
// up. One caller at a time looks for the alert that already stands for it and
// writes one where there is none, so however many find the same thing at once,
// by whichever route, one alert is kept, and exactly one of them is told it is
// new. It returns what became of the alert: the one that stands, as stored,
// whether it is this one, and whether it only stands because the bound is full.
//
// On an error nothing was stored, and the alert is held until it is. retry is
// how long a busy store is tried again before that.
func (s *Service) keepAlert(ctx context.Context, alert DuplicityAlert, retry time.Duration, kept func()) (*heldAlert, error) {
	h := &heldAlert{alert: alert, kept: kept}
	s.hold(h)
	s.keeping.Lock()
	err := s.write(ctx, h, retry)
	s.keeping.Unlock()
	if err != nil {
		s.dropIfHeldTwice(h)
		return nil, err
	}
	s.report(h)
	return h, nil
}

// write stores h, or finds the alert that already stands for it, and lets go
// of it. The caller holds s.keeping.
//
// The write can lose to another writer of this one store. Every attempt first
// reads whether an alert already stands; a write that loses the race is found
// by the next attempt's read.
//
// The write is detached from the caller's request: a caller who gives up, or a
// client timeout, must not drop the alert. No deadline is put on an attempt
// either: the store's own busy timeout bounds it, and a shorter one here would
// abandon a write the store was about to take.
func (s *Service) write(ctx context.Context, h *heldAlert, retry time.Duration) error {
	if h.stored != nil {
		return nil // written meanwhile, by a check that found it held
	}
	ctx = context.WithoutCancel(ctx)
	var deadline time.Time
	for attempt := 1; ; attempt++ {
		err := s.storeAlert(ctx, h)
		if err == nil {
			s.letGo(h)
			return nil
		}
		if errors.Is(err, errAlertChanged) && attempt < 3 {
			continue
		}
		if retry <= 0 || !sqlitedb.IsBusy(err) {
			return err
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(retry)
		}
		wait := min(time.Duration(attempt)*alertWriteRetry, alertWriteMaxRetry, time.Until(deadline))
		if wait <= 0 {
			return err
		}
		time.Sleep(wait)
	}
}

// storeAlert is one attempt: it fills in the alert that already stands for h's,
// or h's own, written. An alert from before alerts held proof is given this
// one's, so the first proof there is of its fork is kept with it.
func (s *Service) storeAlert(ctx context.Context, h *heldAlert) error {
	alert := h.alert
	stored, err := s.Store.listDuplicityAlerts(alert.AID)
	if err != nil {
		return err
	}
	if found, pastBound := standsFor(alert, stored); found != nil {
		if isDuplicity(alert) && found.Evidence == "" && alert.Evidence != "" {
			if err := s.Store.giveAlertProof(found.ID, alert.Evidence); err != nil {
				return err
			}
			found.Evidence = alert.Evidence
		}
		h.stored, h.pastBound = found, pastBound
		return nil
	}
	id, err := s.insertDuplicityAlert(ctx, alert)
	if err != nil {
		return err
	}
	// The store may have answered with an alert another writer of the store
	// kept for this a moment ago. What is handed back is the row as stored, not
	// what this caller tried to write, and it is new only where it is this
	// caller's.
	if row, err := s.Store.getAlert(id); err == nil && row != nil {
		h.stored, h.wrote = row, row.Evidence == alert.Evidence
		return nil
	}
	alert.ID = id
	h.stored, h.wrote = &alert, true
	return nil
}

type duplicityAlertContextInserter interface {
	InsertDuplicityAlertContext(context.Context, DuplicityAlert) (int64, error)
}

func (s *Service) insertDuplicityAlert(ctx context.Context, alert DuplicityAlert) (int64, error) {
	if store, ok := s.Store.(duplicityAlertContextInserter); ok {
		return store.InsertDuplicityAlertContext(ctx, alert)
	}
	return s.Store.InsertDuplicityAlert(alert)
}

// standsFor is the alert among stored (newest first) that already stands for
// alert, or nil where alert has to be written.
//
// An open duplicity alert stands for its fork, whichever of its logs is
// presented, until it is resolved, one with proof before one without. Where
// alert names no rival, any one about the same presented log stands for it, so
// a retry that cannot name the rival again adds none. Where the identity has as
// many as are kept, the first stands for every further one, and pastBound says
// that is why. A recovery alert stands for its rotation for good, resolved or
// not: the person was told once, and is not told again.
func standsFor(alert DuplicityAlert, stored []DuplicityAlert) (found *DuplicityAlert, pastBound bool) {
	var bare, sameLog, first *DuplicityAlert
	open := 0
	_, rival, _ := forkedEvents(alert)
	namesNoRival := rival == "" && alert.TheirDigest == ""
	for i := range stored {
		a := &stored[i]
		switch {
		case alert.Kind == AlertKindRecovery:
			if a.Kind == AlertKindRecovery && a.SequenceNum == alert.SequenceNum &&
				a.OurDigest == alert.OurDigest && a.TheirDigest == alert.TheirDigest {
				return a, false
			}
		case a.Resolved:
		case alert.Kind == AlertKindWatcher:
			if a.Kind != AlertKindWatcher || a.SourceURL != alert.SourceURL {
				continue
			}
			if a.SequenceNum == alert.SequenceNum && a.TheirDigest == alert.TheirDigest {
				return a, false
			}
			first = a
			open++
		case isDuplicity(*a):
			if sameFork(alert, *a) {
				if a.Evidence != "" {
					return a, false
				}
				bare = a
			}
			if namesNoRival && sameLog == nil && a.SequenceNum == alert.SequenceNum && a.OurDigest == alert.OurDigest {
				sameLog = a
			}
			if a.Evidence != "" {
				first = a
				open++
			}
		}
	}
	switch {
	case bare != nil:
		return bare, false
	case sameLog != nil:
		return sameLog, false
	case open >= maxOpenAlerts:
		return first, true
	}
	return nil, false
}

// sameFork is whether two duplicity alerts are about one fork: the same two
// events at the same place, whichever each calls held. Where either names no
// events (it was raised before evidence did), it is the same two digests at the
// same place. store.ForkKeySQL is the same rule for the store's index.
func sameFork(a, b DuplicityAlert) bool {
	placeA, a1, a2 := forkedEvents(a)
	placeB, b1, b2 := forkedEvents(b)
	if a1 != "" && b1 != "" {
		return placeA == placeB && (a1 == b1 && a2 == b2 || a1 == b2 && a2 == b1)
	}
	return a.SequenceNum == b.SequenceNum && (a.OurDigest == b.OurDigest && a.TheirDigest == b.TheirDigest ||
		a.OurDigest == b.TheirDigest && a.TheirDigest == b.OurDigest)
}

// forkedEvents is the place an alert's evidence is about and the two events it
// holds there, by their identifiers, or no identifiers where it names none.
func forkedEvents(a DuplicityAlert) (place int, one, other string) {
	var ev Evidence
	if a.Evidence == "" || json.Unmarshal([]byte(a.Evidence), &ev) != nil {
		return 0, "", ""
	}
	ev = ev.withEvents()
	if len(ev.Events) != 2 || ev.Events[0].SAID == "" || ev.Events[1].SAID == "" {
		return 0, "", ""
	}
	return ev.SequenceNum, ev.Events[0].SAID, ev.Events[1].SAID
}

// contestedPlace is the place an alert's two events stand at, or, where it
// holds none, the one it was raised at.
func contestedPlace(a DuplicityAlert) int {
	if place, one, _ := forkedEvents(a); one != "" {
		return place
	}
	return a.SequenceNum
}

func (s *Service) hold(h *heldAlert) {
	s.unwrittenMu.Lock()
	defer s.unwrittenMu.Unlock()
	if s.unwritten == nil {
		s.unwritten = map[string][]*heldAlert{}
	}
	s.unwritten[h.alert.AID] = append(s.unwritten[h.alert.AID], h)
}

func (s *Service) letGo(h *heldAlert) {
	s.unwrittenMu.Lock()
	defer s.unwrittenMu.Unlock()
	s.remove(h)
}

// dropIfHeldTwice lets go of an alert whose write failed where the ones held
// before it already stand for it, by the rule for the ones stored, so a store
// that goes on refusing does not fill the memory instead.
func (s *Service) dropIfHeldTwice(h *heldAlert) {
	s.unwrittenMu.Lock()
	defer s.unwrittenMu.Unlock()
	var before []DuplicityAlert // newest first, as the store lists them
	for _, o := range s.unwritten[h.alert.AID] {
		if o == h {
			break
		}
		before = append([]DuplicityAlert{o.alert}, before...)
	}
	if found, _ := standsFor(h.alert, before); found != nil {
		s.remove(h)
	}
}

// remove takes h out of the alerts held. The caller holds s.unwrittenMu.
func (s *Service) remove(h *heldAlert) {
	var left []*heldAlert
	for _, o := range s.unwritten[h.alert.AID] {
		if o != h {
			left = append(left, o)
		}
	}
	if len(left) == 0 {
		delete(s.unwritten, h.alert.AID)
		return
	}
	s.unwritten[h.alert.AID] = left
}

func (s *Service) heldFor(aid string) []*heldAlert {
	s.unwrittenMu.Lock()
	defer s.unwrittenMu.Unlock()
	return append([]*heldAlert(nil), s.unwritten[aid]...)
}

// heldAlerts is every alert about aid that is not known to be stored yet.
func (s *Service) heldAlerts(aid string) []DuplicityAlert {
	var out []DuplicityAlert
	for _, h := range s.heldFor(aid) {
		out = append(out, h.alert)
	}
	return out
}

// heldDuplicity is the ones among heldAlerts that hold the identifier.
func (s *Service) heldDuplicity(aid string) []DuplicityAlert {
	var out []DuplicityAlert
	for _, a := range s.heldAlerts(aid) {
		if isDuplicity(a) {
			out = append(out, a)
		}
	}
	return out
}

// report tells of an alert stored as a new one, once.
func (s *Service) report(h *heldAlert) {
	s.unwrittenMu.Lock()
	kept := h.kept
	h.kept = nil
	s.unwrittenMu.Unlock()
	if h.wrote && kept != nil {
		kept()
	}
}

// writeHeldAlerts offers the store every alert held about aid, one attempt
// each, and returns a duplicity alert that is still not stored, or nil when
// none is.
func (s *Service) writeHeldAlerts(ctx context.Context, aid string) *DuplicityAlert {
	refused, _ := s.offerHeldAlerts(ctx, aid)
	if left := s.heldDuplicity(aid); refused && len(left) > 0 {
		return &left[0]
	}
	return nil
}

// offerHeldAlerts is one attempt for each alert held about aid. It stops at a
// store that is busy, which would keep each of the rest waiting as long.
func (s *Service) offerHeldAlerts(ctx context.Context, aid string) (refused, busy bool) {
	if len(s.heldFor(aid)) == 0 {
		return false, false
	}
	var written []*heldAlert
	s.keeping.Lock()
	for _, h := range s.heldFor(aid) {
		err := s.write(ctx, h, 0)
		if err == nil {
			written = append(written, h)
			continue
		}
		log.Printf("[watcher] an alert about %s still cannot be stored, and is held: %v", aid, err)
		refused = true
		if busy = sqlitedb.IsBusy(err); busy {
			break
		}
	}
	s.keeping.Unlock()
	for _, h := range written {
		s.report(h)
	}
	return refused, busy
}

// writeEveryHeldAlert offers the store the alerts held about every identity.
func (s *Service) writeEveryHeldAlert() {
	s.unwrittenMu.Lock()
	var aids []string
	for aid := range s.unwritten {
		aids = append(aids, aid)
	}
	s.unwrittenMu.Unlock()
	for _, aid := range aids {
		if _, busy := s.offerHeldAlerts(context.Background(), aid); busy {
			return
		}
	}
}
