package server

import (
	"errors"
	"testing"
	"time"

	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// aReadTooFewAnswer is what reading the witnesses of an identity gives where
// none of them can be reached.
func aReadTooFewAnswer(t *testing.T) error {
	t.Helper()
	p := aPersonBackedUpAtTheirFounding(t)
	away := unreachable(t)
	pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: away, p.witnesses[1]: away, p.witnesses[2]: away})
	events, _ := p.DataStore.GetEvents(p.aid)
	_, err := p.witnessedBeyondForAdmission(p.aid, events)
	if err == nil {
		t.Fatal("a read no witness answered did not fail")
	}
	return err
}

// movedByHand is the witnessing clock, moved by hand from the time it is made.
func movedByHand(t *testing.T) (start time.Time, to func(time.Duration)) {
	t.Helper()
	start = time.Now()
	now := settingOf(start)
	setFor(t, witnessClock, now.get)
	return start, func(d time.Duration) { now.set(start.Add(d)) }
}

// A laptop goes on being admitted while the witnesses cannot be read for a
// minute, and until the last good check is levelStandsFor old at the longest.
// Once they answer, the check is made again.
func TestAMachineIsAdmittedOnTheLastCheckWhileTheWitnessesCannotBeRead(t *testing.T) {
	tooFew := aReadTooFewAnswer(t)
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	away := false
	s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		if away {
			return nil, tooFew
		}
		return w.s.DataStore.GetEvents(aid)
	})
	_, to := movedByHand(t)
	if err := w.askedOf(t, s); err != nil {
		t.Fatal(err)
	}
	away = true
	to(levelRecheckAfter.get() + time.Second)
	s.tick()
	if err := w.askedOf(t, s); err != nil {
		t.Fatalf("one read the witnesses did not answer stopped a machine: %v", err)
	}
	to(levelStandsFor.get() - time.Second)
	if err := w.askedOf(t, s); err != nil {
		t.Fatalf("a check that still stands does not admit a machine: %v", err)
	}
	to(levelStandsFor.get())
	if err := w.askedOf(t, s); err == nil {
		t.Fatal("a machine is admitted on a check levelStandsFor old")
	}
	away = false
	to(levelStandsFor.get() + time.Minute + time.Second)
	if err := w.askedOf(t, s); err != nil {
		t.Fatalf("the machine is not admitted once the witnesses answer again: %v", err)
	}
}

// Somebody who keeps the witnesses from answering, at whatever moment, does not
// keep a removed machine admitted for longer than a check stands: not with ticks
// close together, not with a request every few seconds, and not after a start.
func TestKeepingTheWitnessesFromAnsweringKeepsNoRemovedMachineLonger(t *testing.T) {
	tooFew := aReadTooFewAnswer(t)
	for _, blockedFrom := range []time.Duration{0, time.Second, 4 * time.Minute, 5*time.Minute + 20*time.Second, 9 * time.Minute} {
		t.Run(blockedFrom.String(), func(t *testing.T) {
			w := newControllerWorld(t)
			aid := w.s.thisIdentityAgentsIdentifier()
			earlier := anEarlierCopy(t, w)
			before, _ := w.s.DataStore.GetEvents(aid)
			start, to := movedByHand(t)
			var lastGood time.Time
			s := startedOn(t, w, earlier, func() ([]store.EventRecord, error) {
				if at := witnessNow().Sub(start); at >= blockedFrom {
					return nil, tooFew
				}
				lastGood = witnessNow()
				return before, nil
			})
			// The witnesses hold the removal from the moment they are blocked, so
			// no read learns of it.
			for at := time.Duration(0); at < 25*time.Minute; at += 10 * time.Second {
				to(at)
				s.tick()
				admitted := w.askedOf(t, s) == nil
				if admitted && (lastGood.IsZero() || witnessNow().Sub(lastGood) >= 10*time.Minute) {
					t.Fatalf("admitted at %v, the last read answered at %v", at, lastGood.Sub(start))
				}
			}
			// And one started now has no check to stand on.
			to(0)
			again := startedOn(t, w, earlier, func() ([]store.EventRecord, error) { return nil, tooFew })
			if err := w.askedOf(t, again); err == nil {
				t.Fatal("a machine is admitted after a start without the witnesses being read")
			}
		})
	}
}

// The witnesses are asked again after 30 seconds, and then after twice that
// each time too few answer, up to five minutes; once a read is answered, the
// pause is short again. Requests and ticks close together ask no sooner.
func TestThePauseBetweenReadsTooFewAnswerGrows(t *testing.T) {
	tooFew := aReadTooFewAnswer(t)
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	start, to := movedByHand(t)
	var asked []time.Duration
	answers := func(time.Duration) bool { return false }
	s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		at := witnessNow().Sub(start)
		asked = append(asked, at)
		if answers(at) {
			return w.s.DataStore.GetEvents(aid)
		}
		return nil, tooFew
	})
	gaps := func(from, until time.Duration) []time.Duration {
		asked = nil
		for at := from; at < until; at += time.Second {
			to(at)
			_ = s.theLogKeptHereIsLevel()
		}
		var out []time.Duration
		for i := 1; i < len(asked); i++ {
			out = append(out, asked[i]-asked[i-1])
		}
		return out
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	got := gaps(0, 18*time.Minute)
	if len(got) != len(want) {
		t.Fatalf("asked %v apart, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("asked %v apart, want %v", got, want)
		}
	}
	// One read answered, and the next that is not is tried again after 30 seconds.
	answers = func(at time.Duration) bool { return at < 30*time.Minute }
	if got = gaps(23*time.Minute, 31*time.Minute); len(got) != 0 {
		t.Fatalf("asked again %v after a read that was answered", got)
	}
	if got = gaps(40*time.Minute, 40*time.Minute+45*time.Second); len(got) != 1 || got[0] != 30*time.Second {
		t.Fatalf("after a read that was answered, asked %v apart, want 30s", got)
	}

	// Ticks at the usual interval each ask, a little early or late.
	asked = nil
	answers = func(time.Duration) bool { return true }
	to(60 * time.Minute)
	if err := s.theLogKeptHereIsLevel(); err != nil {
		t.Fatal(err)
	}
	answers = func(time.Duration) bool { return false }
	asked = nil
	for _, at := range []time.Duration{5*time.Minute + time.Second, 9*time.Minute + 59*time.Second} {
		to(60*time.Minute + at)
		s.keepTheLogLevel()
		s.keepTheLogLevel()
	}
	if len(asked) != 2 {
		t.Fatalf("two ticks while a check stands asked %d times, want once each", len(asked))
	}
}

// What a witness does say stops every machine at once, however few answer: that
// it holds more than the log kept here, or another event at a place of it.
func TestWhatOneWitnessShowsEndsTheLastCheckAtOnce(t *testing.T) {
	for name, c := range map[string]struct {
		// says has the first witness hold something, the other two being out of
		// reach.
		says   func(t *testing.T, p *aBackedUpPerson, way *aWayTo)
		stands bool
	}{
		"nothing answers": {func(t *testing.T, p *aBackedUpPerson, way *aWayTo) {
			pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: unreachable(t), p.witnesses[1]: unreachable(t), p.witnesses[2]: unreachable(t)})
		}, true},
		"one holds the log kept here": {func(*testing.T, *aBackedUpPerson, *aWayTo) {}, true},
		"one holds the log kept here and does not confirm it": {func(_ *testing.T, _ *aBackedUpPerson, way *aWayTo) {
			way.noTip.Store(true)
		}, true},
		"one holds a removal": {func(t *testing.T, p *aBackedUpPerson, way *aWayTo) {
			p.takesMore(t)
		}, false},
		"one holds a removal and does not confirm it": {func(t *testing.T, p *aBackedUpPerson, way *aWayTo) {
			p.takesMore(t)
			way.noTip.Store(true)
		}, false},
		"one holds a removal and its log does not come": {func(t *testing.T, p *aBackedUpPerson, way *aWayTo) {
			p.takesMore(t)
			way.noLog.Store(true)
		}, false},
		"one holds a rotation": {func(t *testing.T, p *aBackedUpPerson, way *aWayTo) {
			before, _ := p.DataStore.GetEvents(p.aid)
			rotatesAndBobTakesIt(t, p.CoreServer, p.witnesses[0])
			p.reads(before)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := aPersonBackedUpAtTheirFounding(t)
			takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
			way := aWayToThe(t, p.witnesses[0])
			_, to := movedByHand(t)
			pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: frontOf(t, p.witnesses[1]).url,
				p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
			if err := p.theLogKeptHereIsLevel(); err != nil {
				t.Fatal(err)
			}
			pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: unreachable(t), p.witnesses[2]: unreachable(t)})
			c.says(t, p, way)
			to(levelRecheckAfter.get() + time.Second)
			p.keepTheLogLevel()
			if err := p.theLogKeptHereIsLevel(); (err == nil) != c.stands {
				t.Fatalf("the last check stands: %v, want %v (%v)", err == nil, c.stands, err)
			}
		})
	}
}

// takesMore has the first witness take an event p's log, as p goes on reading
// it, does not hold.
func (p *aBackedUpPerson) takesMore(t *testing.T) {
	t.Helper()
	before, _ := p.DataStore.GetEvents(p.aid)
	raw, sig := interacts(t, p.CoreServer, "a removal")
	if err := p.witnesses[0].takes(t, p.aid, raw, sig); err != nil {
		t.Fatal(err)
	}
	p.reads(before)
}

// reads has p compare what its witnesses hold with kept, as a copy of the data
// that holds no more than that does.
func (p *aBackedUpPerson) reads(kept []store.EventRecord) {
	p.witnessedBeyondFor = func(aid string, _ []store.EventRecord) ([]map[string]interface{}, error) {
		return p.witnessedBeyondForAdmission(aid, kept)
	}
}

// Every other failure ends the last check at once, and is asked about again
// after 30 seconds however often it comes.
func TestAFailureThatIsNotTooFewAnswersEndsTheLastCheckAtOnce(t *testing.T) {
	for name, why := range map[string]error{
		"a conflict":                         &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{Why: "two events at one place"}},
		"too few hold an event one showed":   &recovery.ErrWaitingForWitnesses{},
		"a key log here that cannot be read": errors.New("the key log kept here could not be read"),
	} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			aid := w.s.thisIdentityAgentsIdentifier()
			var fails error
			asked := 0
			s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
				asked++
				if fails != nil {
					return nil, fails
				}
				return w.s.DataStore.GetEvents(aid)
			})
			_, to := movedByHand(t)
			if err := w.askedOf(t, s); err != nil {
				t.Fatal(err)
			}
			fails = why
			to(levelRecheckAfter.get() + time.Second)
			s.tick()
			for i := 1; i <= 4; i++ {
				if err := w.askedOf(t, s); err == nil {
					t.Fatal("a machine is admitted after it")
				}
				if asked != i+1 {
					t.Fatalf("asked %d times, want %d", asked, i+1)
				}
				to(levelRecheckAfter.get() + time.Second + time.Duration(i)*30*time.Second)
			}
		})
	}
}
