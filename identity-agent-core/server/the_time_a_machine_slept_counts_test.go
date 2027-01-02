package server

import (
	"testing"
	"time"
	"unsafe"

	"identity-agent-core/store"
)

// wallMoved is at with its wall clock moved by whole seconds and its reading of
// the running clock left as it is, as a time read after the machine slept or
// its clock was set. Package time offers no way to make one, so the seconds are
// changed where a time.Time that carries both readings keeps them; that it did
// just this is checked, so another layout fails here and nowhere else.
func wallMoved(t *testing.T, at time.Time, by time.Duration) time.Time {
	t.Helper()
	moved := at
	*(*uint64)(unsafe.Pointer(&moved)) += uint64(int64(by/time.Second)) << 30
	if ran, wall := moved.Sub(at), moved.Round(0).Sub(at.Round(0)); ran != 0 || wall != by {
		t.Fatalf("the running clock moved %v and the wall clock %v, want 0 and %v", ran, wall, by)
	}
	return moved
}

// bothClocks is the witnessing clock, its running clock and its wall clock each
// set by hand from the time it is made.
func bothClocks(t *testing.T) (set func(ran, wall time.Duration)) {
	t.Helper()
	start := time.Now()
	now := settingOf(start)
	setFor(t, witnessClock, now.get)
	return func(ran, wall time.Duration) { now.set(wallMoved(t, start.Add(ran), wall-ran)) }
}

// A check stands only while both clocks say it is young enough.
func TestACheckStandsByBothClocks(t *testing.T) {
	at := time.Now()
	for _, c := range []struct {
		ran, wall time.Duration
		want      bool
	}{
		{0, 0, true},
		{9 * time.Minute, 9 * time.Minute, true},
		{10 * time.Minute, 10 * time.Minute, false},
		{time.Minute, 8 * time.Hour, false},    // it slept
		{time.Minute, 10 * time.Minute, false}, // and just long enough
		{time.Minute, -time.Hour, false},       // the wall clock was set back
		{11 * time.Minute, time.Minute, false}, // and not far enough to hide it
		{2 * time.Minute, 5 * time.Minute, true},
	} {
		if got := stands(at, wallMoved(t, at.Add(c.ran), c.wall-c.ran), 10*time.Minute); got != c.want {
			t.Errorf("after %v by the running clock and %v by the wall clock it stands: %v, want %v", c.ran, c.wall, got, c.want)
		}
	}
	if stands(time.Time{}, at, 10*time.Minute) {
		t.Error("a check never made stands")
	}
}

// A machine is not admitted on a check made before the Identity Agent's machine
// slept for eight hours: the witnesses are read first, and where they cannot be,
// it is refused, whether a request or a tick comes first.
func TestTheTimeAMachineSleptCounts(t *testing.T) {
	tooFew := aReadTooFewAnswer(t)
	for name, tickFirst := range map[string]bool{"a request first": false, "a tick first": true} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			aid := w.s.thisIdentityAgentsIdentifier()
			away := false
			s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
				if away {
					return nil, tooFew
				}
				return w.s.DataStore.GetEvents(aid)
			})
			set := bothClocks(t)
			if err := w.askedOf(t, s); err != nil {
				t.Fatal(err)
			}
			away = true
			set(time.Minute, 8*time.Hour)
			if tickFirst {
				s.tick()
			}
			if err := w.askedOf(t, s); err == nil {
				t.Fatal("a machine is admitted on a check made eight hours ago")
			}
			// Asleep again, the pause runs too: the next request reads at once.
			away = false
			set(time.Minute+time.Second, 9*time.Hour)
			if err := w.askedOf(t, s); err != nil {
				t.Fatalf("the machine is not admitted once the witnesses answer: %v", err)
			}
		})
	}
}

// A wall clock set forward or back causes at most one more read, however many
// requests and ticks follow it, and no machine is refused while the witnesses
// answer. After a read that failed it is the same, and the pause holds again.
func TestAWallClockThatIsSetCausesAtMostOneMoreRead(t *testing.T) {
	tooFew := aReadTooFewAnswer(t)
	for name, by := range map[string]time.Duration{
		"forward eight hours": 8 * time.Hour, "back a minute": -time.Minute, "back eight hours": -8 * time.Hour,
		"back ten years": -10 * 365 * 24 * time.Hour,
	} {
		for _, answers := range []bool{true, false} {
			t.Run(name+map[bool]string{true: ", they answer", false: ", they do not"}[answers], func(t *testing.T) {
				w := newControllerWorld(t)
				aid := w.s.thisIdentityAgentsIdentifier()
				asked := 0
				s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
					asked++
					if !answers {
						return nil, tooFew
					}
					return w.s.DataStore.GetEvents(aid)
				})
				set := bothClocks(t)
				// Set once, and then put right again. Set forward by less than what
				// is left of a check or a pause, it ends neither.
				want := 0
				for i, wall := range []time.Duration{0, by, 0} {
					if i < 2 || by != -time.Minute || !answers {
						want++
					}
					for j := range 5 {
						ran := time.Duration(i*5+j) * time.Second
						set(ran, ran+wall)
						if j == 2 {
							s.tick()
						}
						if err := w.askedOf(t, s); (err == nil) != answers {
							t.Fatalf("admitted: %v, want %v (%v)", err == nil, answers, err)
						}
						if asked != want {
							t.Fatalf("the clock set %d times, the witnesses were read %d times, want %d", i, asked, want)
						}
					}
				}
			})
		}
	}
}
