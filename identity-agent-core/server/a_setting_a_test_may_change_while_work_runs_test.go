package server

import (
	"sync"
	"testing"
	"time"

	"identity-agent-core/recovery"
)

// whileItRuns calls work over and over in the background, as a server's own
// background work does, while tests runs. The race detector fails the test if
// the two meet on a plain variable.
func whileItRuns(work, tests func()) {
	stop, reading := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		work()
		close(reading)
		for {
			select {
			case <-stop:
				return
			default:
				work()
			}
		}
	}()
	<-reading
	tests()
	close(stop)
	wg.Wait()
}

// A test may change a setting, and put it back, while work it began is still
// reading it: the work sees the one value or the other, never a torn one, and
// the setting is put back when the test ends.
func TestASettingChangesSafelyWhileItIsRead(t *testing.T) {
	step := settingOf(func() bool { return false })
	wait := settingOf(time.Minute)
	whileItRuns(func() { step.get()(); _ = wait.get() }, func() {
		for i := 0; i < 200; i++ {
			t.Run("a test", func(t *testing.T) {
				setFor(t, step, func() bool { return true })
				if was := setFor(t, wait, time.Millisecond); was != time.Minute {
					t.Fatalf("setFor answered that the wait was %v", was)
				}
			})
		}
	})
	if step.get()() || wait.get() != time.Minute {
		t.Fatal("a setting was not put back when the test that changed it ended")
	}

	// ceremonyNow reads the setting a test moves the clock by.
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	t.Run("a moved clock", func(t *testing.T) {
		setFor(t, ceremonyClock, func() time.Time { return at })
		if got := ceremonyNow(); !got.Equal(at) {
			t.Fatalf("ceremonyNow is %v, want the test's %v", got, at)
		}
	})
	if ceremonyNow().Equal(at) {
		t.Fatal("ceremonyNow kept the test's clock after the test ended")
	}
}

// The witnessing work of a running server reads how long to wait before a
// finding is judged again, and how a moved-on root's witnesses are tried,
// while a test changes them.
func TestTheWitnessingBackoffChangesSafelyWhileAPassReadsIt(t *testing.T) {
	o := aFoundedOrganisation(t)
	whileItRuns(func() {
		o.m.judged(otherwiseFinding{aid: "EALog", witness: "BAWitness"}, false, 0)
		o.m.endOrDelayMovedOn(recovery.RootAIDMapEntry{OldRootAID: "EAnOldRoot"}, false)
	}, func() {
		for i := 0; i < 50; i++ {
			t.Run("a test", func(t *testing.T) {
				setFor(t, judgeAgainAfter, 0)
				setFor(t, movedOnBackoff, 0)
				setFor(t, movedOnLongestBackoff, 0)
				setFor(t, movedOnGiveUpAfter, 3)
			})
		}
	})
	if judgeAgainAfter.get() != 10*time.Minute || movedOnBackoff.get() != 30*time.Second ||
		movedOnLongestBackoff.get() != time.Hour || movedOnGiveUpAfter.get() != 12 {
		t.Fatalf("the backoff was not put back: %v, %v, %v, %d", judgeAgainAfter.get(),
			movedOnBackoff.get(), movedOnLongestBackoff.get(), movedOnGiveUpAfter.get())
	}
}
