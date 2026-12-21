package server

import (
	"sync"
	"testing"
	"time"
)

// A server's witnessing pass runs in the background and reads the witnessing
// clock, while a test moves that clock and puts it back when it ends: the pass
// sees the one clock or the other, and the clock is put back. The race
// detector fails this test on a clock kept as a plain variable.
func TestTheWitnessingClockIsMovedSafelyWhileAPassReadsIt(t *testing.T) {
	o := aFoundedOrganisation(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				o.m.checkTheMachineIsListedIfDue()
			}
		}
	}()
	for i := 0; i < 50; i++ {
		t.Run("a test", func(t *testing.T) { useClock(t) })
	}
	close(stop)
	wg.Wait()

	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	t.Run("a moved clock", func(t *testing.T) {
		hookFor(t, witnessClock, func() time.Time { return at })
		if got := witnessNow(); !got.Equal(at) {
			t.Fatalf("witnessNow is %v, want the test's %v", got, at)
		}
	})
	if witnessNow().Equal(at) {
		t.Fatal("witnessNow kept the test's clock after the test ended")
	}
}
