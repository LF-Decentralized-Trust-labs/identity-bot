package server

import (
	"sync"
	"testing"
)

// hookFor makes h f for the rest of t, puts back what it was when t ends, and
// answers what it was, for a test that puts it back sooner (h.set) or wraps
// it.
func hookFor[F any](t testing.TB, h *aHook[F], f F) F {
	t.Helper()
	was := h.set(f)
	t.Cleanup(func() { h.set(was) })
	return was
}

// A test may change a hook, and put it back, while work it began is still
// calling it: the work sees the one function or the other, never a torn one.
// The race detector fails this test on a hook kept as a plain variable.
func TestAHookChangesSafelyWhileItIsCalled(t *testing.T) {
	h := hookOf(func() bool { return false })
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
				h.get()()
			}
		}
	}()
	for i := 0; i < 200; i++ {
		t.Run("a test", func(t *testing.T) {
			hookFor(t, h, func() bool { return true })
		})
	}
	close(stop)
	wg.Wait()
	if h.get()() {
		t.Fatal("the hook was not put back when the test that changed it ended")
	}
}
