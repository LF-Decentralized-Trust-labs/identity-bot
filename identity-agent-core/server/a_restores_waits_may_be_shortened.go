package server

import (
	"sync/atomic"
	"time"
)

// aRestoreWait is how long a step of a restore waits. A test shortens it so
// it need not wait, and puts it back when it ends, while a restore's
// background work may still be reading it: so it is read and set atomically,
// never as a plain variable.
type aRestoreWait struct{ d atomic.Int64 }

// waitOf is a restore wait of d.
func waitOf(d time.Duration) *aRestoreWait {
	w := &aRestoreWait{}
	w.d.Store(int64(d))
	return w
}

// get is the wait as it stands.
func (w *aRestoreWait) get() time.Duration { return time.Duration(w.d.Load()) }

// set makes the wait d and answers what it was.
func (w *aRestoreWait) set(d time.Duration) time.Duration {
	return time.Duration(w.d.Swap(int64(d)))
}
