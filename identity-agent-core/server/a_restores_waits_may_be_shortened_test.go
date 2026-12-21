package server

import (
	"testing"
	"time"
)

// setFor makes w d for the rest of t, and puts it back when t ends.
func setFor(t testing.TB, w *aRestoreWait, d time.Duration) {
	t.Helper()
	was := w.set(d)
	t.Cleanup(func() { w.set(was) })
}
