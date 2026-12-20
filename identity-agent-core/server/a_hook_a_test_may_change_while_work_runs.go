package server

import "sync/atomic"

// aHook is a function background work calls where a test may step in: a
// clock, a question put to the machine, a point a test stops or watches at. A
// test changes it, and puts it back when it ends, while a restore or check it
// began may still be running and calling it: so it is read and set
// atomically, never as a plain variable.
type aHook[F any] struct{ f atomic.Pointer[F] }

// hookOf is a hook that calls f until a test changes it.
func hookOf[F any](f F) *aHook[F] {
	h := &aHook[F]{}
	h.f.Store(&f)
	return h
}

// get is the function as it stands.
func (h *aHook[F]) get() F { return *h.f.Load() }

// set makes the function f and answers what it was.
func (h *aHook[F]) set(f F) F { return *h.f.Swap(&f) }
