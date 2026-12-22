package server

import "sync/atomic"

// aSetting is something background work reads and a test may change: how long
// a step waits, how often a thing is tried, or a function a test steps in at
// (a clock, a question put to the machine, a point it stops or watches at).
// Nothing in a running core changes one.
//
// A test changes it, and puts it back when it ends, while work it began may
// still be running and reading it: so it is read and set atomically, never as
// a plain variable. A test changes one through setFor, which puts it back.
// TestNoTestAssignsWhatBackgroundWorkReads looks for plain variables that
// should be settings.
type aSetting[T any] struct{ v atomic.Pointer[T] }

// settingOf is a setting that is v until a test changes it.
func settingOf[T any](v T) *aSetting[T] {
	s := &aSetting[T]{}
	s.v.Store(&v)
	return s
}

// get is the setting as it stands.
func (s *aSetting[T]) get() T { return *s.v.Load() }

// set makes the setting v and answers what it was.
func (s *aSetting[T]) set(v T) T { return *s.v.Swap(&v) }
