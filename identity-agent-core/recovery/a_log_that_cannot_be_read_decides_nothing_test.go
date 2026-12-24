package recovery

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// aStoreMissingOneRead fails exactly one reading of the key log, the one
// numbered fail, counted from 1.
type aStoreMissingOneRead struct {
	store.Store
	reads, fail int
}

func (s *aStoreMissingOneRead) GetEvents(aid string) ([]store.EventRecord, error) {
	s.reads++
	if s.reads == s.fail {
		return nil, errors.New("disk I/O error")
	}
	return s.Store.GetEvents(aid)
}

// A recovery whose rotation is made and was not recorded is never put back,
// whichever reading of the key log fails.
func TestARecoveryIsNotPutBackWhereItsLogCannotBeRead(t *testing.T) {
	for fail := 1; fail <= 4; fail++ {
		t.Run(fmt.Sprintf("reading %d", fail), func(t *testing.T) {
			t.Parallel()
			a := anActivationReady(t)
			a.failRotation, a.rotationLands = errors.New("stopped before recording it"), true
			svc := a.service(t)
			if _, err := a.activate(svc); err == nil {
				t.Fatal("the activation did not stop")
			}
			svc.Store = &aStoreMissingOneRead{Store: a.store, fail: fail}
			err := svc.Abandon(a.session)
			// Refused for the rotation, not further on, where the files are
			// put back already.
			if err == nil || !strings.Contains(err.Error(), "recovery rotation") {
				t.Fatalf("reading %d failed: the recovery was put back with its rotation made: %v", fail, err)
			}
			if id, err := a.store.GetIdentity(); err != nil || id == nil {
				t.Fatalf("reading %d failed: the identity is gone: %v", fail, err)
			}
		})
	}
}

// No rotation is made from a place that was not written down first, whichever
// reading of the key log fails; asked again, the recovery finishes with one.
func TestNoRotationIsMadeFromAPlaceNotWrittenDown(t *testing.T) {
	for fail := 1; fail <= 6; fail++ {
		t.Run(fmt.Sprintf("reading %d", fail), func(t *testing.T) {
			t.Parallel()
			a := anActivationReady(t)
			svc := a.service(t)
			svc.Store = &aStoreMissingOneRead{Store: a.store, fail: fail}
			rotate := svc.RotateRestored
			svc.RotateRestored = func(aid string, with RotateWith) (*RotationResult, error) {
				svc.mu.Lock()
				from := svc.sessions[a.session].Session.RotateFrom
				svc.mu.Unlock()
				if from == "" {
					t.Errorf("reading %d failed: a rotation is made and nothing says from where", fail)
				}
				return rotate(aid, with)
			}
			_, first := a.activate(svc)
			if first != nil {
				if _, err := a.activate(a.service(t)); err != nil {
					t.Fatalf("reading %d failed: asked again: %v", fail, err)
				}
			}
			if n := a.rotations.Load(); n != 1 {
				t.Fatalf("reading %d failed: %d rotations made", fail, n)
			}
		})
	}
}
