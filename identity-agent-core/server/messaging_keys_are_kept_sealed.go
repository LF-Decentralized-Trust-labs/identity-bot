package server

import (
	"errors"
	"log"
	"sync"
	"time"

	"identity-agent-core/secureenclave"
)

// tidyMessagingKeysEvery is how often replaced messaging keys are looked for
// while an identity stays open.
const tidyMessagingKeysEvery = 24 * time.Hour

// asked wakes work that is waiting for its next turn. Asking never waits, and
// asking twice before the work looks is the same as once. The zero value is
// ready to use.
type asked struct {
	once sync.Once
	ch   chan struct{}
}

func (a *asked) when() chan struct{} {
	a.once.Do(func() { a.ch = make(chan struct{}, 1) })
	return a.ch
}

func (a *asked) ask() {
	select {
	case a.when() <- struct{}{}:
	default:
	}
}

// keepTheMessagingKeysTidy runs when the identity opens, after a restore, and
// daily until stop:
// messaging keys an earlier version kept readable, or a restore wrote, are
// sealed by this device without waiting for a message, and a replaced keyset is
// removed when its grace ends whether or not anybody writes to it.
func (s *CoreServer) keepTheMessagingKeysTidy(stop <-chan struct{}) {
	tick := time.NewTicker(tidyMessagingKeysEvery)
	defer tick.Stop()
	for {
		s.tidyTheMessagingKeys()
		select {
		case <-stop:
			return
		case <-tick.C:
		case <-s.tidyMessagingKeys.when():
		}
	}
}

func (s *CoreServer) tidyTheMessagingKeys() {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	if err := s.keysets().Tidy(previousKeySetGrace); err != nil && !errors.Is(err, secureenclave.ErrIdentityLocked) {
		log.Printf("[messaging] the messaging keys could not be put in order, and it is tried again: %v", err)
	}
}
