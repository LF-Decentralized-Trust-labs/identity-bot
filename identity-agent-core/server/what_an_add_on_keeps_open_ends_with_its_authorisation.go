package server

import (
	"net/http"
	"time"
)

// What an add-on keeps open stands only while what admitted it does.
//
// It is held to the event stream's question (mayStillListen) and told at the
// same moments (EventHub.AskAgain), so an add-on's websocket and the core's own
// end alike. The add-on asks, since only it knows when it sends something or
// acts on what arrived.

// StreamsArePingedEvery is how often the core pings its own event streams, and
// asks whether each still stands.
func StreamsArePingedEvery() time.Duration { return streamsArePingedEvery.get() }

// KeptOpen is what let in a request that an add-on's handler goes on answering
// (addon.Host.KeepOpen).
type KeptOpen struct {
	s   *CoreServer
	who whoOpenedAStream
	ask chan struct{}
}

// keepOpen is what let r in, told from now on when to ask again.
func (s *CoreServer) keepOpen(r *http.Request) (*KeptOpen, error) {
	who, err := s.whoWasLetIn(r)
	if err != nil {
		return nil, err
	}
	k := &KeptOpen{s: s, who: who, ask: make(chan struct{}, 1)}
	s.EventHub.keep(k)
	// Asked once now: a removal between the gate and here told nobody.
	k.askAgain()
	return k, nil
}

// Ended says why whoever was let in may no longer be here, or nil. The reason
// is for this Identity Agent's own log. What cannot be read has ended. It may
// wait while the witnesses are asked.
func (k *KeptOpen) Ended() error { return k.s.mayStillListen(k.who) }

// AskNow gives a value when Ended is to be asked without waiting for anything
// to send: once at the start, and whenever a machine is removed, this one or
// another.
func (k *KeptOpen) AskNow() <-chan struct{} { return k.ask }

// Close ends the telling. It may be called more than once.
func (k *KeptOpen) Close() { k.s.EventHub.letGo(k) }

func (k *KeptOpen) askAgain() {
	select {
	case k.ask <- struct{}{}:
	default: // already told, and not yet looked at
	}
}

func (h *EventHub) keep(k *KeptOpen) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kept == nil {
		h.kept = map[*KeptOpen]struct{}{}
	}
	h.kept[k] = struct{}{}
}

func (h *EventHub) letGo(k *KeptOpen) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.kept, k)
}
