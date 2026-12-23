package relayproto

import (
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// How long an Identity Agent waits for a request's body to arrive through a
// relay, from when it starts reading it: BodyStartTime, and the time what has
// arrived so far takes at SlowestBodyRate. The limit is on the body alone, so
// an answer may take as long as it needs.
const (
	BodyStartTime = 5 * time.Minute
	// SlowestBodyRate is in bytes a second.
	SlowestBodyRate = 32 << 10
)

// bodyStartNanos is BodyStartTime, held so tests can shorten it.
var bodyStartNanos atomic.Int64

func init() { bodyStartNanos.Store(int64(BodyStartTime)) }

// bodyInTime is a request body that fails to be read once it is late. net/http
// takes the deadline away itself where a body ends, before the answer is made.
type bodyInTime struct {
	io.ReadCloser
	conn *http.ResponseController
	by   time.Time
}

func (b *bodyInTime) Read(p []byte) (int, error) {
	if b.by.IsZero() {
		b.by = time.Now().Add(time.Duration(bodyStartNanos.Load()))
		_ = b.conn.SetReadDeadline(b.by)
	}
	n, err := b.ReadCloser.Read(p)
	b.by = b.by.Add(time.Duration(n) * time.Second / SlowestBodyRate)
	if err == nil {
		_ = b.conn.SetReadDeadline(b.by)
	}
	return n, err
}
