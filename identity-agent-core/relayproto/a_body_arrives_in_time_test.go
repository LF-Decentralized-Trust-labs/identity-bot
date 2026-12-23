package relayproto

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func bodiesStartWithin(t *testing.T, d time.Duration) {
	was := bodyStartNanos.Swap(int64(d))
	t.Cleanup(func() { bodyStartNanos.Store(was) })
}

// A body that has not ended in its time is waited for no longer.
func TestABodyIsWaitedForOnlySoLong(t *testing.T) {
	bodiesStartWithin(t, 500*time.Millisecond)
	r := newRelay(t, nil)
	id := newIdentity(t)
	r.route("acme.relay.test", id.aid, Preamble{Allocation: "pub-1", Mode: ModePublic, Host: "acme.relay.test"})
	read := make(chan error, 1)
	r.connect(id, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_, err := io.ReadAll(q.Body)
		read <- err
	}))
	body, sending := io.Pipe()
	defer sending.Close()
	go func() {
		for {
			if _, err := sending.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	req, _ := http.NewRequest("POST", r.front.URL+"/api/x", body)
	req.Host = "acme.relay.test"
	go func() {
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("the body ended by itself, so this proves nothing")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the body is still being waited for")
	}
}

// The limit is the body's: it grows with what has arrived, and an answer that
// takes longer than it is not cut off.
func TestABodyThatKeepsArrivingIsReadWholeAndItsAnswerTakesItsTime(t *testing.T) {
	// About a second in all, twice the start time; and one so small that the
	// answer takes longer than the limit.
	for _, pieces := range [][]byte{bytes.Repeat([]byte("x"), 320<<10), []byte("small")} {
		t.Run(strconv.Itoa(len(pieces)), func(t *testing.T) { isReadWholeAndAnswered(t, pieces) })
	}
}

func isReadWholeAndAnswered(t *testing.T, sent []byte) {
	bodiesStartWithin(t, 500*time.Millisecond)
	r := newRelay(t, nil)
	id := newIdentity(t)
	r.route("acme.relay.test", id.aid, Preamble{Allocation: "pub-1", Mode: ModePublic, Host: "acme.relay.test"})
	ended := make(chan error, 1)
	r.connect(id, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		got, err := io.ReadAll(q.Body)
		if err != nil {
			ended <- err
			return
		}
		select {
		case <-q.Context().Done():
			ended <- q.Context().Err()
		case <-time.After(1500 * time.Millisecond):
			ended <- nil
		}
		w.Write(got)
	}))
	body, in := io.Pipe()
	go func() {
		for left := sent; len(left) > 0; time.Sleep(100 * time.Millisecond) {
			n := min(len(left), 32<<10)
			in.Write(left[:n])
			left = left[n:]
		}
		in.Close()
	}()
	req, _ := http.NewRequest("POST", r.front.URL+"/api/x", body)
	resp := r.do("acme.relay.test", req)
	defer resp.Body.Close()
	if err := <-ended; err != nil {
		t.Fatal("the request was cut off:", err)
	}
	if got, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("answered %d bytes, %v", len(got), err)
	}
}
