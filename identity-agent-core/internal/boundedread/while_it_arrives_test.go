package boundedread

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// An answer that keeps arriving may take longer than one request is given, and
// no longer than the whole time for it. One that stops is given up, and the
// server is no longer read from.
func TestAnAnswerIsReadWhileItArrives(t *testing.T) {
	gone := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := 5
		switch r.URL.Path {
		case "/never":
			parts = 0
		case "/stops":
			parts = 1
		}
		for range parts {
			_, _ = w.Write([]byte("a"))
			w.(http.Flusher).Flush()
			select {
			case <-time.After(200 * time.Millisecond):
			case <-r.Context().Done():
			}
		}
		if parts < 5 {
			<-r.Context().Done()
			gone <- struct{}{}
		}
	}))
	defer srv.Close()
	read := func(client *http.Client, path string) (int, error) {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return len(b), err
	}
	one := &http.Client{Timeout: 700 * time.Millisecond}
	if _, err := read(one, "/slow"); err == nil {
		t.Fatal("one request took longer than it is given, so this shows nothing")
	}
	if n, err := read(WhileItArrives(one, 0), "/slow"); err != nil || n != 5 {
		t.Errorf("an answer that kept arriving: %d of 5 bytes, %v", n, err)
	}
	if _, err := read(WhileItArrives(one, 300*time.Millisecond), "/slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an answer past the whole time for it: %v", err)
	}
	for _, path := range []string{"/never", "/stops"} {
		if _, err := read(WhileItArrives(one, 0), path); !errors.Is(err, ErrStoppedArriving) {
			t.Errorf("%s: %v", path, err)
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the request was not ended", path)
		}
	}
	if one.Timeout != 700*time.Millisecond || one.Transport != nil {
		t.Error("the client given was changed")
	}
}
