package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
)

// noPanicIn is h, failing t if a handler panics while answering. The router
// recovers a panic and answers 500, so without this a test that asks every
// route something would pass over it, and its stack would be in the way of a
// real failure. The core under test is one newAuthTestServer made, or sets up
// as much.
func noPanicIn(t *testing.T, h http.Handler) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, middleware.WithLogEntry(r, panicFails{t, r.Method + " " + r.URL.Path}))
	})
}

type panicFails struct {
	t     *testing.T
	asked string
}

func (panicFails) Write(int, int, http.Header, time.Duration, interface{}) {}

func (p panicFails) Panic(v interface{}, stack []byte) {
	p.t.Errorf("%s panicked: %v\n%s", p.asked, v, stack)
}
