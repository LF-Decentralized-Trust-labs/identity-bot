package nopublicnet

import (
	"identity-agent-core/witness"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAPublicAddressIsRefusedAndFailsTheRun(t *testing.T) {
	was, wasResolver := http.DefaultTransport, net.DefaultResolver
	defer func() { http.DefaultTransport, net.DefaultResolver = was, wasResolver }()
	code := Guard(func() int {
		if _, err := http.Get("https://witness2.grapeid.org/witness/event"); err == nil {
			t.Fatal("a public address was reached")
		}
		return 0
	})
	if code != 1 {
		t.Fatalf("run exit code = %d, want 1", code)
	}
}

// A client with a transport of its own, as the witness package's guarded
// client has, never consults http.DefaultTransport: the name lookup is what
// stops it.
func TestAClientWithItsOwnTransportStillCannotLookUpAPublicName(t *testing.T) {
	was, wasResolver := http.DefaultTransport, net.DefaultResolver
	defer func() { http.DefaultTransport, net.DefaultResolver = was, wasResolver }()
	code := Guard(func() int {
		c := witness.GuardedClient(2*time.Second, false)
		if resp, err := c.Post("https://witness2.grapeid.org/witness/event", "application/json", nil); err == nil {
			resp.Body.Close()
			t.Fatal("a public address was reached")
		}
		return 0
	})
	if code != 1 {
		t.Fatalf("run exit code = %d, want 1", code)
	}
}

func TestALoopbackServerIsReachedAndTheRunStaysGreen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	was, wasResolver := http.DefaultTransport, net.DefaultResolver
	defer func() { http.DefaultTransport, net.DefaultResolver = was, wasResolver }()
	code := Guard(func() int {
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return 0
	})
	if code != 0 {
		t.Fatalf("run exit code = %d, want 0", code)
	}
}
