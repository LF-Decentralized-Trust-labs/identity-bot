package nopublicnet

import (
	"context"
	"identity-agent-core/witness"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

// ask sends one A question for name to the guard's stand-in DNS server, as
// the Go resolver does, and waits for the reply.
func ask(t *testing.T, g *guard, name string) {
	t.Helper()
	conn, err := g.refuseLookup(context.Background(), "tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	if _, err := conn.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	var n [2]byte
	if _, err := io.ReadFull(conn, n[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, int(n[0])<<8|int(n[1]))); err != nil {
		t.Fatal(err)
	}
}

// A machine whose DNS search domain is "local" (common on macOS) makes the
// resolver ask w0.test as w0.test.local too. The guard learns that suffix from
// its probe lookup and does not count the extended reserved name as public,
// while a public name, or a suffix the resolver never added, still counts.
func TestAReservedNameExtendedByTheSearchDomainStaysLocal(t *testing.T) {
	g := &guard{seen: map[string]bool{}}
	g.learning = true
	ask(t, g, probeName)
	ask(t, g, probeName+".local")
	g.learning = false
	for _, name := range []string{"w0.test.local", "portal.example.local", "example.invalid.local", "a.localhost.local"} {
		ask(t, g, name)
	}
	if len(g.seen) != 0 {
		t.Fatalf("recorded %v, want nothing: each is a reserved name with the search domain added", g.seen)
	}
	ask(t, g, "witness.example.org.local")
	ask(t, g, "w0.test.corp")
	for _, want := range []string{"a lookup of the name witness.example.org.local", "a lookup of the name w0.test.corp"} {
		if !g.seen[want] {
			t.Errorf("not recorded: %s (recorded %v)", want, g.seen)
		}
	}
}

// Only the probe at start teaches a suffix. A test that later asks the probe
// name with a public domain added must not make that domain count as local.
func TestTheProbeAskedLaterTeachesNothing(t *testing.T) {
	g := &guard{seen: map[string]bool{}}
	ask(t, g, probeName+".com")
	ask(t, g, "x.test.com")
	if !g.seen["a lookup of the name x.test.com"] {
		t.Fatalf("x.test.com not recorded after a late probe of .com (recorded %v)", g.seen)
	}
}
