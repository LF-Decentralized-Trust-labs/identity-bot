// Package nopublicnet keeps a test run off the public internet.
//
// A package's TestMain calls Guard before running its tests and exits with the
// code Guard returns. While it is in place, an HTTP request
// to anything but this machine (or a name reserved so that it can never
// resolve) is refused, recorded, and fails the run, even if the test that sent
// it ignores the error. The check is made twice: where a request is sent
// (http.DefaultTransport) and where a name is looked up (net.DefaultResolver),
// so a client with a transport of its own, which never consults the first,
// still cannot find a public address by name. Limit: a client that dials a
// literal public IP address with its own transport, or a raw net.Dial, is not seen. A test that needs a witness, watcher or other service
// stands its own on a loopback address (httptest).
package nopublicnet

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

type guard struct {
	next http.RoundTripper
	mu   sync.Mutex
	seen map[string]bool
}

// Guard replaces http.DefaultTransport with one that refuses a non-local
// destination, and makes a name lookup that needs the network fail. It runs
// code (the tests) and returns its exit code, or 1 if anything was refused.
func Guard(code func() int) int {
	g := &guard{next: http.DefaultTransport, seen: map[string]bool{}}
	http.DefaultTransport = g
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: g.refuseLookup}
	c := code()
	// Neither is put back: a goroutine a test left running may still send, and
	// that send must be refused and recorded too. The process ends after this.
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.seen) > 0 {
		for u := range g.seen {
			fmt.Fprintf(os.Stderr, "FAIL: a test reached a non-local address: %s (stand a local server instead)\n", u)
		}
		return 1
	}
	return c
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if !isLocal(r.URL.Hostname()) {
		g.mu.Lock()
		g.seen[r.URL.Scheme+"://"+r.URL.Host] = true
		g.mu.Unlock()
		return nil, fmt.Errorf("tests do not use the network: %s is not a local address", r.URL.Host)
	}
	return g.next.RoundTrip(r)
}

// refuseLookup stands in for a DNS server. It answers every question "no such
// name" and records the name asked if it is not one that can only be local or
// reserved. The Go resolver reads the hosts file first, so localhost still
// resolves without it.
func (g *guard) refuseLookup(_ context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var n [2]byte
		for {
			if _, err := io.ReadFull(server, n[:]); err != nil {
				return
			}
			q := make([]byte, int(n[0])<<8|int(n[1]))
			if _, err := io.ReadFull(server, q); err != nil {
				return
			}
			name, qlen := questionName(q)
			if name != "" && !isLocal(name) && !hasReservedLabel(name) {
				g.mu.Lock()
				g.seen["a lookup of the name "+name] = true
				g.mu.Unlock()
			}
			if qlen == 0 {
				return
			}
			// A reply with the same id and the question repeated. A name under
			// localhost is answered with the loopback address (RFC 6761), so a
			// test that needs foo.localhost to resolve still runs. Anything
			// else is "no such name".
			qtype := int(q[12+qlen-4])<<8 | int(q[12+qlen-3])
			flagsLo := byte(0x83)
			var rdata []byte
			if hasLocalhostLabel(name) {
				flagsLo = 0x80
				if qtype == 1 {
					rdata = net.IPv4(127, 0, 0, 1).To4()
				} else if qtype == 28 {
					rdata = net.IPv6loopback
				}
			}
			an := byte(0)
			if rdata != nil {
				an = 1
			}
			r := make([]byte, 0, 2+qlen+12+16+len(rdata))
			r = append(r, 0, 0)
			r = append(r, q[0], q[1], 0x81, flagsLo, 0, 1, 0, an, 0, 0, 0, 0)
			r = append(r, q[12:12+qlen]...)
			if rdata != nil {
				r = append(r, 0xc0, 0x0c, byte(qtype>>8), byte(qtype), 0, 1, 0, 0, 0, 0, 0, byte(len(rdata)))
				r = append(r, rdata...)
			}
			r[0], r[1] = byte((len(r)-2)>>8), byte(len(r)-2)
			if _, err := server.Write(r); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// questionName reads the name in a DNS query's one question, and the length of
// the question (name, type and class). It returns "", 0 for anything else.
func questionName(q []byte) (string, int) {
	if len(q) < 12 {
		return "", 0
	}
	i, labels := 12, []string{}
	for {
		if i >= len(q) {
			return "", 0
		}
		l := int(q[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(q) {
			return "", 0
		}
		labels = append(labels, string(q[i:i+l]))
		i += l
	}
	if i+4 > len(q) {
		return "", 0
	}
	return strings.ToLower(strings.Join(labels, ".")), i + 4 - 12
}

// hasLocalhostLabel reports a name whose final label is localhost. The name is
// asked as written first, so no search suffix needs allowing for.
func hasLocalhostLabel(name string) bool {
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// hasReservedLabel reports a name whose final label is reserved and so never
// public (RFC 2606 and 6761). A reserved label elsewhere (test.example.com) is
// a public name.
func hasReservedLabel(name string) bool {
	i := strings.LastIndex(name, ".")
	switch name[i+1:] {
	case "localhost", "example", "invalid", "test":
		return true
	}
	return false
}

func isLocal(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	// Names reserved by RFC 2606 never resolve, so reach nobody.
	for _, tld := range []string{".example", ".invalid", ".test"} {
		if host == tld[1:] || strings.HasSuffix(host, tld) {
			return true
		}
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
