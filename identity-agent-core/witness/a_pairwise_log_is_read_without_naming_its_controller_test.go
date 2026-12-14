package witness

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A read of a key log this Identity Agent keeps, for an identity other than
// its own, presents the log's inception and is not signed as the reader: a
// witness of a pairwise identity is not told which identity controls it. A
// read of the Identity Agent's own log is still signed. Both are answered
// with what the witness really holds.
func TestAPairwiseLogIsReadWithItsInceptionAloneAndTheOwnLogIsSigned(t *testing.T) {
	d := newDelegation(t)
	d.approved(t) // the witness holds the organisation's log: two events

	var mu sync.Mutex
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		aid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/witness/kel/"), "/tip")
		mayRead, err := d.w.MayRead(aid, r)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusServiceUnavailable)
			return
		}
		tip, err := d.w.KelTip(aid, r.URL.Query().Get("nonce"), mayRead)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(rw).Encode(tip)
	}))
	t.Cleanup(srv.Close)
	prior := BootstrapWitnesses
	BootstrapWitnesses = func() []BootstrapWitness {
		return []BootstrapWitness{{AID: d.wkey, WitnessKey: d.wkey, URL: srv.URL, Operator: "tests"}}
	}
	t.Cleanup(func() { BootstrapWitnesses = prior })

	reader, _ := testService(t)
	icp, _ := base64.StdEncoding.DecodeString(d.icpB64)
	reader.KeyLogOf = func(aid string) ([][]byte, error) { return [][]byte{icp}, nil }
	reader.SignAsRequester = func(string) (string, error) { return "a signature", nil }

	read := func() (HeldTip, http.Header) {
		t.Helper()
		held, silent := reader.KelHeldByEach(context.Background(), d.org, []string{d.wkey})
		if len(silent) != 0 {
			t.Fatalf("the witness did not answer: %v", silent)
		}
		mu.Lock()
		defer mu.Unlock()
		return held[d.wkey], seen
	}

	// The organisation's log is a pairwise identity's to this reader.
	tip, h := read()
	if h.Get(HeaderInception) == "" {
		t.Fatal("the read of a kept log presented no inception")
	}
	if h.Get(HeaderReader) != "" || h.Get(HeaderReadStamp) != "" || h.Get(HeaderReadSignature) != "" {
		t.Fatalf("the read of a pairwise log named its reader %q", h.Get(HeaderReader))
	}
	if tip.SN != 1 {
		t.Fatalf("the witness answered %d, not the tip it holds", tip.SN)
	}

	// The same log as the reader's own identity's: signed as ever.
	reader.OurAID = func() string { return d.org }
	tip, h = read()
	if h.Get(HeaderReader) != d.org || h.Get(HeaderReadSignature) == "" {
		t.Fatalf("the read of the reader's own log was not signed: %q", h.Get(HeaderReader))
	}
	if tip.SN != 1 {
		t.Fatalf("the witness answered %d for the reader's own log", tip.SN)
	}
}

// An inception is presented only on a read of the log it founds: a context
// made for one identity's log, reused for another's read, presents nothing.
func TestAnInceptionIsPresentedOnlyForTheLogItFounds(t *testing.T) {
	reader, _ := testService(t)
	reader.KeyLogOf = func(string) ([][]byte, error) { return [][]byte{[]byte(`{"t":"icp"}`)}, nil }
	ctx := reader.presentingInception(context.Background(), "EIdentityA")
	for _, c := range []struct {
		url     string
		present bool
	}{
		{"http://w.test/witness/kel/EIdentityB/tip?nonce=n", false},
		{"http://w.test/witness/kel/EIdentityB/event/1", false},
		{"http://w.test/witness/kel/EIdentityA/tip?nonce=n", true},
		{"http://w.test/witness/kel/EIdentityA/event/1", true},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		reader.proveRead(req)
		if got := req.Header.Get(HeaderInception) != ""; got != c.present {
			t.Fatalf("%s: inception presented %v, want %v", c.url, got, c.present)
		}
	}
}
