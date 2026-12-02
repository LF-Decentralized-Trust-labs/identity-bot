package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"identity-agent-core/relay/relaytest"
)

// The seed lock (seedInUse) is held for writing while a person's seed takes
// the place of one made here. Each thing that reads the root seed and then
// records a key made from it holds it for reading from the read to the
// record, so none of them works across a replacement.

// waitsForTheSeedLock fails unless make, begun while the test holds the seed
// lock for writing, has made nothing by the time the lock is let go, and
// finishes once it is.
func waitsForTheSeedLock(t *testing.T, s *CoreServer, what string, make func() error) {
	t.Helper()
	before := indexesUsed(t, s)
	s.seedInUse.Lock()
	done := make2(make)
	select {
	case err := <-done:
		s.seedInUse.Unlock()
		t.Fatalf("%s finished while the seed lock was held for writing (%v)", what, err)
	case <-time.After(300 * time.Millisecond):
	}
	if after := indexesUsed(t, s); after != before {
		s.seedInUse.Unlock()
		t.Fatalf("%s took an index while the seed lock was held for writing: %d, then %d", what, before, after)
	}
	s.seedInUse.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s, once the lock was let go: %v", what, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not finish once the seed lock was let go", what)
	}
	if after := indexesUsed(t, s); after != before+1 {
		t.Fatalf("%s took %d indexes, want one", what, after-before)
	}
}

func make2(f func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

// indexesUsed is how many pairwise indexes s has ever handed out, in all pools.
func indexesUsed(t *testing.T, s *CoreServer) int {
	t.Helper()
	pools, err := s.DataStore.(indexesAllocated).RelationshipIndexesAllocated()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, used := range pools {
		n += used
	}
	return n
}

func aFoundedStartedDevice(t *testing.T, rl *relaytest.Relay) *CoreServer {
	t.Helper()
	s := aStartedDevice(t, rl)
	if w := handsOver(t, s); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, s)
	return s
}

func TestAPairwiseIdentifierIsNotMintedWhileTheSeedIsBeingReplaced(t *testing.T) {
	s := aStartedDevice(t, aPhonesWorld(t))
	waitsForTheSeedLock(t, s, "minting a pairwise identifier", func() error {
		_, _, _, _, err := s.mintPairwiseIn("contacts", "somebody")
		return err
	})
}

func TestARelayEnrolmentIsNotMadeWhileTheSeedIsBeingReplaced(t *testing.T) {
	s := aStartedDevice(t, aPhonesWorld(t))
	// Asked for an enrolment with another relay, so one is made afresh.
	waitsForTheSeedLock(t, s, "making a relay enrolment", func() error {
		_, err := s.loadRelayEnrolment(privateRelay, "https://another-relay.example")
		return err
	})
}

func TestTheWitnessingKeyIsNotMadeWhileTheSeedIsBeingReplaced(t *testing.T) {
	s := aFoundedStartedDevice(t, aPhonesWorld(t))
	waitsForTheSeedLock(t, s, "making the witnessing key", func() error {
		_, _, err := s.witnessSigningKey()
		return err
	})
}

func TestTheLogSignerIsNotMadeWhileTheSeedIsBeingReplaced(t *testing.T) {
	s := aFoundedStartedDevice(t, aPhonesWorld(t))
	waitsForTheSeedLock(t, s, "making the log signer", func() error {
		_, _, err := (&invocationSigner{s: s}).SignEvent([]byte("a row"))
		return err
	})
}

// The witnessing key is made once the Identity Agent has an identity. Asked a
// witness's question before it has one, it makes no key and takes no index,
// and the seed its person's words produce is taken afterwards as on any
// device that has made nothing.
func TestTheWitnessingKeyIsMadeOnceTheIdentityAgentHasAnIdentity(t *testing.T) {
	s := aStartedDevice(t, aPhonesWorld(t))
	before := indexesUsed(t, s)
	rt := s.buildRouter()
	for _, path := range []string{
		"/api/witness/kel/EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/tip?nonce=0123456789abcdef0123",
		"/witness/kel/EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/tip?nonce=0123456789abcdef0123",
		"/api/witness/status",
	} {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:55555"
		rt.ServeHTTP(httptest.NewRecorder(), r)
	}
	if _, _, err := s.witnessSigningKey(); err == nil {
		t.Fatal("a witnessing key was made for an Identity Agent with no identity")
	}
	if _, err := os.Stat(s.witnessKeyPath()); !os.IsNotExist(err) {
		t.Fatalf("a witnessing key is on record before there is an identity (%v)", err)
	}
	if after := indexesUsed(t, s); after != before {
		t.Fatalf("an index was taken for a witnessing key before there is an identity: %d, then %d", before, after)
	}
	if w := handsOver(t, s); w.Code != http.StatusCreated {
		t.Fatalf("the seed the recovery words produce was not taken: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, s)
	if _, aid, err := s.witnessSigningKey(); err != nil || aid == "" {
		t.Fatalf("no witnessing key once there is an identity: %v", err)
	}
}
