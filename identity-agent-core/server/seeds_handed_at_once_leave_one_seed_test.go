package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

func handsOverTheSeed(s *CoreServer, seed []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/keystore/root-seed",
		`{"seed_b64":"`+base64.StdEncoding.EncodeToString(seed)+`"}`))
	return w
}

// Two different seeds and the same seed twice are handed to a started device
// at once, while it mints an identifier, enrols with its relay again, makes a
// seed where it finds none, answers its backup status and is asked to begin a
// pairing. Every round ends with one seed, recorded as what it is, nothing
// minted from a seed no longer stored, and the relay on an enrolment made
// from the seed that stayed.
func TestSeedsHandedAtOnceWithEverythingElseLeaveOneSeed(t *testing.T) {
	rl := aPhonesWorld(t)
	a := thePhrasesSeed(t)
	b := bytes.Repeat([]byte{9}, 64)
	for round := 0; round < 8; round++ {
		s := aStartedDevice(t, rl)
		own, _ := secureenclave.LoadRootSeed(s.DataDir)
		type minted struct {
			seed []byte
			idx  int
		}
		var mu sync.Mutex
		var mints []minted
		codes := map[string]int{}
		var wg sync.WaitGroup
		run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
		hand := func(name string, seed []byte) {
			run(func() { w := handsOverTheSeed(s, seed); mu.Lock(); codes[name] = w.Code; mu.Unlock() })
		}
		hand("a", a)
		hand("b", b)
		hand("a again", a)
		if round%2 == 0 {
			run(func() {
				if _, _, seed, idx, err := s.mintPairwiseIn("contacts", "somebody"); err == nil {
					mu.Lock()
					mints = append(mints, minted{seed, idx})
					mu.Unlock()
				}
			})
		}
		run(func() { _, _, _ = s.witnessSigningKey() })
		run(func() {
			s.nextRelayGeneration()
			s.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { s.startRelayUnder(ctx) })
		})
		run(func() { _, _ = ensureRootSeed(s.DataDir) })
		run(func() { s.buildRouter().ServeHTTP(httptest.NewRecorder(), local("GET", "/api/backup/status", "")) })
		if round%4 == 3 {
			run(func() { s.buildRouter().ServeHTTP(httptest.NewRecorder(), local("POST", "/api/pairing/begin", "{}")) })
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatalf("round %d: they wait on each other for ever", round)
		}

		final, err := secureenclave.LoadRootSeed(s.DataDir)
		if err != nil {
			t.Fatalf("round %d: no seed is stored: %v", round, err)
		}
		which := "its own"
		switch {
		case bytes.Equal(final, a):
			which = "a"
		case bytes.Equal(final, b):
			which = "b"
		case !bytes.Equal(final, own):
			t.Fatalf("round %d: the stored seed is none of the three", round)
		}
		fromAPhrase, itsOwn := secureenclave.SeedCameFromAPhrase(s.DataDir), secureenclave.ThisMachinesOwnSeedIsStored(s.DataDir)
		if (which != "its own") != fromAPhrase || (which == "its own") != itsOwn {
			t.Fatalf("round %d: the seed is %s and is recorded as from a phrase %v, its own %v", round, which, fromAPhrase, itsOwn)
		}
		switch {
		case codes["a"] == http.StatusCreated && codes["b"] == http.StatusCreated,
			which == "b" && (codes["a"] != http.StatusConflict || codes["a again"] != http.StatusConflict),
			which == "a" && codes["b"] != http.StatusConflict,
			which == "its own" && (codes["a"] != http.StatusConflict || codes["b"] != http.StatusConflict):
			t.Fatalf("round %d: the seed that stayed is %s, and the answers were %v", round, which, codes)
		}
		for _, m := range mints {
			if want, _ := backup.DerivePairwiseSeed(final, m.idx, 0); !bytes.Equal(want, m.seed) {
				t.Fatalf("round %d: an identifier was minted from a seed no longer stored (%s stayed, %v)", round, which, codes)
			}
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			rec, found, _ := loadRelayEnrollment(s.DataDir, privateRelay.record)
			s.mu.Lock()
			rm := s.RelayManager
			s.mu.Unlock()
			if found && rm != nil && rm.URL() != "" && rm.Config().EnrollmentAID == rec.AID {
				if _, err := s.reuseRelayEnrolment(final, rec); err != nil {
					t.Fatalf("round %d: the relay runs on an enrolment not made from the seed that stayed: %v", round, err)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("round %d: the relay never settled (%s stayed, %v)", round, which, codes)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Stopped before the next round: two devices left running on one
		// seed derive one enrolment and take the relay's session from each
		// other.
		s.Stop()
	}
}
