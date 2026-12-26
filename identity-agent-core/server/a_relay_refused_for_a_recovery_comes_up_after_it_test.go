package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/relay"
	"identity-agent-core/relay/relaytest"
)

// aRelayRefusedForARecovery is a person's started device with an identity, whose
// enrolment is not recorded and is refused while a recovery may be put back: its
// relay start waits. ends is the end of that recovery.
func aRelayRefusedForARecovery(t *testing.T, wait time.Duration) (s *CoreServer, rl *relaytest.Relay, ends func()) {
	t.Helper()
	rl = aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	s = aStartedDevice(t, rl)
	if w := handsOver(t, s); w.Code != http.StatusCreated {
		t.Fatal(w.Code)
	}
	aPersonsWitnessedIdentityOn(t, s, startPeer(t, "bob"))
	s.waitForRelay(t)
	s.dropTheRelay()
	if err := os.Remove(filepath.Join(s.DataDir, privateRelay.record)); err != nil {
		t.Fatal(err)
	}
	// An address that names a user has no one form, so its enrolment is made from
	// bytes drawn now, as with a relay reached over http.
	address := strings.Replace(rl.URL(), "https://", "https://dev@", 1)
	if _, err := relayOneForm(address); err == nil {
		t.Fatalf("%s has one form", address)
	}
	t.Setenv("RELAY_BASE_URL", address)
	setFor(t, relayRetryWait, wait)
	return s, rl, whileARecoveryMayBePutBack(t, s)
}

func enrolmentRecorded(t *testing.T, s *CoreServer) string {
	t.Helper()
	rec, found, err := loadRelayEnrollment(s.DataDir, privateRelay.record)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return ""
	}
	return rec.AID
}

// theRelayWaits returns once the start that runs was refused and waits.
func theRelayWaits(t *testing.T, s *CoreServer) (gen int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		f, rm := s.relayFailure, s.RelayManager
		s.mu.Unlock()
		if rm != nil {
			t.Fatal("a relay runs, though its enrolment is refused")
		}
		if f != nil && f.code == "waiting" {
			return f.gen
		}
		if f != nil {
			t.Fatalf("the relay start gave up: %s %s", f.code, f.reason)
		}
	}
	t.Fatal("the relay start does not wait")
	return 0
}

// An enrolment refused for a recovery is asked for again, so once the recovery has
// ended the device is reached again without being started again.
func TestARelayRefusedForARecoveryComesUpOnceItHasEnded(t *testing.T) {
	s, _, ends := aRelayRefusedForARecovery(t, 20*time.Millisecond)
	s.startTheRelayAgain()
	theRelayWaits(t, s)
	if aid := enrolmentRecorded(t, s); aid != "" {
		t.Fatalf("%s was enrolled while the recovery may be put back", aid)
	}
	ends()
	s.waitForRelay(t)
	if enrolmentRecorded(t, s) == "" {
		t.Error("the relay runs on an enrolment that is not recorded")
	}
}

// startsARelay starts one and returns what is closed once that start is over: when
// it was ended, or when its relay is up.
func startsARelay(t *testing.T, s *CoreServer) (over chan struct{}) {
	t.Helper()
	over = make(chan struct{})
	if !s.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { defer close(over); s.startRelayUnder(ctx) }) {
		t.Fatal("the relay start did not begin")
	}
	return over
}

func isOver(t *testing.T, start chan struct{}, after string) {
	t.Helper()
	select {
	case <-start:
	case <-time.After(10 * time.Second):
		t.Fatalf("the relay start still waits after %s", after)
	}
}

// An identity recorded while a refused start waits begins another start in its
// place: the first one is over at once, while the recovery still refuses both, and
// one relay comes up and stays.
func TestAnIdentityRecordedWhileTheRelayWaitsGivesOneRelay(t *testing.T) {
	s, rl, ends := aRelayRefusedForARecovery(t, 20*time.Millisecond)
	first := startsARelay(t, s)
	gen := theRelayWaits(t, s)
	s.anIdentityWasRecorded()
	isOver(t, first, "another took its place")
	if now := theRelayWaits(t, s); now != gen+1 {
		t.Fatalf("the start that waits now is number %d, after number %d", now, gen)
	}
	ends()
	s.waitForRelay(t)
	running := func() *relay.Manager {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.relayGen != gen+1 {
			t.Errorf("the relay is of start number %d, after number %d", s.relayGen, gen)
		}
		return s.RelayManager
	}
	rm, aid := running(), enrolmentRecorded(t, s)
	time.Sleep(300 * time.Millisecond) // many times the wait between two tries
	if now := enrolmentRecorded(t, s); running() != rm || now != aid || !rl.Connected(aid) {
		t.Errorf("the relay did not stay: %s was enrolled, now %s", aid, now)
	}
}

// wakesLate is a relay start's context that is ended while the start waits, by what
// ends does, and whose end the wait does not see: the wait runs out first.
type wakesLate struct {
	context.Context
	once *sync.Once
	ends func()
}

func (c wakesLate) Done() <-chan struct{} { c.once.Do(c.ends); return nil }

// A start that wakes after another has taken its place writes no enrolment and
// brings up no relay, though nothing would refuse it any more.
func TestARelayStartThatWakesTooLateDoesNothing(t *testing.T) {
	s, _, ends := aRelayRefusedForARecovery(t, time.Millisecond)
	ctx, gen := s.nextRelayGeneration()
	s.runRelay(wakesLate{ctx, new(sync.Once), func() {
		s.nextRelayGeneration()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Error("the next start does not end the one before it")
		}
		ends()
	}}, gen)
	s.mu.Lock()
	rm := s.RelayManager
	s.mu.Unlock()
	if aid := enrolmentRecorded(t, s); aid != "" || rm != nil {
		t.Errorf("a start that was over enrolled %q, and a relay runs: %t", aid, rm != nil)
	}
}

// A stop ends a start that waits, however long it would wait still.
func TestAStopEndsARelayStartThatWaits(t *testing.T) {
	s, _, _ := aRelayRefusedForARecovery(t, time.Hour)
	start := startsARelay(t, s)
	theRelayWaits(t, s)
	go s.Stop()
	isOver(t, start, "the stop")
}
