package secureenclave

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A self-attestation is good for one cadence, and the trust gate refuses
// sign-ins once it is older. These tests drive the runner with a fake clock
// that keeps the two clocks a device has apart: the wall clock, which the gate
// reads and which keeps going while a device sleeps, and the monotonic clock,
// which Go's timers run on and which stops while it sleeps.

// twoClocks is a device's wall clock and the monotonic clock its timers run
// on. Asleep, only the wall clock moves.
type twoClocks struct {
	mu     sync.Mutex
	wall   time.Time
	mono   time.Duration
	timers []*monoTicker
}

type monoTicker struct {
	every time.Duration
	next  time.Duration
	ch    chan time.Time
}

func newTwoClocks() *twoClocks {
	return &twoClocks{wall: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
}

func (c *twoClocks) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

// ticks is the runner's ticker, firing by monotonic time only.
func (c *twoClocks) ticks(d time.Duration) (<-chan time.Time, func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &monoTicker{every: d, next: c.mono + d, ch: make(chan time.Time)}
	c.timers = append(c.timers, t)
	return t.ch, func() {}
}

func (c *twoClocks) ticking() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers) > 0
}

// sleep moves the wall clock only, as a device asleep or an app suspended.
func (c *twoClocks) sleep(d time.Duration) {
	c.mu.Lock()
	c.wall = c.wall.Add(d)
	c.mu.Unlock()
}

// awake moves both clocks, and delivers each tick that falls due, waiting each
// time until the runner has dealt with it.
func (c *twoClocks) awake(t *testing.T, d time.Duration, step time.Duration) {
	t.Helper()
	for moved := time.Duration(0); moved < d; moved += step {
		c.mu.Lock()
		c.wall = c.wall.Add(step)
		c.mono += step
		var due []*monoTicker
		for _, tk := range c.timers {
			if c.mono >= tk.next {
				tk.next += tk.every
				due = append(due, tk)
			}
		}
		at := c.wall
		c.mu.Unlock()
		for _, tk := range due {
			deliver(t, tk.ch, at)
			// The loop takes the next tick only once it has finished with
			// this one, so a second send says the first has been dealt with.
			// With the clock unchanged, the second asks for nothing new.
			deliver(t, tk.ch, at)
		}
	}
}

func deliver(t *testing.T, ch chan time.Time, at time.Time) {
	t.Helper()
	select {
	case ch <- at:
	case <-time.After(5 * time.Second):
		t.Fatal("the attestation loop did not take its tick")
	}
}

// failingSigner signs as the software signer until told to fail.
type failingSigner struct {
	PlatformSigner
	mu    sync.Mutex
	fail  bool
	signs int
}

func (s *failingSigner) setFailing(v bool) {
	s.mu.Lock()
	s.fail = v
	s.mu.Unlock()
}

func (s *failingSigner) signCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signs
}

func (s *failingSigner) Sign(data []byte) ([]byte, error) {
	s.mu.Lock()
	s.signs++
	fail := s.fail
	s.mu.Unlock()
	if fail {
		return nil, errors.New("the secure hardware did not answer")
	}
	return s.PlatformSigner.Sign(data)
}

type ownerTold struct {
	mu      sync.Mutex
	reasons []string
}

func (o *ownerTold) tell(reason string, _ time.Time) {
	o.mu.Lock()
	o.reasons = append(o.reasons, reason)
	o.mu.Unlock()
}

func (o *ownerTold) all() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.reasons...)
}

func runnerOnTwoClocks(t *testing.T, clocks *twoClocks) (*Runner, *failingSigner, *ownerTold) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "agent")
	if err := os.WriteFile(bin, []byte("renewal-test-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	reg.Register("go_backend", fileHasher(bin))
	signer := &failingSigner{PlatformSigner: newSoftwareSigner(dir)}
	told := &ownerTold{}
	r := NewRunner(RunnerConfig{DataDir: dir, Signer: signer, Registry: reg, OnFailure: told.tell})
	r.cadence = 24 * time.Hour
	r.now = clocks.now
	r.checkTicks = clocks.ticks
	return r, signer, told
}

// startOn starts the loop and waits for its first attestation and its ticker.
func startOn(t *testing.T, r *Runner, clocks *twoClocks) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); r.Wait() })
	r.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for r.Record() == nil || !clocks.ticking() {
		if time.Now().After(deadline) {
			t.Fatal("the loop never made its first attestation and started checking")
		}
		time.Sleep(time.Millisecond)
	}
}

// A tablet that sleeps for a day and a half and is then used for five minutes
// has renewed its attestation by the end of those five minutes. Its timers saw
// five minutes go by; the gate sees thirty hours.
func TestASuspendedDeviceRenewsItsAttestationSoonAfterWaking(t *testing.T) {
	clocks := newTwoClocks()
	r, _, _ := runnerOnTwoClocks(t, clocks)
	startOn(t, r, clocks)
	first := r.Record().SignedAt

	clocks.sleep(30 * time.Hour)
	if f := r.Freshness(); f.Status != "stale" {
		t.Fatalf("thirty hours asleep should leave the record stale before any check, got %s", f.Status)
	}
	clocks.awake(t, 5*time.Minute, time.Minute)

	if got := r.Record().SignedAt; !got.After(first) {
		t.Fatalf("five minutes after waking the record is still the one from %s", first)
	}
	if f := r.Freshness(); f.Status != "fresh" {
		t.Fatalf("after waking, freshness = %s (%s), want fresh", f.Status, f.Message)
	}
}

// An awake device never lets its record reach the age at which the gate
// refuses: it is renewed half a cadence in, not on the boundary.
func TestAnAwakeDeviceRenewsWellBeforeTheBoundary(t *testing.T) {
	clocks := newTwoClocks()
	r, _, _ := runnerOnTwoClocks(t, clocks)
	startOn(t, r, clocks)

	limit := r.cadence/2 + checkEvery
	for elapsed := time.Duration(0); elapsed < 2*r.cadence; elapsed += time.Minute {
		clocks.awake(t, time.Minute, time.Minute)
		age := clocks.now().Sub(r.Record().SignedAt)
		if age > limit {
			t.Fatalf("%s in, the record is %s old; it should never pass %s", elapsed+time.Minute, age, limit)
		}
		if f := r.Freshness(); f.Status != "fresh" {
			t.Fatalf("%s in, freshness = %s (%s)", elapsed+time.Minute, f.Status, f.Message)
		}
	}
}

// A sign-in that arrives a second after the record went stale, before any
// check has run, is not refused for it: the gate attests once more first.
func TestASignInAtTheBoundaryAttestsAgainInsteadOfRefusing(t *testing.T) {
	clocks := newTwoClocks()
	r, _, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	clocks.sleep(r.cadence + time.Second)
	gate := NewTrustGate(r, nil)
	if gate.TrustBlockedReason() == "" {
		t.Fatal("the record should read as stale before the sign-in")
	}

	if reason := gate.BlockedReasonNow(context.Background()); reason != "" {
		t.Fatalf("sign-in refused at the boundary: %s", reason)
	}
	if got := r.Record().SignedAt; !got.Equal(clocks.now()) {
		t.Fatalf("the gate did not attest again: record signed at %s, now %s", got, clocks.now())
	}
}

// When the signer fails, the owner is told why, once; the record already made
// stays in use until its cadence runs out; and a refusal names the failure.
func TestAFailingSignerIsReportedToTheOwnerWithItsReason(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, told := runnerOnTwoClocks(t, clocks)
	startOn(t, r, clocks)
	good := r.Record().SignedAt

	signer.setFailing(true)
	clocks.awake(t, r.cadence/2+checkEvery, time.Minute)

	reasons := told.all()
	if len(reasons) != 1 {
		t.Fatalf("owner told %d times while failing, want once: %q", len(reasons), reasons)
	}
	if !strings.Contains(reasons[0], "the secure hardware did not answer") {
		t.Fatalf("the owner was not told why: %q", reasons[0])
	}
	if got := r.Record().SignedAt; !got.Equal(good) {
		t.Fatal("the last good record should stay in use while it is within cadence")
	}
	f := r.Freshness()
	if f.Status != "fresh" || !strings.Contains(f.LastFailure, "the secure hardware did not answer") {
		t.Fatalf("freshness should stay fresh and say the last attempt failed, got %s (%q)", f.Status, f.LastFailure)
	}

	// Past the cadence, the gate tries once more and refuses for staleness.
	// Why the hardware failed is the owner's, not the refusal's: it goes to
	// whoever asked for the sign-in.
	clocks.awake(t, r.cadence/2, time.Minute)
	gate := NewTrustGate(r, nil)
	reason := gate.BlockedReasonNow(context.Background())
	if !strings.Contains(reason, "stale") || strings.Contains(reason, "the secure hardware did not answer") {
		t.Fatalf("refusal should say the record is stale and nothing about this device's hardware, got %q", reason)
	}

	// Working again, then failing again, is a new run of failures.
	signer.setFailing(false)
	clocks.awake(t, retryAfterFailure+checkEvery, time.Minute)
	if f := r.Freshness(); f.Status != "fresh" || f.LastFailure != "" {
		t.Fatalf("after a good attestation, freshness = %s (%q)", f.Status, f.LastFailure)
	}
	signer.setFailing(true)
	clocks.awake(t, r.cadence/2+checkEvery, time.Minute)
	if n := len(told.all()); n != 2 {
		t.Fatalf("a second run of failures should tell the owner again; told %d times", n)
	}
}

// A caller that keeps asking the gate while the signer fails does not make the
// hardware sign on every request.
func TestTheGateDoesNotRetryAFailedAttestationOnEveryRequest(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	clocks.sleep(r.cadence + time.Second)
	signer.setFailing(true)
	gate := NewTrustGate(r, nil)
	before := signer.signCount()
	for i := 0; i < 20; i++ {
		if gate.BlockedReasonNow(context.Background()) == "" {
			t.Fatal("a stale record with a failing signer must stay refused")
		}
	}
	if n := signer.signCount() - before; n != 1 {
		t.Fatalf("twenty refused requests made %d signing attempts, want 1", n)
	}
	clocks.sleep(retryAfterFailure)
	gate.BlockedReasonNow(context.Background())
	if n := signer.signCount() - before; n != 2 {
		t.Fatalf("after a minute the gate should try again; %d attempts", n)
	}
}

// Something other than age is not papered over by attesting again.
func TestTheGateDoesNotAttestAwayAMismatch(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The software changes under the signed record.
	bin := filepath.Join(filepath.Dir(filepath.Dir(r.statePath)), "agent")
	if err := os.WriteFile(bin, []byte("different software"), 0755); err != nil {
		t.Fatal(err)
	}
	clocks.sleep(r.cadence + time.Second)
	before := signer.signCount()
	if reason := NewTrustGate(r, nil).BlockedReasonNow(context.Background()); !strings.Contains(reason, "mismatch") {
		t.Fatalf("want the mismatch refusal, got %q", reason)
	}
	if signer.signCount() != before {
		t.Fatal("the gate attested again to cure a mismatch")
	}
}

// Asking on resume when nothing is due does not sign.
func TestRefreshIfDueSignsOnlyWhenHalfACadenceHasPassed(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := signer.signCount()
	clocks.sleep(r.cadence/2 - time.Second)
	if err := r.RefreshIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signer.signCount() != before {
		t.Fatal("renewed before half a cadence")
	}
	clocks.sleep(time.Second)
	if err := r.RefreshIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signer.signCount() != before+1 {
		t.Fatal("not renewed at half a cadence")
	}
}

// slowSigner takes its time, as hardware may.
type slowSigner struct {
	*failingSigner
	delay time.Duration
}

func (s slowSigner) Sign(data []byte) ([]byte, error) {
	time.Sleep(s.delay)
	return s.failingSigner.Sign(data)
}

// Sign-ins that arrive together on a stale record make one signature: each
// that waited its turn finds the record already renewed.
func TestSignInsArrivingTogetherRenewOnce(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.signer = slowSigner{failingSigner: signer, delay: 20 * time.Millisecond}
	clocks.sleep(r.cadence + time.Second)
	gate := NewTrustGate(r, nil)
	before := signer.signCount()

	var wg sync.WaitGroup
	refused := make(chan string, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if reason := gate.BlockedReasonNow(context.Background()); reason != "" {
				refused <- reason
			}
		}()
	}
	wg.Wait()
	close(refused)
	for reason := range refused {
		t.Fatalf("a sign-in was refused: %s", reason)
	}
	if n := signer.signCount() - before; n != 1 {
		t.Fatalf("ten sign-ins together made %d signatures, want 1", n)
	}
}

// Hardware that does not answer does not hold a sign-in open: the gate waits
// its limit and refuses as stale.
func TestTheGateDoesNotWaitForeverOnTheHardware(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.signer = slowSigner{failingSigner: signer, delay: 2 * time.Second}
	clocks.sleep(r.cadence + time.Second)
	old := gateWaitsForAttestation
	gateWaitsForAttestation = 50 * time.Millisecond
	t.Cleanup(func() { gateWaitsForAttestation = old })

	start := time.Now()
	reason := NewTrustGate(r, nil).BlockedReasonNow(context.Background())
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("the sign-in waited %s for the hardware", waited)
	}
	if !strings.Contains(reason, "stale") {
		t.Fatalf("want a stale refusal while the hardware is slow, got %q", reason)
	}
	// Let the slow signature finish before the test's directory goes.
	r.attesting.Lock()
	r.attesting.Unlock()
}

// A record that cannot be saved is a failure the owner hears of, and the
// run of failures is named by the record on disk, not the unsaved one.
func TestARecordThatCannotBeSavedIsReportedAsAFailure(t *testing.T) {
	clocks := newTwoClocks()
	dir := t.TempDir()
	bin := filepath.Join(dir, "agent")
	if err := os.WriteFile(bin, []byte("save-test-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	reg.Register("go_backend", fileHasher(bin))
	var gotReason string
	var gotSaved time.Time
	calls := 0
	r := NewRunner(RunnerConfig{DataDir: dir, Signer: newSoftwareSigner(dir), Registry: reg,
		OnFailure: func(reason string, saved time.Time) { calls++; gotReason, gotSaved = reason, saved }})
	r.now = clocks.now
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved := r.Record().SignedAt

	// Where the record is kept becomes a directory, so it cannot be written.
	if err := os.Remove(r.statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.statePath, "blocked"), 0700); err != nil {
		t.Fatal(err)
	}
	clocks.sleep(time.Hour)
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("an attestation that could not be saved was reported as made")
	}
	if calls != 1 || !strings.Contains(gotReason, "saving the attestation") {
		t.Fatalf("owner told %d times, reason %q", calls, gotReason)
	}
	if !gotSaved.Equal(saved) {
		t.Fatalf("the run of failures is named by %s, want the saved record's %s", gotSaved, saved)
	}
	if f := r.Freshness(); f.LastFailure == "" {
		t.Fatal("freshness does not say the last attempt failed")
	}
}

// A record signed in the future (the clock was moved back) is renewed, not
// trusted until the clock catches up.
func TestARecordFromTheFutureIsRenewed(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	clocks.sleep(-48 * time.Hour)
	before := signer.signCount()
	if err := r.RefreshIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signer.signCount() != before+1 || !r.Record().SignedAt.Equal(clocks.now()) {
		t.Fatal("a record dated two days ahead was not renewed")
	}
}

// An Identity Agent whose hardware has never signed refuses sign-ins without
// saying what its hardware reported: that is the owner's, and the refusal goes
// to whoever asked.
func TestARefusalWithNoRecordDoesNotCarryTheHardwaresError(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, told := runnerOnTwoClocks(t, clocks)
	signer.setFailing(true)
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("a failing signer made a record")
	}
	reason := NewTrustGate(r, nil).BlockedReasonNow(context.Background())
	if reason == "" {
		t.Fatal("an Identity Agent that never attested let a sign-in through")
	}
	if strings.Contains(reason, "the secure hardware did not answer") {
		t.Fatalf("the refusal carries the hardware's error: %q", reason)
	}
	if f := r.Freshness(); !strings.Contains(f.LastFailure, "the secure hardware did not answer") {
		t.Fatalf("the owner's freshness does not say why: %q", f.LastFailure)
	}
	if len(told.all()) != 1 {
		t.Fatal("the owner was not told")
	}
}

// Hardware that never answers holds one renewal, however many sign-ins ask.
func TestSignInsWaitingOnStalledHardwareShareOneRenewal(t *testing.T) {
	clocks := newTwoClocks()
	r, signer, _ := runnerOnTwoClocks(t, clocks)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.signer = slowSigner{failingSigner: signer, delay: 500 * time.Millisecond}
	clocks.sleep(r.cadence + time.Second)
	old := gateWaitsForAttestation
	gateWaitsForAttestation = 10 * time.Millisecond
	t.Cleanup(func() { gateWaitsForAttestation = old })
	gate := NewTrustGate(r, nil)
	before := signer.signCount()
	for i := 0; i < 5; i++ {
		gate.BlockedReasonNow(context.Background())
	}
	r.attesting.Lock() // the one renewal under way finishes
	r.attesting.Unlock()
	if n := signer.signCount() - before; n != 1 {
		t.Fatalf("five sign-ins on stalled hardware started %d signatures, want 1", n)
	}
}
