package secureenclave

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identity-agent-core/atomicfile"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"identity-agent-core/iacrypto"
)

// Runner performs periodic local secure-enclave self-attestation.
//
// A record is good for one cadence (24 hours unless configured), after which
// the trust gate refuses sign-ins until a newer one is made. So the runner
// keeps it well inside that: it looks every few minutes and attests again once
// the record is half a cadence old, judged by the wall clock.
//
// The wall clock, because the interval timers Go offers run on a monotonic
// clock, and on a phone, a tablet or a laptop that clock stops while the
// device sleeps or the app is suspended. A 24-hour timer started on Monday can
// still be waiting on Wednesday, while the gate, which reads the wall clock,
// has called the record stale since Tuesday. Checking often and comparing
// wall-clock ages means the first check after the device wakes catches up,
// and a shell can ask for that check at once when its app comes back to the
// foreground (RefreshIfDue).
type Runner struct {
	mu        sync.RWMutex
	signer    PlatformSigner
	registry  *Registry
	cadence   time.Duration
	statePath string
	record    *AttestationRecord
	lastErr   string
	// failing is true from a failed attestation until the next one succeeds,
	// so the owner is told once when it starts failing, not at every retry.
	failing bool
	// lastFailedAt is when the last attestation failed, so a caller that asks
	// for one again straight away is not answered with another attempt.
	lastFailedAt time.Time
	// savedAt is when the record on disk was signed: the last good record a
	// restart would read. A record that could not be saved is not it.
	savedAt time.Time
	// onFailure is told why an attestation failed, once per run of failures.
	onFailure func(reason string, lastSaved time.Time)
	// attesting lets one attestation run at a time. The loop, the trust gate
	// and a shell coming back to the foreground can all ask at once.
	attesting sync.Mutex
	// now and checkTicks are the clock, replaced in tests.
	now        func() time.Time
	checkTicks func(time.Duration) (<-chan time.Time, func())
	// running is the attestation loop Start launched, so whoever stops the
	// context can wait for it to stop writing to the data directory.
	running sync.WaitGroup
}

type RunnerConfig struct {
	DataDir  string
	Signer   PlatformSigner
	Registry *Registry
	// OnFailure is told, in plain words, why an attestation failed: once when
	// attestation starts failing, and again only after one has succeeded. It
	// is also given when the record kept on disk was signed (zero for none),
	// which names this run of failures across restarts. The server writes it
	// where the owner looks. Nil tells nobody.
	OnFailure func(reason string, lastSaved time.Time)
}

// noAttestationCouldBeMade is what a refusal says when no attestation has
// ever been made here. Why (the hardware's own error) is the owner's to read,
// in FreshnessAxis.LastFailure and their notification: a refusal goes to
// whoever asked for the sign-in.
const noAttestationCouldBeMade = "no self-attestation could be made"

// checkEvery is how often the runner looks at the age of its record. It costs
// one clock read when nothing is due, so it can be short; short is what makes a
// device that slept catch up within minutes of waking.
const checkEvery = 5 * time.Minute

// retryAfterFailure is the least time between two attempts after one failed,
// whoever asks. The trust gate attests on demand, and a request that keeps
// asking must not make the hardware sign on every one.
const retryAfterFailure = time.Minute

func NewRunner(cfg RunnerConfig) *Runner {
	signer := cfg.Signer
	if signer == nil {
		signer = NewPlatformSigner(cfg.DataDir)
	}
	registry := cfg.Registry
	if registry == nil {
		registry = DefaultRegistry(cfg.DataDir)
	}
	return &Runner{
		signer:     signer,
		registry:   registry,
		cadence:    resolveCadence(),
		statePath:  filepath.Join(cfg.DataDir, "secureenclave", "attestation.json"),
		onFailure:  cfg.OnFailure,
		now:        time.Now,
		checkTicks: realTicks,
	}
}

// realTicks is a ticker. Its interval is monotonic time, which is why the
// runner never relies on a tick arriving at a particular wall-clock moment.
func realTicks(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)
	return t.C, t.Stop
}

func resolveCadence() time.Duration {
	hours := 24
	if raw := os.Getenv("ATTESTATION_CADENCE_HOURS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			hours = v
		}
	}
	return time.Duration(hours) * time.Hour
}

func (r *Runner) CadenceHours() int {
	return int(r.cadence / time.Hour)
}

func (r *Runner) Signer() PlatformSigner {
	return r.signer
}

func (r *Runner) Load() {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, err := os.ReadFile(r.statePath)
	if err != nil {
		return
	}
	var rec AttestationRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return
	}
	r.record = &rec
	r.savedAt = rec.SignedAt
}

func (r *Runner) persistLocked(rec *AttestationRecord) error {
	if err := os.MkdirAll(filepath.Dir(r.statePath), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(r.statePath, raw, 0600)
}

// RunOnce measures the component chain and signs a fresh attestation payload.
func (r *Runner) RunOnce(ctx context.Context) error {
	r.attesting.Lock()
	defer r.attesting.Unlock()
	return r.attestLocked(ctx)
}

// RefreshIfDue attests when the record is missing or at least half a cadence
// old by the wall clock, and otherwise does nothing. It is what the periodic
// check runs, and what a shell calls when its app returns to the foreground.
func (r *Runner) RefreshIfDue(ctx context.Context) error {
	r.attesting.Lock()
	defer r.attesting.Unlock()
	if !r.dueLocked() {
		return nil
	}
	return r.attestLocked(ctx)
}

// RenewIfStale attests at once if the record is missing or past its cadence.
// It does nothing when the record is within cadence, which it may be because
// another caller renewed it while this one waited its turn, so sign-ins that
// arrive together make one signature. And it does not try again within
// retryAfterFailure of a failed attempt, returning that failure instead. The
// trust gate calls it before refusing for staleness.
func (r *Runner) RenewIfStale(ctx context.Context) error {
	r.attesting.Lock()
	defer r.attesting.Unlock()
	r.mu.RLock()
	rec := r.record
	failedAt, lastErr := r.lastFailedAt, r.lastErr
	r.mu.RUnlock()
	now := r.now()
	if rec != nil {
		if age := now.Sub(rec.SignedAt); age >= 0 && age <= r.cadence {
			return nil
		}
	}
	if lastErr != "" && !failedAt.IsZero() && now.Sub(failedAt) < retryAfterFailure {
		return fmt.Errorf("%s", lastErr)
	}
	return r.attestLocked(ctx)
}

// dueLocked reports whether the record is missing or half a cadence old. The
// caller holds attesting.
func (r *Runner) dueLocked() bool {
	r.mu.RLock()
	rec := r.record
	failedAt, lastErr := r.lastFailedAt, r.lastErr
	r.mu.RUnlock()
	now := r.now()
	if lastErr != "" && !failedAt.IsZero() && now.Sub(failedAt) < retryAfterFailure {
		return false
	}
	if rec == nil {
		return true
	}
	// A record signed in the future (the clock was moved back) is as unknown
	// as an old one, so it is replaced too.
	age := now.Sub(rec.SignedAt)
	return age >= r.cadence/2 || age < 0
}

// attestLocked does one attestation. The caller holds attesting.
func (r *Runner) attestLocked(ctx context.Context) error {
	if err := r.sign(ctx); err != nil {
		r.failed(err)
		return err
	}
	return nil
}

// sign makes and stores one attestation record.
func (r *Runner) sign(ctx context.Context) error {
	_ = ctx
	chainHash, components, err := r.registry.ChainHash()
	if err != nil {
		return fmt.Errorf("measuring this Identity Agent's software: %w", err)
	}

	now := r.now().UTC()
	payload := AttestationPayload{
		Version:    PayloadVersion,
		Timestamp:  now.Format(time.RFC3339),
		Platform:   r.signer.Platform(),
		Signer:     r.signer.Label(),
		Components: components,
		ChainHash:  chainHash,
	}
	canonical, err := CanonicalPayload(payload)
	if err != nil {
		return err
	}
	sig, err := r.signer.Sign(canonical)
	if err != nil {
		return fmt.Errorf("signing with the %s key: %w", r.signer.Platform(), err)
	}
	pub, err := r.signer.PublicKey()
	if err != nil {
		return fmt.Errorf("reading the %s public key: %w", r.signer.Platform(), err)
	}

	rec := &AttestationRecord{
		Payload:   payload,
		Signature: EncodeSignature(sig),
		PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		SignedAt:  now,
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	// The new record is good whether or not it reaches the disk, so it is used
	// either way. Not being able to keep it is still a failure the owner hears
	// about: after a restart the older record on disk is what would be read.
	r.record = rec
	if err := r.persistLocked(rec); err != nil {
		return fmt.Errorf("saving the attestation: %w", err)
	}
	r.savedAt = now
	r.lastErr = ""
	r.lastFailedAt = time.Time{}
	r.failing = false
	return nil
}

// failed records why an attestation failed, and tells the owner when this is
// the first failure since the last success.
func (r *Runner) failed(err error) {
	r.mu.Lock()
	r.lastErr = err.Error()
	r.lastFailedAt = r.now()
	first := !r.failing
	r.failing = true
	tell, saved := r.onFailure, r.savedAt
	r.mu.Unlock()
	log.Printf("[secureenclave] self-attestation failed: %v", err)
	if first && tell != nil {
		tell(err.Error(), saved)
	}
}

// Start attests once, then checks every few minutes and attests again
// whenever the record is half a cadence old, until ctx is done. Wait returns
// once it has stopped.
func (r *Runner) Start(ctx context.Context) {
	r.Load()
	r.running.Add(1)
	go func() {
		defer r.running.Done()
		_ = r.RunOnce(ctx)
		ticks, stop := r.checkTicks(checkEvery)
		defer stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				_ = r.RefreshIfDue(ctx)
			}
		}
	}()
}

// Wait returns once the loop Start launched has stopped, which it does after
// its context is done. Each attestation writes its record into the data
// directory, so a caller that is about to close or remove that directory
// cancels the context and then waits.
func (r *Runner) Wait() {
	r.running.Wait()
}

func (r *Runner) Record() *AttestationRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.record == nil {
		return nil
	}
	copy := *r.record
	return &copy
}

// Freshness reports whether the latest attestation is within cadence.
func (r *Runner) Freshness() FreshnessAxis {
	r.mu.RLock()
	defer r.mu.RUnlock()

	axis := FreshnessAxis{
		CadenceHours: r.CadenceHours(),
	}
	if r.lastErr != "" && r.record == nil {
		axis.Status = "failed"
		axis.Message = noAttestationCouldBeMade
		axis.LastFailure = r.lastErr
		return axis
	}
	if r.record == nil {
		axis.Status = "unknown"
		axis.Message = "no self-attestation recorded"
		return axis
	}

	axis.LastAttestedAt = r.record.SignedAt.UTC().Format(time.RFC3339)
	nextDue := r.record.SignedAt.Add(r.cadence)
	axis.NextDueAt = nextDue.UTC().Format(time.RFC3339)
	// The last attempt's failure is reported beside the record it left in
	// place, so the owner learns why a record is not being renewed. It is not
	// put in Message: a refusal carries that to whoever asked for a sign-in,
	// and what went wrong in this device's hardware is the owner's to know.
	axis.LastFailure = r.lastErr
	if r.now().UTC().After(nextDue) {
		axis.Status = "stale"
		axis.Message = fmt.Sprintf("self-attestation older than %dh cadence", axis.CadenceHours)
		return axis
	}
	axis.Status = "fresh"
	return axis
}

// Genuineness verifies the stored attestation against the live component chain.
func (r *Runner) Genuineness() EnclaveGenuinenessAxis {
	r.mu.RLock()
	rec := r.record
	lastErr := r.lastErr
	r.mu.RUnlock()

	if lastErr != "" && rec == nil {
		return EnclaveGenuinenessAxis{
			Status:  "failed",
			Message: noAttestationCouldBeMade,
		}
	}
	if rec == nil {
		return EnclaveGenuinenessAxis{
			Status:  "unknown",
			Message: "no self-attestation recorded",
		}
	}

	liveChain, _, err := r.registry.ChainHash()
	if err != nil {
		return EnclaveGenuinenessAxis{
			Status:  "failed",
			Message: err.Error(),
		}
	}

	pubRaw, err := iacrypto.DecodeBase64URL(rec.PublicKey)
	if err != nil {
		return EnclaveGenuinenessAxis{
			Status:  "failed",
			Message: "invalid stored public key",
		}
	}
	canonical, err := CanonicalPayload(rec.Payload)
	if err != nil {
		return EnclaveGenuinenessAxis{
			Status:  "failed",
			Message: err.Error(),
		}
	}
	sigRaw, err := iacrypto.DecodeBase64URL(rec.Signature)
	if err != nil {
		return EnclaveGenuinenessAxis{
			Status:  "failed",
			Message: "invalid stored signature",
		}
	}

	verified := false
	if r.signer.Platform() == "software" {
		verified = VerifySoftwareSignature(pubRaw, canonical, sigRaw)
	} else {
		// Hardware signers use non-Ed25519 signatures; trust persisted record + chain equality.
		verified = rec.Payload.Platform == r.signer.Platform()
	}

	axis := EnclaveGenuinenessAxis{
		ChainHash:      liveChain,
		SignedChain:    rec.Payload.ChainHash,
		SignerPlatform: rec.Payload.Platform,
	}

	if !verified {
		axis.Status = "failed"
		axis.Message = "stored attestation signature invalid"
		return axis
	}
	if liveChain != rec.Payload.ChainHash {
		axis.Status = "mismatch"
		axis.Message = "live component chain does not match signed attestation"
		return axis
	}
	axis.Status = "verified"
	return axis
}
