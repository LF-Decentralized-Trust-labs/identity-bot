package secureenclave

import (
	"context"
	"fmt"
	"sync"
	"time"

	"identity-agent-core/update"
)

// TrustGate combines genuineness (hard gate) and freshness (hard gate).
// Currency is warn-only via CurrencyWarning().
type TrustGate struct {
	runner      *Runner
	attestation *update.Attestation
	// renewing is closed when the renewal BlockedReasonNow started finishes.
	// Requests that arrive meanwhile wait on it rather than each starting
	// their own, so hardware that never answers holds one goroutine, not one
	// per request.
	renewMu  sync.Mutex
	renewing chan struct{}
}

func NewTrustGate(runner *Runner, attestation *update.Attestation) *TrustGate {
	return &TrustGate{runner: runner, attestation: attestation}
}

// AllowsTrustOperations reports whether peer-trust operations may proceed.
func (tg *TrustGate) AllowsTrustOperations() bool {
	return tg.TrustBlockedReason() == ""
}

// TrustBlockedReason returns a non-empty reason when trust operations must be blocked.
func (tg *TrustGate) TrustBlockedReason() string {
	reason, _ := tg.blockedReason()
	return reason
}

// BlockedReasonNow is the check made at the moment of a trust operation, such
// as approving a sign-in. When the only thing wrong is a record past its
// cadence, it attests once more and checks again, so a device that has not had
// the chance to (one that slept, or an app that was suspended) is not refused
// for it. Anything else that blocks trust is returned as it stands: a fresh
// attestation cannot cure a mismatched component, and is not asked to.
//
// A refresh that fails is not retried for a minute, so a caller that keeps
// asking does not make the hardware sign each time. Why it failed is the
// owner's to read (FreshnessAxis.LastFailure, and their notification), not
// part of the refusal.
//
// It waits at most gateWaitsForAttestation for the hardware. A signer that
// takes longer is left to finish (the next request finds the record renewed),
// and this request is refused as stale rather than held open.
func (tg *TrustGate) BlockedReasonNow(ctx context.Context) string {
	reason, staleOnly := tg.blockedReason()
	if !staleOnly {
		return reason
	}
	done := tg.renewal(context.WithoutCancel(ctx))
	select {
	case <-done:
	case <-time.After(gateWaitsForAttestation):
	case <-ctx.Done():
	}
	reason, _ = tg.blockedReason()
	return reason
}

// renewal starts a renewal, or returns the one already under way.
func (tg *TrustGate) renewal(ctx context.Context) <-chan struct{} {
	tg.renewMu.Lock()
	defer tg.renewMu.Unlock()
	if tg.renewing != nil {
		return tg.renewing
	}
	done := make(chan struct{})
	tg.renewing = done
	go func() {
		_ = tg.runner.RenewIfStale(ctx)
		tg.renewMu.Lock()
		tg.renewing = nil
		tg.renewMu.Unlock()
		close(done)
	}()
	return done
}

// gateWaitsForAttestation bounds how long a sign-in waits for the hardware to
// renew a stale record. Signing takes well under a second when the hardware
// answers at all.
var gateWaitsForAttestation = 10 * time.Second

// blockedReason is TrustBlockedReason, and whether the record being past its
// cadence is the only reason.
func (tg *TrustGate) blockedReason() (reason string, staleOnly bool) {
	if tg.attestation != nil {
		g := tg.attestation.Genuineness()
		if g.Status == "mismatch" {
			if g.Message != "" {
				return fmt.Sprintf("code-plane genuineness mismatch: %s", g.Message), false
			}
			return "code-plane genuineness mismatch", false
		}
		// Hard-gate only when a signed manifest publishes an expected blake3_256.
		if g.ExpectedBlake3_256 != "" && g.Status != "verified" {
			if g.Message != "" {
				return fmt.Sprintf("code-plane genuineness %s: %s", g.Status, g.Message), false
			}
			return fmt.Sprintf("code-plane genuineness %s", g.Status), false
		}
	}
	if tg.runner != nil {
		enc := tg.runner.Genuineness()
		if enc.Status == "mismatch" || enc.Status == "failed" {
			if enc.Message != "" {
				return fmt.Sprintf("enclave genuineness %s: %s", enc.Status, enc.Message), false
			}
			return fmt.Sprintf("enclave genuineness %s", enc.Status), false
		}
		f := tg.runner.Freshness()
		if f.Status == "stale" || f.Status == "failed" {
			stale := f.Status == "stale"
			if f.Message != "" {
				return fmt.Sprintf("attestation freshness %s: %s", f.Status, f.Message), stale
			}
			return fmt.Sprintf("attestation freshness %s", f.Status), stale
		}
	}
	return "", false
}

// CurrencyWarning returns a non-empty warning when versions are behind manifest.
func (tg *TrustGate) CurrencyWarning() string {
	if tg.attestation == nil {
		return ""
	}
	c := tg.attestation.Currency()
	if c.Status == "outdated" {
		if c.Message != "" {
			return c.Message
		}
		return fmt.Sprintf("installed %s behind manifest %s", c.InstalledVersion, c.LatestVersion)
	}
	return ""
}

// State exposes the combined trust axes for APIs.
type State struct {
	CodeGenuineness    update.GenuinenessAxis `json:"code_genuineness"`
	EnclaveGenuineness EnclaveGenuinenessAxis `json:"enclave_genuineness"`
	Freshness          FreshnessAxis          `json:"freshness"`
	Currency           update.CurrencyAxis    `json:"currency"`
	TrustAllowed       bool                   `json:"trust_allowed"`
	TrustBlockedReason string                 `json:"trust_blocked_reason,omitempty"`
	CurrencyWarning    string                 `json:"currency_warning,omitempty"`
}

func (tg *TrustGate) State() State {
	st := State{
		TrustAllowed:       tg.AllowsTrustOperations(),
		TrustBlockedReason: tg.TrustBlockedReason(),
		CurrencyWarning:    tg.CurrencyWarning(),
	}
	if tg.attestation != nil {
		st.CodeGenuineness = tg.attestation.Genuineness()
		st.Currency = tg.attestation.Currency()
	}
	if tg.runner != nil {
		st.EnclaveGenuineness = tg.runner.Genuineness()
		st.Freshness = tg.runner.Freshness()
	}
	return st
}
