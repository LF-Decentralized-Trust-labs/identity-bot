package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/secureenclave"
)

// signerThatFails is secure hardware that will not sign.
type signerThatFails struct{}

func (signerThatFails) Available() bool            { return true }
func (signerThatFails) Platform() string           { return "software" }
func (signerThatFails) Label() string              { return "a signer that fails" }
func (signerThatFails) PublicKey() ([]byte, error) { return make([]byte, ed25519.PublicKeySize), nil }
func (signerThatFails) Sign([]byte) ([]byte, error) {
	return nil, errors.New("the secure hardware did not answer")
}

// A self-attestation that fails is put in front of the owner with its reason,
// through the runner the server makes, and only once while it keeps failing.
func TestAFailedSelfAttestationIsPutInFrontOfTheOwner(t *testing.T) {
	s := agentWithNoIdentity(t)
	s.AttestationRunner = s.newAttestationRunner(s.DataDir, signerThatFails{})

	for i := 0; i < 3; i++ {
		if err := s.AttestationRunner.RunOnce(context.Background()); err == nil {
			t.Fatal("a signer that fails produced an attestation")
		}
	}
	// The core restarted (as a phone may do on each resume) and still fails:
	// still the one notification.
	s.AttestationRunner = s.newAttestationRunner(s.DataDir, signerThatFails{})
	_ = s.AttestationRunner.RunOnce(context.Background())

	notes, err := s.DataStore.GetNotifications("unread", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 {
		t.Fatalf("the owner should be told once while it keeps failing, restarts included; found %d notifications", len(notes))
	}
	n := notes[0]
	if n.Severity != "warning" {
		t.Fatalf("severity = %q, want warning", n.Severity)
	}
	if !strings.Contains(n.Body, "the secure hardware did not answer") {
		t.Fatalf("the notification does not say why: %q", n.Body)
	}
	if !strings.Contains(n.Body, "24 hours") {
		t.Fatalf("the notification does not say when sign-ins stop: %q", n.Body)
	}
}

// The app's shell asks for a renewal when it returns to the foreground. Only
// the owner may ask.
func TestTheOwnersAppCanAskForARenewalAndNobodyElseCan(t *testing.T) {
	s := agentWithNoIdentity(t)
	s.AttestationRunner = s.newAttestationRunner(s.DataDir, secureenclave.NewSoftwareSigner(s.DataDir))
	s.router = s.buildRouter()

	if code := asStranger(t, s, http.MethodPost, "/api/security/attestation/refresh", ""); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("a stranger asked for a renewal and got %d", code)
	}
	code, out := asOwner(t, s, http.MethodPost, "/api/security/attestation/refresh", "")
	if code != http.StatusOK {
		t.Fatalf("owner's renewal answered %d: %v", code, out)
	}
	if out["status"] != "fresh" {
		t.Fatalf("with no record yet, a renewal should make one; freshness = %v", out)
	}
}
