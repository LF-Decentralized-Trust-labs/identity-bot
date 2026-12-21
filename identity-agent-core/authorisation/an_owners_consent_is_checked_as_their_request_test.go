package authorisation

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
)

// anAskDigest stands for the digest of the Ask an owner was shown. Check does
// not rebuild it: the Ask is not in the credential.
var anAskDigest = iacrypto.Blake3QB64Must([]byte("the Ask the owner was shown"))

// consentGrant is an AI agent's grant issued on the owner's consent: the
// IA-CONSENT-V1 string over the capabilities request, for target, signed by
// seed.
func consentGrant(t *testing.T, w *world, target string, seed []byte) []byte {
	t.Helper()
	signed := strings.Join([]string{"IA-CONSENT-V1", target, "PUT", "/api/mcp/agents/agent-1/capabilities",
		ago(time.Minute).Format(time.RFC3339), iacrypto.Blake3QB64Must([]byte(capBody)), anAskDigest}, "\n")
	sig, err := login.SignString(signed, seed)
	if err != nil {
		t.Fatal(err)
	}
	asked, _ := Asked(capBody)
	req := map[string]interface{}{"kind": "owner", "signer": "EOwner0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZab", "signed": signed, "signature": sig, "asked": asked}
	acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
		"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{"system.info.read"}, "request": req, "about": "agent-1",
	}, nil)
	return acdc
}

// A credential issued on the owner's consent from their own device is checked
// as an owner's request is: signed by the owner's key, for the issuer, over
// the body kept.
func TestAnOwnersConsentForTheIssuerPasses(t *testing.T) {
	w := newWorld(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := Check(Input{Credential: consentGrant(t, w, org, priv.Seed()), OwnerKey: iacrypto.VerkeyQB64(pub),
		Body: capBody, HaveBody: true}); err != nil {
		t.Fatalf("the owner's consent was refused: %v", err)
	}
}

func TestAnOwnersConsentGivenForAnotherIdentityAgentAuthorisesNothingHere(t *testing.T) {
	w := newWorld(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	err := Check(Input{Credential: consentGrant(t, w, "EAnotherIdentityAgent0123456789ABCDEFGHIJKLM", priv.Seed()),
		OwnerKey: iacrypto.VerkeyQB64(pub), Body: capBody, HaveBody: true})
	if err == nil || !strings.Contains(err.Error(), "not for the issuer") {
		t.Fatalf("a consent signed for another Identity Agent was answered %v", err)
	}
}

func TestAConsentSignedByAnotherKeyAuthorisesNothing(t *testing.T) {
	w := newWorld(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	err := Check(Input{Credential: consentGrant(t, w, org, other.Seed()), OwnerKey: iacrypto.VerkeyQB64(pub),
		Body: capBody, HaveBody: true})
	if err == nil || !strings.Contains(err.Error(), "not signed by the identity's key") {
		t.Fatalf("a consent signed by another key was answered %v", err)
	}
}

// The consent is bound to the body the owner was shown, as an owner's request
// is to the body it signed.
func TestAConsentIsToTheBodyTheOwnerWasShown(t *testing.T) {
	w := newWorld(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	err := Check(Input{Credential: consentGrant(t, w, org, priv.Seed()), OwnerKey: iacrypto.VerkeyQB64(pub),
		Body: `{"capabilities":["system.info.read","agent.create"]}`, HaveBody: true})
	if err == nil {
		t.Fatal("a consent was taken as authorising a body other than the one signed")
	}
}
