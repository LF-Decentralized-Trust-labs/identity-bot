package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"identity-agent-core/endpoint"
	"identity-agent-core/login"
)

// An Ask this core makes is signed in one place, signAsk, and either comes
// back signed or not at all: there is no path that hands out the Ask unsigned
// because adding the signature failed.

func TestAnAskIsSignedOrRefusedNeverHandedOutUnsigned(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	unsigned := []byte(`{"v":"ASK1","t":2,"signer_oobi":"https://agent.example/public/oobi/EAsker"}`)
	signed, err := signAsk(unsigned, seed)
	if err != nil {
		t.Fatalf("signAsk: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(signed, &m); err != nil {
		t.Fatal(err)
	}
	sig, _ := m["sig"].(string)
	if sig == "" {
		t.Fatalf("the Ask came back with no signature: %s", signed)
	}
	if ok, err := login.VerifyAsk(signed, sig, pub); err != nil || !ok {
		t.Fatalf("the Ask's own signature does not verify: ok=%v err=%v", ok, err)
	}
	delete(m, "sig")
	if again, _ := json.Marshal(m); string(again) != mustCanonical(t, unsigned) {
		t.Fatalf("signing changed what the Ask says:\n got %s\nwant %s", again, unsigned)
	}

	// JSON null is not an Ask. It is refused, not signed and not a panic.
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("signAsk(null) panicked: %v", p)
			}
		}()
		if out, err := signAsk([]byte(`null`), seed); err == nil {
			t.Fatalf("signAsk(null) gave %s; it must be refused", out)
		}
	}()
}

// An overlay's Ask is signed the same way, with a seed or with a key it holds
// only as a signer, and is never handed back unsigned.
func TestAnOverlaySignsAnAskAsTheCoreDoes(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	unsigned := []byte(`{"v":"ASK1","t":3,"signer_oobi":"https://agent.example/public/oobi/EAsker"}`)
	bySeed, err := SignAsk(unsigned, seed)
	if err != nil {
		t.Fatal(err)
	}
	ours, _ := signAsk(unsigned, seed)
	if string(bySeed) != string(ours) {
		t.Fatalf("an overlay's Ask is signed differently from the core's:\n%s\n%s", bySeed, ours)
	}
	byKey, err := SignAskWith(unsigned, func(canonical string) (string, error) {
		return login.SignAsk([]byte(canonical), seed)
	})
	if err != nil || string(byKey) != string(ours) {
		t.Fatalf("signing through a signer differs from signing with the seed: %v\n%s\n%s", err, byKey, ours)
	}
	if out, err := SignAskWith(unsigned, func(string) (string, error) { return "", errors.New("the key is not here") }); err == nil {
		t.Fatalf("a signer that fails gave an Ask back: %s", out)
	}
	if out, err := SignAskWith([]byte(`null`), func(string) (string, error) { return "a sig", nil }); err == nil {
		t.Fatalf("null was signed: %s", out)
	}
}

func mustCanonical(t *testing.T, ask []byte) string {
	t.Helper()
	b, err := login.CanonicalAskBody(ask)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestNoAskIsSignedByHandOutsideSignAsk reads this package's source: a second
// hand-written way to sign an Ask is how one came to keep an Ask unsigned when
// adding its signature failed. Every file is read, so a new one is checked
// without being listed.
func TestNoAskIsSignedByHandOutsideSignAsk(t *testing.T) {
	// Signing an Ask is reading its canonical body, signing it and adding
	// "sig". Adding "sig" anywhere else is a second way, in a test too; a test
	// may sign a payload that is not served as an Ask (a vouch, say).
	byHand := regexp.MustCompile(`\bSignAsk\(|\binjectSig\(|\bCanonicalAskBody\(`)
	byHandInATest := regexp.MustCompile(`\binjectSig\(`)
	// The address an owner's device is pointed at is found one way too.
	addressByHand := regexp.MustCompile(`publicURL\s*=\s*s\.getPublicURL\(r\)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		// The one place, the overlay's entry points to it, and this file.
		if f == "ask_sign_layer.go" || f == "extension.go" || f == "an_ask_is_signed_one_way_test.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			signs := byHand
			if strings.HasSuffix(f, "_test.go") {
				signs = byHandInATest
			}
			if signs.MatchString(line) {
				t.Errorf("%s:%d signs an Ask by hand; call signAsk", f, i+1)
			}
			if addressByHand.MatchString(line) {
				t.Errorf("%s:%d finds the public address by hand; call whereAnOwnersDeviceAnswers", f, i+1)
			}
		}
	}
}

// TestTheAddressAnAskNamesIsTheEndpointFirst: the endpoint this Identity Agent
// has been given comes before the address the request came by, and no
// trailing slash is kept (an Ask's URL adds "/i/{token}" to it).
func TestTheAddressAnAskNamesIsTheEndpointFirst(t *testing.T) {
	r := httptest.NewRequest("POST", "https://came-by.example/api/ask/create", nil)
	if got := (&CoreServer{}).whereAnOwnersDeviceAnswers(r); got != "https://came-by.example" {
		t.Fatalf("with no endpoint service it answers %q, want the address the request came by", got)
	}
	s := &CoreServer{EndpointService: endpoint.New(nil, 0)}
	s.EndpointService.SetOverrideURL("https://agent.example/")
	if got := s.whereAnOwnersDeviceAnswers(r); got != "https://agent.example" {
		t.Fatalf("with an endpoint it answers %q, want the endpoint without its trailing slash", got)
	}
}
