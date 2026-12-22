package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"identity-agent-core/agentmessage"
	"identity-agent-core/iacrypto"
	"identity-agent-core/trail"
)

// anAssertionWith wraps a signature and authenticator data as an assertion.
func anAssertionWith(sig, authData []byte) []byte {
	head := func(major byte, n int) []byte {
		if n < 24 {
			return []byte{major<<5 | byte(n)}
		}
		return []byte{major<<5 | 24, byte(n)}
	}
	out := head(5, 2)
	for _, kv := range []struct {
		k string
		v []byte
	}{{"signature", sig}, {"authenticatorData", authData}} {
		out = append(out, head(3, len(kv.k))...)
		out = append(out, kv.k...)
		out = append(out, head(2, len(kv.v))...)
		out = append(out, kv.v...)
	}
	return out
}

// theOtherSignature is the second valid ECDSA signature every signature has:
// the same r, and the curve's order less s.
func theOtherSignature(t *testing.T, der []byte) []byte {
	t.Helper()
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		t.Fatalf("the signature does not parse: %v", err)
	}
	sig.S = new(big.Int).Sub(elliptic.P256().Params().N, sig.S)
	out, err := asn1.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An Apple App Attest key's counter is held to Apple's rule: an assertion is
// accepted only when its counter is greater than the last one accepted from
// the key. So an assertion that was accepted does not work again, in the bytes
// it came in or with its signature's other form, and a restart does not change
// that.
func TestAnAppleKeysAssertionIsAcceptedOnlyWhileItsCounterRises(t *testing.T) {
	iw := anInstalledAppsWorld(t, []string{"browser", "installed_app"}, nil)
	iw.said.Platform = "apple"
	iw.signedIn(t)
	const program = "TEAM123456.org.example.portal"
	person, _ := iw.org.browserKeys().Whose(theWebsite, iw.key, time.Now())
	roster := keysSpeakingAt{s: iw.org, asset: theWebsite}
	id, err := iacrypto.MachineAIDForKey(elliptic.Marshal(elliptic.P256(), iw.pub.X, iw.pub.Y))
	if err != nil {
		t.Fatal(err)
	}
	verkey := aMachineVerkeyOf(t, iw.pub)
	statement := func(message string) agentmessage.PersonStatement {
		return agentmessage.PersonStatement{
			Agent: iw.org.thisIdentityAgentsIdentifier(), Conversation: "c1", MessageID: message,
			Kind: agentmessage.PersonKindMessage, From: person, Signer: id, To: "Eagent1",
			Nonce: "nonce-0123456789abcdef" + message, Time: time.Now().UTC().Format(time.RFC3339),
			FingerprintVersion: agentmessage.FingerprintV1, Fingerprint: "AAAA",
		}
	}
	// signed is the statement's assertion at this counter, as its two parts.
	signed := func(st agentmessage.PersonStatement, counter uint32) (sig, authData []byte) {
		rp := sha256.Sum256([]byte(program))
		authData = append(append([]byte{}, rp[:]...), 0, byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter))
		h := sha256.Sum256(st.Bytes())
		nonce := sha256.Sum256(append(append([]byte{}, authData...), h[:]...))
		digest := sha256.Sum256(nonce[:])
		sig, err := ecdsa.SignASN1(rand.Reader, iw.priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig, authData
	}
	check := func(st agentmessage.PersonStatement, sig, authData []byte) error {
		return trail.CheckAuthor(trail.Write{Statement: st, Verkey: verkey,
			Signature: base64.RawURLEncoding.EncodeToString(anAssertionWith(sig, authData))}, st.Agent, roster)
	}
	refusedForTheCounter := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "counter has not risen") {
			t.Fatalf("%s was not refused for its counter: %v", what, err)
		}
	}

	first := statement("m1")
	sig, authData := signed(first, 9)
	if err := check(first, sig, authData); err != nil {
		t.Fatalf("a first assertion was refused: %v", err)
	}
	refusedForTheCounter("the same assertion a second time", check(first, sig, authData))
	refusedForTheCounter("the same assertion with its signature's other form", check(first, theOtherSignature(t, sig), authData))

	// Another statement the key signed at the same count, or before it.
	again := statement("m2")
	sig2, authData2 := signed(again, 9)
	refusedForTheCounter("a second statement at the same counter", check(again, sig2, authData2))
	sig2, authData2 = signed(again, 8)
	refusedForTheCounter("a statement at an earlier counter", check(again, sig2, authData2))

	// The counter is kept on disk: a core started again still holds it.
	restarted := keysSpeakingAt{s: &CoreServer{DataDir: iw.org.DataDir}, asset: theWebsite}
	if err := restarted.s.anAppleKeysCounterRises(iw.key, 9); err == nil {
		t.Fatal("a counter already accepted was accepted again after a restart")
	}

	// A signature's other form is the key's too, when its counter is new.
	sig2, authData2 = signed(again, 10)
	if err := check(again, theOtherSignature(t, sig2), authData2); err != nil {
		t.Fatalf("the next assertion was refused: %v", err)
	}
	// A counter of zero is the attestation's, never an assertion's.
	if err := (&CoreServer{DataDir: t.TempDir()}).anAppleKeysCounterRises("a-key", 0); err == nil {
		t.Fatal("an assertion with the attestation's counter was accepted")
	}
}

// A record that cannot be read is no answer: the statement is refused, and the
// record is left as it is.
func TestADamagedRecordRefusesTheStatement(t *testing.T) {
	for _, damaged := range []string{"null", "", `{"a-key":`} {
		s := &CoreServer{DataDir: t.TempDir()}
		for _, p := range []string{s.appleCountersPath(), s.statementsUsedPath()} {
			if err := os.WriteFile(p, []byte(damaged), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.anAppleKeysCounterRises("a-key", 1); err == nil {
			t.Fatalf("counters reading %q accepted a counter", damaged)
		}
		if _, err := s.rememberPersonStatement(agentmessage.PersonStatement{Nonce: "n1"}, "a-signature", time.Now()); err == nil {
			t.Fatalf("used statements reading %q accepted a statement", damaged)
		}
		for _, p := range []string{s.appleCountersPath(), s.statementsUsedPath()} {
			if got, err := os.ReadFile(p); err != nil || string(got) != damaged {
				t.Fatalf("a damaged record was written over: %q %v", got, err)
			}
		}
	}
}

// A statement is remembered as used by what the person signed, so the same
// statement under another signature text is the statement already used.
func TestAUsedStatementIsKnownByWhatWasSignedNotByItsSignature(t *testing.T) {
	now := time.Now().UTC()
	st := agentmessage.PersonStatement{Agent: "Eagent", Conversation: "c1", MessageID: "m1", Nonce: "n1", Time: now.Format(time.RFC3339)}
	other := st
	other.Nonce = "n2"
	if statementUse(st) == statementUse(other) {
		t.Fatal("two statements are one use")
	}
	s := &CoreServer{DataDir: t.TempDir()}
	if used, err := s.rememberPersonStatement(st, "one-signature", now); used || err != nil {
		t.Fatalf("first use: %v %v", used, err)
	}
	// Nothing about a signature is asked: whatever signature text the statement
	// comes with a second time, it is this statement.
	if used, err := s.rememberPersonStatement(st, "another-signature", now.Add(time.Second)); !used || err != nil {
		t.Fatalf("a used statement was usable again: %v %v", used, err)
	}
	if used, err := s.rememberPersonStatement(other, "a-third-signature", now.Add(time.Second)); used || err != nil {
		t.Fatalf("another statement was taken for the used one: %v %v", used, err)
	}
	// A record written when a statement was known by its signature text still
	// counts, for as long as it is kept.
	old := &CoreServer{DataDir: t.TempDir()}
	if err := os.WriteFile(old.statementsUsedPath(), []byte(`{"an-old-signature":"`+now.Format(time.RFC3339)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if used, err := old.rememberPersonStatement(st, "an-old-signature", now.Add(time.Second)); !used || err != nil {
		t.Fatalf("a statement recorded by its signature text was usable again: %v %v", used, err)
	}
}
