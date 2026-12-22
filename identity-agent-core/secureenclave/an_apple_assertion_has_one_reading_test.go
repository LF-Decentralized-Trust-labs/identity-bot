package secureenclave

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

// An assertion is one byte string: the same signature and authenticator data
// wrapped another way, or with anything added, is refused, so nothing that was
// accepted once can come back looking new.
func TestAnAppleAssertionHasOneReading(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const app = "TEAM123456.org.example.portal"
	h := sha256.Sum256([]byte("the statement"))

	rp := sha256.Sum256([]byte(app))
	authData := append(append([]byte{}, rp[:]...), 0, 0, 0, 0, 7)
	sign := func(authData []byte) []byte {
		nonce := sha256.Sum256(append(append([]byte{}, authData...), h[:]...))
		digest := sha256.Sum256(nonce[:])
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	sig := sign(authData)
	good := cat(cborHead(5, 2), cbText("signature"), cbBytes(sig), cbText("authenticatorData"), cbBytes(authData))
	if n, err := VerifyAppleAssertion(good, h[:], &k.PublicKey, app); err != nil || n != 7 {
		t.Fatalf("a good assertion: counter %d, %v", n, err)
	}

	// The DER signature with its outer length written the long way.
	longDER := append([]byte{sig[0], 0x81}, sig[1:]...)
	longAuth := append(append([]byte{}, authData...), 0)
	for name, assertion := range map[string][]byte{
		"a third entry": cat(cborHead(5, 3), cbText("signature"), cbBytes(sig),
			cbText("authenticatorData"), cbBytes(authData), cbText("x"), cbBytes([]byte{1})),
		"bytes after the map": append(append([]byte{}, good...), 0),
		"a length written the long way": cat(cborHead(5, 2), cbText("signature"), cbBytes(sig),
			cbText("authenticatorData"), []byte{2<<5 | 25, 0, byte(len(authData))}, authData),
		"an indefinite-length map": cat([]byte{0xbf}, cbText("signature"), cbBytes(sig),
			cbText("authenticatorData"), cbBytes(authData), []byte{0xff}),
		"a signature repeated": cat(cborHead(5, 3), cbText("signature"), cbBytes(sig),
			cbText("authenticatorData"), cbBytes(authData), cbText("signature"), cbBytes(sig)),
		"a signature that is not DER": cat(cborHead(5, 2), cbText("signature"), cbBytes(longDER),
			cbText("authenticatorData"), cbBytes(authData)),
		"bytes after the signature": cat(cborHead(5, 2), cbText("signature"), cbBytes(append(append([]byte{}, sig...), 0)),
			cbText("authenticatorData"), cbBytes(authData)),
		// Signed by the key itself, so only the length refuses it.
		"authenticator data that is longer": cat(cborHead(5, 2), cbText("signature"), cbBytes(sign(longAuth)),
			cbText("authenticatorData"), cbBytes(longAuth)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyAppleAssertion(assertion, h[:], &k.PublicKey, app); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
