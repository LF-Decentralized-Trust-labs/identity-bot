package keriengine

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"identity-agent-core/iacrypto"
)

func TestTheEngineBuildsNoPairwiseFoundingWithoutAPostQuantumCommitment(t *testing.T) {
	pub := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	next := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(append(make([]byte, 31), 1)).Public().(ed25519.PublicKey))
	if _, err := InceptionOf(pub, next, ""); err == nil {
		t.Fatal("a founding event was built with no post-quantum commitment")
	}
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := InceptionOf(pub, next, pq.Digest)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := iacrypto.BuildEd25519Inception(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey),
		ed25519.NewKeyFromSeed(append(make([]byte, 31), 1)).Public().(ed25519.PublicKey), pq.Digest)
	if err != nil {
		t.Fatal(err)
	}
	phoneRaw, err := base64.StdEncoding.DecodeString(phone.RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, phoneRaw) {
		t.Fatalf("the engine and the phone's builder differ:\n%s\n%s", raw, phoneRaw)
	}
}
