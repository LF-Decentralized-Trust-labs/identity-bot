package iacrypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// A pairwise identifier's founding event commits to a post-quantum next key
// beside the classical one, or it is not built: an identifier is the digest of
// its founding event, so the commitment cannot be added after.
func TestAFoundingEventIsNotBuiltWithoutAPostQuantumCommitment(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	next := ed25519.NewKeyFromSeed(append(make([]byte, 31), 1)).Public().(ed25519.PublicKey)
	for _, bad := range []string{"", "Eshort", "D" + string(make([]byte, 43))} {
		if _, err := BuildEd25519Inception(pub, next, bad); err == nil {
			t.Fatalf("a founding event was built with the post-quantum digest %q", bad)
		}
	}
	pq, err := PostQuantumNextKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	res, err := BuildEd25519Inception(pub, next, pq.Digest)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(res.RawBytesB64)
	var ev struct {
		N  []string `json:"n"`
		Nt string   `json:"nt"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.N) != 2 || ev.N[0] != res.NextKeyDigest || ev.N[1] != pq.Digest || ev.Nt != "1" {
		t.Fatalf("the founding event commits to %v with next threshold %q", ev.N, ev.Nt)
	}
	old, err := BuildEd25519InceptionOfAnEarlierScheme(pub, next)
	if err != nil {
		t.Fatal(err)
	}
	if old.AID == res.AID {
		t.Fatal("the earlier scheme's founding event is the same identifier")
	}
}
