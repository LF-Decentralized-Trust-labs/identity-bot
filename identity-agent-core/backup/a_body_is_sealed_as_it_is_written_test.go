package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	mrand "math/rand/v2"
	"testing"
)

// The body sealed a piece at a time is, byte for byte, what the standard
// library's Seal gives for the same key, nonce and payload, at every length
// on and around the boundaries of a block and of a chunk, however the
// payload is cut into writes. And it opens with the standard library's Open,
// which is how every restore opens it.
func TestABodySealedAsItIsWrittenIsTheStandardSeal(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, GCMNonceLen)
	rand.Read(key)
	rand.Read(nonce)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)

	var lengths []int
	for _, base := range []int{0, aes.BlockSize, sealedChunk, 2 * sealedChunk, 3*sealedChunk + 7} {
		for d := -17; d <= 17; d++ {
			if base+d >= 0 {
				lengths = append(lengths, base+d)
			}
		}
	}
	rng := mrand.New(mrand.NewPCG(1, 2))
	for i := 0; i < 20; i++ {
		lengths = append(lengths, rng.IntN(5*sealedChunk))
	}
	for _, n := range lengths {
		plain := make([]byte, n)
		rand.Read(plain)
		want := aead.Seal(nil, nonce, plain, nil)

		var got bytes.Buffer
		s, err := newBodySealer(key, nonce, &got)
		if err != nil {
			t.Fatal(err)
		}
		for rest := plain; len(rest) > 0; {
			k := min(len(rest), 1+rng.IntN(3*sealedChunk/2))
			if _, err := s.Write(rest[:k]); err != nil {
				t.Fatal(err)
			}
			rest = rest[k:]
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatalf("length %d: the body sealed in pieces is not Seal's", n)
		}
		if back, err := aead.Open(nil, nonce, got.Bytes(), nil); err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("length %d: the standard Open does not give the payload back: %v", n, err)
		}

		var opened bytes.Buffer
		if err := openBody(key, nonce, bytes.NewReader(want), int64(len(want)), &opened); err != nil {
			t.Fatalf("length %d: Seal's body does not open a piece at a time: %v", n, err)
		}
		if !bytes.Equal(opened.Bytes(), plain) {
			t.Fatalf("length %d: opened a piece at a time, the payload came back different", n)
		}
	}
}

// A body changed anywhere, cut short, or opened with another key or nonce
// does not open.
func TestABodyOpenedAPieceAtATimeRefusesAnyChange(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, GCMNonceLen)
	rand.Read(key)
	rand.Read(nonce)
	plain := make([]byte, 2*sealedChunk+100)
	rand.Read(plain)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	body := aead.Seal(nil, nonce, plain, nil)

	for _, at := range []int{0, 15, sealedChunk, len(body) - 17, len(body) - 1} {
		bad := bytes.Clone(body)
		bad[at] ^= 1
		if err := openBody(key, nonce, bytes.NewReader(bad), int64(len(bad)), &bytes.Buffer{}); err == nil {
			t.Fatalf("a body changed at byte %d opened", at)
		}
	}
	short := body[:len(body)-1]
	if err := openBody(key, nonce, bytes.NewReader(short), int64(len(short)), &bytes.Buffer{}); err == nil {
		t.Fatal("a body cut short opened")
	}
	if err := openBody(key, nonce, bytes.NewReader(short), int64(len(body)), &bytes.Buffer{}); err == nil {
		t.Fatal("a body that ends before its length opened")
	}
	other := bytes.Clone(key)
	other[0] ^= 1
	if err := openBody(other, nonce, bytes.NewReader(body), int64(len(body)), &bytes.Buffer{}); err == nil {
		t.Fatal("a body opened under another key")
	}
	otherNonce := bytes.Clone(nonce)
	otherNonce[11] ^= 1
	if err := openBody(key, otherNonce, bytes.NewReader(body), int64(len(body)), &bytes.Buffer{}); err == nil {
		t.Fatal("a body opened under another nonce")
	}
}

// The field's multiplication: one is its identity, it commutes, and it
// distributes over addition.
func TestTheFieldMultiplicationIsAMultiplication(t *testing.T) {
	one := gfElem{hi: 1 << 63}
	r := func() gfElem { b := make([]byte, 16); rand.Read(b); return gfFromBlock(b) }
	for i := 0; i < 200; i++ {
		a, b, c := r(), r(), r()
		if gfMul(one, a) != a || gfMul(a, one) != a {
			t.Fatal("one is not the identity")
		}
		if gfMul(a, b) != gfMul(b, a) {
			t.Fatal("multiplication does not commute")
		}
		if gfMul(a, b.xor(c)) != gfMul(a, b).xor(gfMul(a, c)) {
			t.Fatal("multiplication does not distribute")
		}
		if gfPow(a, 5) != gfMul(a, gfMul(a, gfMul(a, gfMul(a, a)))) {
			t.Fatal("a power is not repeated multiplication")
		}
	}
}
