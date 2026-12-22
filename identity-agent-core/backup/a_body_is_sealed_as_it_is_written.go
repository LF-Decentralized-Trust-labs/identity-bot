package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// A BODY IS SEALED AS IT IS WRITTEN.
//
// An archive's body is one AES-256-GCM ciphertext of the whole payload
// (EncryptPayload), and that stays its form: every restore opens it with
// cipher.AEAD.Open, and an archive any release wrote opens in every other.
// But the standard library seals only a payload held whole in memory, and a
// payload is everything the device holds. A device whose data directory
// filled its memory could not write a copy of it, and tried again at every
// start.
//
// So the body is sealed a piece at a time, to exactly the bytes Seal gives:
//
//   - The ciphertext is the payload XORed with AES in counter mode from the
//     block after the nonce's first (NIST SP 800-38D, 7.1). That is
//     cipher.NewCTR from nonce || 00000002. NewCTR counts on the whole block
//     and GCM on its last 32 bits; they agree below 2^32-2 blocks, and a body
//     may not be longer than that (maxSealedBody), as Seal's own limit says.
//   - The tag is GHASH over the ciphertext and its length, XORed with AES of
//     nonce || 00000001. GHASH is linear, so it is taken a chunk at a time:
//     the standard library itself gives each chunk's GHASH, as the tag of an
//     empty message whose additional data is the chunk, and the chunks are
//     joined with a multiplication in GF(2^128) (gfMul). The bulk of the work
//     is the standard library's, on the processor's own instructions where it
//     has them; this file adds three multiplications for each chunk.
//
// Nothing here is a new construction and nothing is read differently: the
// bytes are Seal's, which a test checks against Seal over lengths on and
// around every boundary, and an opener checks the tag before it trusts a
// byte (bodyOpener).

// sealedChunk is how much ciphertext is hashed at a time. A multiple of the
// block size, so only the last chunk is padded, as GCM pads the whole.
const sealedChunk = 64 << 10

// maxSealedBody is the longest payload sealed: where GCM's 32-bit counter
// would wrap, and Seal refuses.
const maxSealedBody = (1<<32 - 2) * aes.BlockSize

// gfElem is an element of GF(2^128) in GCM's bit order: hi holds the first
// eight bytes of the block, big-endian, so the coefficient of x^0 is the top
// bit of hi.
type gfElem struct{ hi, lo uint64 }

func gfFromBlock(b []byte) gfElem {
	return gfElem{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:16])}
}

func (e gfElem) block() []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[:8], e.hi)
	binary.BigEndian.PutUint64(b[8:], e.lo)
	return b
}

func (e gfElem) xor(f gfElem) gfElem { return gfElem{e.hi ^ f.hi, e.lo ^ f.lo} }

// gfMul is multiplication in GCM's field, NIST SP 800-38D Algorithm 1. It
// runs in time that does not depend on either value: no branch and no table
// is indexed by a bit of them.
func gfMul(x, y gfElem) gfElem {
	var z gfElem
	v := y
	step := func(bit uint64) {
		m := -bit
		z.hi ^= v.hi & m
		z.lo ^= v.lo & m
		lsb := v.lo & 1
		v.lo = v.lo>>1 | v.hi<<63
		v.hi = v.hi>>1 ^ (0xe100000000000000 & -lsb)
	}
	for i := 63; i >= 0; i-- {
		step((x.hi >> uint(i)) & 1)
	}
	for i := 63; i >= 0; i-- {
		step((x.lo >> uint(i)) & 1)
	}
	return z
}

// gfPow is h to the power n.
func gfPow(h gfElem, n uint64) gfElem {
	r := gfElem{hi: 1 << 63} // one
	for p := h; n > 0; n >>= 1 {
		if n&1 == 1 {
			r = gfMul(r, p)
		}
		p = gfMul(p, p)
	}
	return r
}

// gcmPieces is what sealing and opening a body under one key and nonce
// share: the keystream, and the hash of the ciphertext taken a chunk at a
// time.
type gcmPieces struct {
	ctr      cipher.Stream
	hashOnly cipher.AEAD // the standard GCM, used only to hash a chunk
	h        gfElem      // H, the hash key
	hChunk   gfElem      // H to the power of a whole chunk's blocks
	lenH     gfElem      // a whole chunk's length block times H
	hashJ0   gfElem      // AES of the hashing nonce's first counter block
	tagMask  []byte      // AES of nonce || 00000001
	acc      gfElem      // the hash so far, times H
	pending  []byte      // ciphertext not hashed yet, under a chunk
	length   uint64      // ciphertext bytes so far
	zero     []byte      // the hashing nonce
}

func newGCMPieces(key, nonce []byte) (*gcmPieces, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("bek must be 32 bytes")
	}
	if len(nonce) != GCMNonceLen {
		return nil, fmt.Errorf("the nonce is %d bytes, not %d", len(nonce), GCMNonceLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	g := &gcmPieces{hashOnly: aead, zero: make([]byte, GCMNonceLen), pending: make([]byte, 0, sealedChunk)}

	var hb [16]byte
	block.Encrypt(hb[:], hb[:])
	g.h = gfFromBlock(hb[:])

	counter := make([]byte, 16)
	copy(counter, nonce)
	counter[15] = 1
	g.tagMask = make([]byte, 16)
	block.Encrypt(g.tagMask, counter)
	counter[15] = 2
	g.ctr = cipher.NewCTR(block, counter)

	j0 := make([]byte, 16)
	j0[15] = 1 // the hashing nonce is all zero
	block.Encrypt(j0, j0)
	g.hashJ0 = gfFromBlock(j0)

	g.hChunk = gfPow(g.h, sealedChunk/aes.BlockSize)
	g.lenH = gfMul(lengthBlock(sealedChunk, 0), g.h)
	return g, nil
}

// lengthBlock is GCM's last block: the bit lengths of the additional data
// and of the ciphertext.
func lengthBlock(aadBytes, ctBytes uint64) gfElem {
	return gfElem{aadBytes * 8, ctBytes * 8}
}

// hashChunk folds one chunk of ciphertext into the hash. The standard GCM's
// tag of an empty message with the chunk as additional data is
// (S ^ L)·H ^ E(J0), where S is the chunk's GHASH state and L its length
// block; so S·H is that tag ^ E(J0) ^ L·H, and the hash so far moves on by
// the chunk's blocks before it is added.
func (g *gcmPieces) hashChunk(chunk []byte) {
	tag := g.hashOnly.Seal(nil, g.zero, nil, chunk)
	sH := gfFromBlock(tag).xor(g.hashJ0)
	blocks := uint64(len(chunk)+aes.BlockSize-1) / aes.BlockSize
	if len(chunk) == sealedChunk {
		sH = sH.xor(g.lenH)
		g.acc = gfMul(g.acc, g.hChunk).xor(sH)
		return
	}
	sH = sH.xor(gfMul(lengthBlock(uint64(len(chunk)), 0), g.h))
	g.acc = gfMul(g.acc, gfPow(g.h, blocks)).xor(sH)
}

// hash takes ciphertext into the hash, a whole chunk at a time.
func (g *gcmPieces) hash(ct []byte) {
	g.length += uint64(len(ct))
	for len(ct) > 0 {
		n := min(sealedChunk-len(g.pending), len(ct))
		g.pending = append(g.pending, ct[:n]...)
		ct = ct[n:]
		if len(g.pending) == sealedChunk {
			g.hashChunk(g.pending)
			g.pending = g.pending[:0]
		}
	}
}

// tag is the GCM tag of all the ciphertext hashed.
func (g *gcmPieces) tag() []byte {
	if len(g.pending) > 0 {
		g.hashChunk(g.pending)
		g.pending = g.pending[:0]
	}
	t := g.acc.xor(gfMul(lengthBlock(0, g.length), g.h)).block()
	subtle.XORBytes(t, t, g.tagMask)
	return t
}

// bodySealer encrypts what is written to it and writes the ciphertext on,
// and on Close writes the tag: the bytes are those EncryptPayload gives for
// the same key, nonce and payload.
type bodySealer struct {
	g      *gcmPieces
	out    io.Writer
	buf    []byte
	err    error
	closed bool
}

func newBodySealer(key, nonce []byte, out io.Writer) (*bodySealer, error) {
	g, err := newGCMPieces(key, nonce)
	if err != nil {
		return nil, err
	}
	return &bodySealer{g: g, out: out, buf: make([]byte, sealedChunk)}, nil
}

func (s *bodySealer) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.closed {
		return 0, errors.New("the body is already sealed")
	}
	written := 0
	for len(p) > 0 {
		if s.g.length+uint64(len(p)) > maxSealedBody {
			s.err = errors.New("the payload is longer than one GCM ciphertext may be")
			return written, s.err
		}
		n := min(len(p), len(s.buf))
		ct := s.buf[:n]
		s.g.ctr.XORKeyStream(ct, p[:n])
		s.g.hash(ct)
		if _, err := s.out.Write(ct); err != nil {
			s.err = err
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close writes the tag. The body is whole only once it returns nil.
func (s *bodySealer) Close() error {
	if s.err != nil {
		return s.err
	}
	if s.closed {
		return nil
	}
	s.closed = true
	_, s.err = s.out.Write(s.g.tag())
	return s.err
}

// openBody reads a body of n bytes (ciphertext and tag) from r, writes the
// plaintext to out as it goes, and fails unless the tag is the body's.
// Whatever reached out before it returns is unauthenticated until it returns
// nil, so out must be a place nothing acts on: a digest, or a file that is
// removed on failure.
func openBody(key, nonce []byte, r io.Reader, n int64, out io.Writer) error {
	if n < aes.BlockSize {
		return fmt.Errorf("payload decrypt failed: the body is shorter than its tag")
	}
	if n-aes.BlockSize > maxSealedBody {
		return fmt.Errorf("payload decrypt failed: the body is longer than one GCM ciphertext may be")
	}
	g, err := newGCMPieces(key, nonce)
	if err != nil {
		return err
	}
	buf := make([]byte, sealedChunk)
	plain := make([]byte, sealedChunk)
	left := n - aes.BlockSize
	for left > 0 {
		k := int(min(int64(len(buf)), left))
		if _, err := io.ReadFull(r, buf[:k]); err != nil {
			return fmt.Errorf("payload decrypt failed: %w", err)
		}
		g.hash(buf[:k])
		g.ctr.XORKeyStream(plain[:k], buf[:k])
		if _, err := out.Write(plain[:k]); err != nil {
			return err
		}
		left -= int64(k)
	}
	clear(plain)
	var tag [aes.BlockSize]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return fmt.Errorf("payload decrypt failed: %w", err)
	}
	if subtle.ConstantTimeCompare(tag[:], g.tag()) != 1 {
		return fmt.Errorf("payload decrypt failed: %w", errors.New("cipher: message authentication failed"))
	}
	return nil
}
