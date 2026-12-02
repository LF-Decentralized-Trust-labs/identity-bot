// Package ownkeys derives an identity's own signing keys from a root seed.
//
// It holds the one derivation (ADR-061 section 1, and ADR-087 Amendment 1
// item 4 for an identity founded by an exchange), with nothing above it, so
// that both the code that signs and the check an identity record is written
// behind derive a key the same way. Package backup keeps its names for these
// (backup.OwnKeyPath, backup.DerivePairwiseSeed) and they are these.
package ownkeys

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
)

// FoundingSaltSize is the length of a founding salt.
const FoundingSaltSize = 32

// PostQuantumBranch is the fixed branch of m/44'/0'/0'/branch'/n' an
// identity's post-quantum next keys come from, so the phrase alone finds them
// (ADR-061 section 1): the key of generation j at PostQuantumBranch/j.
const PostQuantumBranch = 7000001

// Path is where one identity's own keys are found on the root seed: its
// index on the derivation path and, where it was founded by an exchange, its
// founding salt. Every derivation of an Identity Agent's own classical or
// post-quantum keys goes through it.
type Path struct {
	Index int
	// Salt is the founding salt, or empty for an identity that has none.
	Salt []byte
}

// salted reports whether the path derives through a founding salt, and
// refuses a salt of the wrong length rather than deriving keys nobody could
// find again.
func (p Path) salted() (bool, error) {
	switch len(p.Salt) {
	case 0:
		return false, nil
	case FoundingSaltSize:
		return true, nil
	}
	return false, fmt.Errorf("a founding salt is %d bytes, not %d", FoundingSaltSize, len(p.Salt))
}

// SigningSeed is the 32-byte seed of classical key generation.
func (p Path) SigningSeed(root []byte, generation int) ([]byte, error) {
	salted, err := p.salted()
	if err != nil {
		return nil, err
	}
	// Below the post-quantum branch, so no classical key is ever the same
	// child seed as a post-quantum one on the same path.
	if generation < 0 || generation >= PostQuantumBranch {
		return nil, fmt.Errorf("key generation %d is out of range", generation)
	}
	child, err := DerivePairwiseSeed(root, p.Index, generation)
	if err != nil || !salted {
		return child, err
	}
	return throughFoundingSalt(p.Salt, child), nil
}

// PostQuantumSeed is the 32-byte seed of the post-quantum next key of
// generation.
func (p Path) PostQuantumSeed(root []byte, generation int) ([]byte, error) {
	salted, err := p.salted()
	if err != nil {
		return nil, err
	}
	if !salted {
		if generation < 0 || generation > 1<<20 {
			return nil, fmt.Errorf("key generation %d is out of range", generation)
		}
		return DerivePairwiseSeed(root, PostQuantumBranch, generation)
	}
	child, err := DerivePairwisePostQuantumSeed(root, p.Index, generation)
	if err != nil {
		return nil, err
	}
	return throughFoundingSalt(p.Salt, child), nil
}

// throughFoundingSalt is HMAC-SHA-256 keyed by the salt over a child seed.
func throughFoundingSalt(salt, child []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(child)
	return mac.Sum(nil)
}

// DerivePairwisePostQuantumSeed derives the seed of the post-quantum next key
// that sits beside classical key [generation] of one relationship: path
// m/44'/0'/0'/relationshipIndex'/(PostQuantumBranch+generation)'.
//
// It is inside the relationship's own branch, at an index no classical
// generation reaches, so it is never the same 32 bytes as the classical key of
// that relationship or the post-quantum key of the identity's own
// PostQuantumBranch (one secret behind two keys would let obtaining either
// give both, ADR-061 section 1). Fixed, so the phrase alone reproduces it.
func DerivePairwisePostQuantumSeed(bip39Seed []byte, relationshipIndex, generation int) ([]byte, error) {
	if generation < 0 || generation > 1<<20 {
		return nil, fmt.Errorf("key generation %d is out of range", generation)
	}
	return DerivePairwiseSeed(bip39Seed, relationshipIndex, PostQuantumBranch+generation)
}

// DerivePairwiseSeed derives an Ed25519 seed by SLIP-0010 from the root seed.
// Path: m / 44' / 0' / 0' / contactIndex' / keyIndex'
func DerivePairwiseSeed(bip39Seed []byte, contactIndex, keyIndex int) ([]byte, error) {
	if len(bip39Seed) < 32 {
		return nil, fmt.Errorf("bip39 seed must be at least 32 bytes")
	}
	path := []uint32{
		0x8000002C, // purpose' = 44'
		0x80000000, // coin_type' = 0'
		0x80000000, // account' = 0'
		uint32(contactIndex) | 0x80000000,
		uint32(keyIndex) | 0x80000000,
	}
	return deriveSLIP10Ed25519(bip39Seed, path)
}

// deriveMaster and ckd implement SLIP-0010 for Ed25519 (master "ed25519 seed", hardened children).
func deriveMaster(bip39 []byte) (k, c []byte) {
	h := hmac.New(sha512.New, []byte("ed25519 seed"))
	h.Write(bip39)
	I := h.Sum(nil)
	return I[:32], I[32:]
}

func ckd(kPar, cPar []byte, i uint32) (k, c []byte) {
	data := make([]byte, 1+32+4)
	data[0] = 0x00
	copy(data[1:33], kPar)
	binary.BigEndian.PutUint32(data[33:], i)
	h := hmac.New(sha512.New, cPar)
	h.Write(data)
	I := h.Sum(nil)
	return I[:32], I[32:]
}

// DeriveAt is the SLIP-0010 Ed25519 child of seed at path, each element given
// with its hardened bit already set.
func DeriveAt(seed []byte, path []uint32) ([]byte, error) {
	return deriveSLIP10Ed25519(seed, path)
}

func deriveSLIP10Ed25519(seed []byte, path []uint32) ([]byte, error) {
	k, c := deriveMaster(seed)
	for _, idx := range path {
		k, c = ckd(k, c, idx)
	}
	return k, nil
}
