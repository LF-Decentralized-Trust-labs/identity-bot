package backup

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// Where an Identity Agent's own keys come from (ADR-061 section 1, and
// ADR-087 Amendment 1 item 4).
//
// An identity founded by an exchange derives every key its founding names or
// commits to through a founding salt: 32 random bytes the machine keeps with
// the exchange, and with the identity once the founding commits. Erasing the
// salt is what destroys the keys of a founding that never commits, since the
// root seed alone no longer gives them.
//
// An identity with no salt, such as a person's identity on their own phone,
// derives exactly as before: classical key j at m/44'/0'/0'/index'/j', and
// post-quantum next key j on the fixed branch m/44'/0'/0'/7000001'/j'.
//
// An identity with a salt derives classical key j at m/44'/0'/0'/r'/j' and
// post-quantum next key j at m/44'/0'/0'/r'/(7000001+j)', r its index, and
// replaces each 32-byte child seed with HMAC-SHA-256 keyed by the salt over
// it. The key is then made from the result as from any child seed.

// FoundingSaltSize is the length of a founding salt.
const FoundingSaltSize = 32

// OwnKeyPath is where one identity's own keys are found on the root seed: its
// index on the derivation path and, where it was founded by an exchange, its
// founding salt. Every derivation of an Identity Agent's own classical or
// post-quantum keys goes through it.
type OwnKeyPath struct {
	Index int
	// Salt is the founding salt, or empty for an identity that has none.
	Salt []byte
}

// salted reports whether the path derives through a founding salt, and
// refuses a salt of the wrong length rather than deriving keys nobody could
// find again.
func (p OwnKeyPath) salted() (bool, error) {
	switch len(p.Salt) {
	case 0:
		return false, nil
	case FoundingSaltSize:
		return true, nil
	}
	return false, fmt.Errorf("a founding salt is %d bytes, not %d", FoundingSaltSize, len(p.Salt))
}

// SigningSeed is the 32-byte seed of classical key generation.
func (p OwnKeyPath) SigningSeed(root []byte, generation int) ([]byte, error) {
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
func (p OwnKeyPath) PostQuantumSeed(root []byte, generation int) ([]byte, error) {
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
