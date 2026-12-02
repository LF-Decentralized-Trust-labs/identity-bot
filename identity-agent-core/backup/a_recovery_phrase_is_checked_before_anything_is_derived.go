package backup

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

// A recovery phrase is checked against BIP39's word list and checksum before
// anything is derived from it.
//
// PBKDF2 makes a seed from any string at all, so twenty-four words that are not a
// phrase (one mistyped, one in the wrong place) used to be taken as a valid
// phrase that happened to be the wrong one: a restore answered that the words
// do not open the archive, and a founding would have made an identity from
// words no word list contains. A phrase carries its own check (the last word
// holds 8 bits of a hash of the rest), so a mistyped one
// is told apart from a wrong one, and said so, before a key exists.

// ErrNotARecoveryPhrase is words that are not a recovery phrase: a count
// that is not 24, a word the list does not hold, or a checksum that
// does not match.
var ErrNotARecoveryPhrase = errors.New("these words are not a recovery phrase")

// CodeNotARecoveryPhrase is the stable code a route answers with it.
const CodeNotARecoveryPhrase = "not_a_recovery_phrase"

// CheckRecoveryPhrase reports whether phrase is a BIP39 phrase of 24
// English words whose checksum matches. The error is ErrNotARecoveryPhrase,
// saying which of the three it failed without repeating any word.
func CheckRecoveryPhrase(phrase string) error {
	words := strings.Fields(strings.TrimSpace(phrase))
	if err := checkRecoveryPhraseLength(len(words)); err != nil {
		return fmt.Errorf("%w: %w", ErrNotARecoveryPhrase, err)
	}
	// Eleven bits a word, most significant first.
	bits := make([]byte, 0, len(words)*11)
	for i, w := range words {
		index, ok := recoveryPhraseWordIndex[w]
		if !ok {
			return fmt.Errorf("%w: word %d is not in the word list", ErrNotARecoveryPhrase, i+1)
		}
		for b := 10; b >= 0; b-- {
			bits = append(bits, byte(index>>b)&1)
		}
	}
	checksumBits := len(words) / 3 // 8 at 24 words
	entropyBits := len(bits) - checksumBits
	entropy := make([]byte, entropyBits/8)
	for i := 0; i < entropyBits; i++ {
		entropy[i/8] |= bits[i] << (7 - i%8)
	}
	sum := sha256.Sum256(entropy)
	for i := 0; i < checksumBits; i++ {
		if bits[entropyBits+i] != (sum[0]>>(7-i))&1 {
			return fmt.Errorf("%w: the checksum does not match, so a word is mistyped or out of place", ErrNotARecoveryPhrase)
		}
	}
	return nil
}
