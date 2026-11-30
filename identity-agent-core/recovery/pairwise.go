package recovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
)

// PairwiseVerification describes one regenerated HD pairwise identity.
type PairwiseVerification struct {
	ContactIndex      int    `json:"contact_index"`
	ContactAID        string `json:"contact_aid,omitempty"`
	PairwiseAID       string `json:"pairwise_aid"`
	PublicKeyB64      string `json:"public_key_b64"`
	ExpectedPublicKey string `json:"expected_public_key"`
	Matched           bool   `json:"matched"`
}

// ErrPairwiseMismatch is returned when a derived pairwise key does not match backup records.
type ErrPairwiseMismatch struct {
	ContactIndex int
	Expected     string
	Derived      string
	PairwiseAID  string
}

func (e *ErrPairwiseMismatch) Error() string {
	return fmt.Sprintf(
		"pairwise public key mismatch at contact index %d (aid %s): expected %s, derived %s",
		e.ContactIndex, e.PairwiseAID, e.Expected, e.Derived,
	)
}

// PairwiseAIDFromPublicKey derives the KERI-style E-prefixed pairwise AID from an Ed25519 public key.
func PairwiseAIDFromPublicKey(pub ed25519.PublicKey) string {
	enc := base64.RawURLEncoding.EncodeToString(pub)
	if len(enc) > 43 {
		enc = enc[:43]
	}
	return "E" + enc
}

// DerivePairwiseAtIndex derives seed, public key, and P-AID for a contact index.
func DerivePairwiseAtIndex(bip39Seed []byte, contactIndex, keyIndex int) (ed25519.PublicKey, string, error) {
	seed, err := backup.DerivePairwiseSeed(bip39Seed, contactIndex, keyIndex)
	if err != nil {
		return nil, "", err
	}
	pub := backup.PairwisePublicKey(seed)
	return pub, PairwiseAIDFromPublicKey(pub), nil
}

// VerifyPairwiseContacts regenerates each contact's pairwise key from the root
// seed it was derived from, at the index it was derived at, and hard-fails
// where the archive records a different one.
//
// rootSeed is the identity's root seed: on a machine with owners that is the
// machine's own seed, which the archive carries, and not the seed of the
// owner's words (RestoredPayload.PairwiseRoot).
//
// Only pairwise_public_key is an expectation. A contact's public_key is the
// contact's OWN key, from its key log, and never one this identity derives:
// comparing against it refused every archive that held a contact.
func VerifyPairwiseContacts(rootSeed []byte, contacts []ContactPairwiseExpectation) ([]PairwiseVerification, error) {
	results := make([]PairwiseVerification, 0, len(contacts))
	for _, contact := range contacts {
		expected := contact.PairwisePublicKey
		if expected == "" {
			continue
		}
		i := contact.RelationshipIndex

		pub, aid, err := DerivePairwiseAtIndex(rootSeed, i, 0)
		if err != nil {
			return nil, fmt.Errorf("derive pairwise at index %d: %w", i, err)
		}
		derived := NormalizePublicKeyB64(pub)

		matched, normExpected, normDerived, err := PublicKeysEqual(expected, derived)
		if err != nil {
			return nil, fmt.Errorf("contact index %d: %w", i, err)
		}
		if !matched {
			return nil, &ErrPairwiseMismatch{
				ContactIndex: i,
				Expected:     normExpected,
				Derived:      normDerived,
				PairwiseAID:  aid,
			}
		}

		results = append(results, PairwiseVerification{
			ContactIndex:      i,
			ContactAID:        contact.AID,
			PairwiseAID:       aid,
			PublicKeyB64:      normDerived,
			ExpectedPublicKey: normExpected,
			Matched:           true,
		})
	}
	return results, nil
}

// NormalizePublicKeyB64 encodes an Ed25519 public key as standard base64 (no padding).
func NormalizePublicKeyB64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// PublicKeysEqual compares two base64-encoded Ed25519 public keys with encoding normalization.
func PublicKeysEqual(a, b string) (matched bool, normA, normB string, err error) {
	rawA, err := decodePublicKeyBytes(a)
	if err != nil {
		return false, "", "", fmt.Errorf("decode expected key: %w", err)
	}
	rawB, err := decodePublicKeyBytes(b)
	if err != nil {
		return false, "", "", fmt.Errorf("decode derived key: %w", err)
	}
	normA = base64.StdEncoding.EncodeToString(rawA)
	normB = base64.StdEncoding.EncodeToString(rawB)
	return string(rawA) == string(rawB), normA, normB, nil
}

func decodePublicKeyBytes(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty public key")
	}
	// Which spelling a key is in is iacrypto's to decide. This stripped a
	// leading "B" as a code, which is also how one standard-base64 raw key in
	// 64 begins, so that key failed to compare with itself.
	raw, _, err := iacrypto.DecodeEd25519Key(s, false)
	if err != nil {
		return nil, fmt.Errorf("unrecognized public key encoding")
	}
	return raw, nil
}
