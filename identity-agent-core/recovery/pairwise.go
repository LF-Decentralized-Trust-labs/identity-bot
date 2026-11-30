package recovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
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

// PairwiseNotChecked names a contact whose pairwise identity a restore could
// not check, and why.
type PairwiseNotChecked struct {
	ContactAID string `json:"contact_aid"`
	Reason     string `json:"reason"`
}

// ErrRelationshipNotReproduced is a contact whose pairwise identity the
// restored root seed does not make at the index the archive records.
type ErrRelationshipNotReproduced struct {
	ContactAID      string
	Index           int
	RelationshipAID string
	Derived         string
}

func (e *ErrRelationshipNotReproduced) Error() string {
	return fmt.Sprintf("the pairwise identity with contact %s is %s, and this archive's root seed at index %d "+
		"makes %s: the archive's seed and its contacts do not belong together", e.ContactAID,
		e.RelationshipAID, e.Index, e.Derived)
}

// PairwiseReport is what the contacts check found: the contacts whose pairwise
// identity the root seed made again, those it could not check, and those it
// made differently. None of them refuses a restore: one relationship founded
// another way does not cost the whole identity (VerifyOwnKeyLog is what
// refuses).
type PairwiseReport struct {
	Checked       []PairwiseVerification
	NotChecked    []PairwiseNotChecked
	NotReproduced []PairwiseNotChecked
}

// VerifyPairwiseContacts checks, before a recovery starts its wait, that the
// archive's root seed makes each contact's pairwise identity again, and lists
// each it does not.
//
// rootSeed is the identity's root seed: on a machine with owners that is the
// machine's own seed, which the archive carries, and not the seed of the
// owner's words (RestoredPayload.PairwiseRoot).
//
// A pairwise identity is minted from two keys the root seed derives at the
// contact's relationship index, the first and the next, with no witnesses and
// nothing anchored, and its identifier is the digest of that inception event.
// So the inception is built again from the derived keys, and its identifier is
// compared with the one the archive records: equal shows the seed and the
// index make both the key and the next-key commitment. A recorded
// pairwise_public_key is compared too.
//
// A contact with no pairwise identity cannot be checked, and one the seed
// makes differently (founded with another encoding, or with witnesses) is not
// reproduced: each is listed with the reason, never counted as checked. A contact's
// public_key is the contact's OWN key and is not an expectation.
func VerifyPairwiseContacts(rootSeed []byte, contacts []ContactPairwiseExpectation) (PairwiseReport, error) {
	report := PairwiseReport{Checked: make([]PairwiseVerification, 0, len(contacts))}
	for _, contact := range contacts {
		if contact.RelationshipAID == "" && contact.PairwisePublicKey == "" {
			report.NotChecked = append(report.NotChecked, PairwiseNotChecked{ContactAID: contact.AID,
				Reason: "no pairwise identity is recorded for this contact"})
			continue
		}
		i := contact.RelationshipIndex
		pub, aid, err := DerivePairwiseAtIndex(rootSeed, i, 0)
		if err != nil {
			return report, fmt.Errorf("derive pairwise at index %d: %w", i, err)
		}
		derived := NormalizePublicKeyB64(pub)
		check := PairwiseVerification{
			ContactIndex: i,
			ContactAID:   contact.AID,
			PairwiseAID:  aid,
			PublicKeyB64: derived,
		}

		if expected := contact.PairwisePublicKey; expected != "" {
			matched, normExpected, normDerived, err := PublicKeysEqual(expected, derived)
			if err != nil {
				report.NotReproduced = append(report.NotReproduced, PairwiseNotChecked{ContactAID: contact.AID,
					Reason: fmt.Sprintf("the pairwise key recorded at index %d cannot be read: %v", i, err)})
				continue
			}
			if !matched {
				report.NotReproduced = append(report.NotReproduced, PairwiseNotChecked{ContactAID: contact.AID,
					Reason: (&ErrPairwiseMismatch{ContactIndex: i, Expected: normExpected,
						Derived: normDerived, PairwiseAID: aid}).Error()})
				continue
			}
			check.ExpectedPublicKey = normExpected
		}

		if contact.RelationshipAID != "" {
			made, err := relationshipIdentifierAt(rootSeed, i)
			if err != nil {
				return report, fmt.Errorf("contact index %d: %w", i, err)
			}
			if made != contact.RelationshipAID {
				report.NotReproduced = append(report.NotReproduced, PairwiseNotChecked{ContactAID: contact.AID,
					Reason: (&ErrRelationshipNotReproduced{ContactAID: contact.AID, Index: i,
						RelationshipAID: contact.RelationshipAID, Derived: made}).Error()})
				continue
			}
			check.PairwiseAID = made
		}
		check.Matched = true
		report.Checked = append(report.Checked, check)
	}
	return report, nil
}

// relationshipIdentifierAt is the identifier of the pairwise identity the root
// seed mints at index: its inception over the keys at (index, 0) and (index, 1),
// as a contact's is minted.
func relationshipIdentifierAt(rootSeed []byte, index int) (string, error) {
	first, err := backup.DerivePairwiseSeed(rootSeed, index, 0)
	if err != nil {
		return "", err
	}
	next, err := backup.DerivePairwiseSeed(rootSeed, index, 1)
	if err != nil {
		return "", err
	}
	raw, err := keriengine.InceptionOf(
		iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(first).Public().(ed25519.PublicKey)),
		iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey)))
	if err != nil {
		return "", fmt.Errorf("build the pairwise inception again: %w", err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return "", fmt.Errorf("read the pairwise inception built again: %w", err)
	}
	return ev.Identifier, nil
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

// ErrOwnKeyNotReproduced refuses a restore whose identity's key in force is
// made neither by the archive's root seed nor by the words that opened it, at
// the place the identity records: the archive's seed and its identity do not
// belong together.
type ErrOwnKeyNotReproduced struct {
	AID string
}

func (e *ErrOwnKeyNotReproduced) Error() string {
	return fmt.Sprintf("this archive's root seed does not make the key identity %s is in force with, "+
		"so the seed and the identity in it do not belong together", e.AID)
}

// VerifyOwnKeyLog refuses an archive whose identity's own key in force is not
// derived, at the index and generation the identity records, from the
// archive's root seed or from the words' seed (a person's identity whose app
// holds its key derives from the words). Checked where the archive carries the
// identity's published key log and the key is not handed to its owners'
// devices.
func VerifyOwnKeyLog(p *RestoredPayload) error {
	if p == nil || p.Identity == nil || p.Identity.HandedOver || p.Identity.PublicKey == "" ||
		len(p.KelEvents) == 0 || p.KelEvents[len(p.KelEvents)-1].RawBytesB64 == "" {
		return nil
	}
	id := p.Identity
	for _, seed := range [][]byte{p.rootSeed(), p.wordsSeed} {
		if len(seed) == 0 {
			continue
		}
		child, err := backup.DerivePairwiseSeed(seed, id.DerivationIndex, id.KeyGeneration)
		if err != nil {
			continue
		}
		derived := NormalizePublicKeyB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey))
		if same, _, _, err := PublicKeysEqual(id.PublicKey, derived); err == nil && same {
			return nil
		}
	}
	return &ErrOwnKeyNotReproduced{AID: id.AID}
}
