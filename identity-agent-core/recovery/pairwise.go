package recovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

// PairwiseVerification describes one regenerated HD pairwise identity.
type PairwiseVerification struct {
	ContactAID        string `json:"contact_aid,omitempty"`
	PairwiseAID       string `json:"pairwise_aid"`
	PublicKeyB64      string `json:"public_key_b64"`
	ExpectedPublicKey string `json:"expected_public_key"`
	Matched           bool   `json:"matched"`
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
// restored root seed does not make from the bytes the archive records.
type ErrRelationshipNotReproduced struct {
	ContactAID      string
	RelationshipAID string
	Derived         string
}

func (e *ErrRelationshipNotReproduced) Error() string {
	return fmt.Sprintf("the pairwise identity with contact %s is %s, and this archive's root seed with its bytes "+
		"makes %s: the archive's seed and its contacts do not belong together", e.ContactAID,
		e.RelationshipAID, e.Derived)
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
// A pairwise identity is minted from keys the key derivation contract makes
// from the root seed and the contact's 32 bytes (purpose 1), with no witnesses
// and nothing anchored, and its identifier is the digest of that inception
// event. So the inception is built again from those keys, and its identifier
// is compared with the one the archive records: equal shows the seed and the
// bytes make both the key and the next-key commitments. A recorded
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
		if err := keyderivation.CheckScheme(contact.KeyScheme); err != nil {
			report.NotReproduced = append(report.NotReproduced, PairwiseNotChecked{ContactAID: contact.AID,
				Reason: "this contact's identifier is refused: " + err.Error()})
			continue
		}
		report.add(verifyContactOfTheContract(rootSeed, contact))
	}
	return report, nil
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

// ErrOwnKeyNotReproduced refuses a restore whose identity's key the archive's
// root seed does not make: the seed and the identity in it do not belong
// together, or the archive does not carry what would show that they do. It is
// the refusal an identity record is refused with wherever one is first
// written (foundingproof.ErrSeedDoesNotMakeThisKey), met here before anything
// is written.
type ErrOwnKeyNotReproduced struct {
	AID string
	Why string
	// cause is the check's own refusal, where it gave one, so that what it
	// wraps (foundingproof.ErrHandOverNotBorneOut) can still be asked about.
	cause error
}

func (e *ErrOwnKeyNotReproduced) Error() string {
	who := "the identity in it"
	if e.AID != "" {
		who = "identity " + e.AID
	}
	return fmt.Sprintf("this archive's root seed is not shown to make the key of %s, so it is not restored: %s", who, e.Why)
}

func (e *ErrOwnKeyNotReproduced) Unwrap() []error {
	if e.cause != nil {
		return []error{foundingproof.ErrSeedDoesNotMakeThisKey, e.cause}
	}
	return []error{foundingproof.ErrSeedDoesNotMakeThisKey}
}

// VerifyOwnKeyLog refuses, before anything is written, an archive whose root
// seed does not make its identity's key, by the one check a first identity
// record is written behind (foundingproof.Check), given the archive's seed,
// its key log and the kind of device this is.
//
// Nothing about the archive lets the check be passed over. An archive that
// names an identity with no published key, or with no key log, or whose log's
// events are kept without their signed bytes, is refused: none is taken for
// "nothing to check". An identity whose keys were handed to its
// owners is held to what its log proves of that, and is never accepted on a
// person's device. And on a person's device the archive carries its root
// seed and it is the one the recovery words produce: an archive that carries
// any other seed is not a person's own identity, and one that carries none
// was not written by the seed's holder.
//
// databaseHolds is the identifier of the identity record the archive's own
// database carries, or empty. An archive that names no identity while its
// database holds one is refused: the database would otherwise bring an
// identity nothing had checked.
func VerifyOwnKeyLog(p *RestoredPayload, kind devicekind.Kind, databaseHolds string) error {
	if p == nil {
		return &ErrOwnKeyNotReproduced{Why: "there is no archive"}
	}
	if p.Identity == nil || p.Identity.AID == "" {
		if databaseHolds != "" {
			return &ErrOwnKeyNotReproduced{AID: databaseHolds, Why: "the archive names no identity, and its database holds one"}
		}
		return nil
	}
	aid := p.Identity.AID
	if databaseHolds != "" && databaseHolds != aid {
		return &ErrOwnKeyNotReproduced{AID: aid, Why: "the archive's database holds another identity, " + databaseHolds}
	}
	seed := p.rootSeed()
	if kind == devicekind.PersonsDevice {
		// A person's archive carries its root seed, and it is the one the
		// words make: a person's device holds the seed whenever it holds an
		// identity, and its backup carries the seed or is not made. Requiring
		// it is what makes the archive's signature mean its holder wrote it.
		// The signature alone shows a key of the identity signed, and a key
		// rotated away is still in the log: somebody who kept one could sign
		// new contents at the place it was in force, carrying the log cut off
		// there. The root seed is what they do not hold (ADR-029 Amendment
		// 14, decision 5).
		switch {
		case seed == nil:
			return &ErrOwnKeyNotReproduced{AID: aid, Why: "the archive does not carry its root seed, " +
				"as every archive a person's device writes does, so nothing shows it was written by the " +
				"holder of the recovery words rather than by somebody holding one of the identity's keys"}
		case !p.TheWordsReproduceItsRootSeed():
			return &ErrOwnKeyNotReproduced{AID: aid, Why: "the root seed the archive carries is not the one " +
				"the recovery words produce, as a person's own identity's is"}
		}
		seed = p.wordsSeed
	}
	if seed == nil {
		seed = p.wordsSeed
	}
	// A log that cannot be read as signed is given to the check as no log,
	// and refused by it with the reason kept here.
	log, logErr := store.SignedLogOf(p.KelEvents)
	proof, err := foundingproof.Check(foundingproof.Inputs{Kind: kind, Seed: seed, AID: aid, Log: log,
		Index: p.Identity.DerivationIndex, Salt: p.Identity.FoundingSalt, HandOver: p.handOver})
	if err != nil {
		switch {
		case len(p.KelEvents) == 0:
			return &ErrOwnKeyNotReproduced{AID: aid, Why: "the archive carries no key log for the identity"}
		case logErr != nil:
			return &ErrOwnKeyNotReproduced{AID: aid, Why: logErr.Error()}
		}
		return &ErrOwnKeyNotReproduced{AID: aid, Why: err.Error(), cause: err}
	}
	if p.Identity.PublicKey == "" {
		return &ErrOwnKeyNotReproduced{AID: aid, Why: "the archive does not say which key the identity is in force with"}
	}
	// The key that signed the archive is the key the seed was just shown to
	// make: the archive was made by whoever holds the secret it restores.
	// backup.OpenSigned already holds the signing key to the key in force at
	// the tip of the log the archive carries, which is the log the proof
	// reads, so this is reached only where the two readings of that log
	// differ; it is kept so that the claim above rests on a comparison here
	// and not on how another package reads the log.
	if p.signedBy != "" && p.signedBy != proof.PublicKey() {
		return &ErrOwnKeyNotReproduced{AID: aid, Why: "the key that signed the archive is not the key its root seed makes"}
	}
	return nil
}

// add files one contact's outcome where it belongs.
func (r *PairwiseReport) add(check *PairwiseVerification, notReproduced *PairwiseNotChecked) {
	switch {
	case notReproduced != nil:
		r.NotReproduced = append(r.NotReproduced, *notReproduced)
	case check != nil:
		r.Checked = append(r.Checked, *check)
	}
}

// verifyContactOfTheContract checks a contact whose identifier was made by the
// key derivation contract (purpose 1, scheme 1): the archive's root and the
// contact's 32 bytes must make the identifier the contact records. Its
// founding names no witness and anchors nothing, and commits to the Ed25519
// and ML-DSA-65 keys of generation 1, so it is built again exactly.
func verifyContactOfTheContract(rootSeed []byte, contact ContactPairwiseExpectation) (*PairwiseVerification, *PairwiseNotChecked) {
	notReproduced := func(reason string) (*PairwiseVerification, *PairwiseNotChecked) {
		return nil, &PairwiseNotChecked{ContactAID: contact.AID, Reason: reason}
	}
	if len(contact.KeyBytes) != keyderivation.RandomContextSize {
		return notReproduced("the archive does not carry the bytes this contact's key is made from")
	}
	key0, err := keyderivation.Ed25519Key(rootSeed, keyderivation.Contact, 0, contact.KeyBytes, 0)
	if err != nil {
		return notReproduced(fmt.Sprintf("this contact's key cannot be made from the archive's root: %v", err))
	}
	key1, err := keyderivation.Ed25519Key(rootSeed, keyderivation.Contact, 0, contact.KeyBytes, 1)
	if err != nil {
		return notReproduced(err.Error())
	}
	pq1, err := keyderivation.DerivePostQuantumKey(rootSeed, keyderivation.Contact, 0, contact.KeyBytes, 1)
	if err != nil {
		return notReproduced(err.Error())
	}
	pub := key0.Public().(ed25519.PublicKey)
	built, err := iacrypto.BuildEd25519Inception(pub, key1.Public().(ed25519.PublicKey), pq1.Digest)
	if err != nil {
		return notReproduced(err.Error())
	}
	if contact.RelationshipAID != "" && built.AID != contact.RelationshipAID {
		return notReproduced((&ErrRelationshipNotReproduced{ContactAID: contact.AID,
			RelationshipAID: contact.RelationshipAID, Derived: built.AID}).Error())
	}
	derived := NormalizePublicKeyB64(pub)
	check := &PairwiseVerification{ContactAID: contact.AID, PairwiseAID: built.AID, PublicKeyB64: derived, Matched: true}
	if expected := contact.PairwisePublicKey; expected != "" {
		matched, normExpected, _, err := PublicKeysEqual(expected, derived)
		if err != nil || !matched {
			return notReproduced("the pairwise key the archive records for this contact is not the one its bytes make")
		}
		check.ExpectedPublicKey = normExpected
	}
	return check, nil
}
