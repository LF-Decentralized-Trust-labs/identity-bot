package backup

// An archive of an Identity Agent with owners is signed by the identity itself.
//
// The writer's mark says which machine wrote an archive, and is checked
// against a key somebody recorded when that machine was paired. A device that
// has lost that record, or never had it, cannot check it. So an archive whose
// only ways in are its owners' sealed slots also carries the identity's own
// signatures, made by the keys its key log puts in force where the log stood
// when the archive was made. Anybody holding the identity's public key log
// checks them, from the clear header alone: the signed text names the
// ciphertext's digest, a commitment to the content key, and the digest of the
// rest of the header, so it covers every slot, the policy and the writer's
// key. The identity signs first; the writer's mark is then made over the
// header with these signatures in it, as it always was.
//
// The signature is one indexed signature, by the Identity Agent's own key, of
// whatever type that key is. That key is at index 0 of the key state in force
// wherever the machine holds one: a founding by an exchange has one key, and an
// ownership ceremony puts the identity's own key first. So the signature is at
// index 0, and anybody can tell from the key log alone which key is the
// machine's. It does
// not meet the identity's whole signing threshold, and is not meant to: after
// an ownership ceremony the owners' keys are in the key state too, and a
// daily backup does not wait for them. What it proves is that the archive was
// made by the machine that holds one of the identity's own keys at that point
// in its history; a restore checks, after decrypting, that the archive's root
// seed derives that very key. It does not prove the owners agreed to this
// backup, and they need not: they approve the restore. Where this Identity
// Agent holds no key in the key state (its keys were handed to its owners),
// the archive is written without these fields, and status says it cannot be
// recovered by an owner's approval, and why.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/oneform"
)

// ContentKeyCommitmentLabel is what the content key is committed over.
const ContentKeyCommitmentLabel = "identity-agent-backup-content-key-commitment-v1"

// ArchiveTextRole is the role of the text an identity signs for its archive.
const ArchiveTextRole = "archive_of_identity"

// KeyLogPlace is a place in an identity's own key log: its sequence number in
// lowercase hex, the digest of the event there, and the keys and signing
// threshold in force at it.
type KeyLogPlace struct {
	SN        string
	SAID      string
	Keys      []string
	Threshold json.RawMessage
}

// ArchiveSigner lets an Identity Agent sign its archives as its own identity,
// and find the key state at a place in its own log again to check them.
type ArchiveSigner interface {
	// Place is where the identity's key log stands now.
	Place() (KeyLogPlace, error)
	// Sign signs text with this Identity Agent's own key, at index 0 of the
	// key state at place, as one indexed signature, or answers
	// ErrCannotSignAsTheIdentity where its key is not at index 0 there.
	Sign(text []byte, place KeyLogPlace) ([]string, error)
	// KeysAt is the key state in force at sn in the identity's own key log.
	KeysAt(sn string) (KeyLogPlace, error)
}

// ErrCannotSignAsTheIdentity is that this Identity Agent holds no key in its
// identity's key state in force. The archive is then written without the
// identity's signature, as before, and is not eligible for a restore by an
// owner's approval.
var ErrCannotSignAsTheIdentity = errors.New("this Identity Agent holds no key in its identity's key state in force")

// ContentKeyCommitment is HMAC-SHA256 keyed by the content key over
// ContentKeyCommitmentLabel, as standard base64.
func ContentKeyCommitment(bek []byte) string {
	mac := hmac.New(sha256.New, bek)
	mac.Write([]byte(ContentKeyCommitmentLabel))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// CiphertextDigest is the Blake3-256 digest of an archive's ciphertext, qb64.
func CiphertextDigest(ciphertext []byte) (string, error) {
	return iacrypto.Blake3QB64(ciphertext)
}

// HeaderDigest is the Blake3-256 digest of a header's bytes, qb64.
func HeaderDigest(headerBytes []byte) (string, error) {
	return iacrypto.Blake3QB64(headerBytes)
}

// UnsignedHeaderDigest is the digest of the header in its one form with
// auth_tag_b64 and identity_sigs left out.
func UnsignedHeaderDigest(m Manifest) (string, error) {
	m.AuthTagB64 = ""
	m.IdentitySigs = nil
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return HeaderDigest(raw)
}

// CarriesTheIdentitysSignature reports whether a header carries any of the
// fields an archive signed by its identity adds.
func CarriesTheIdentitysSignature(m Manifest) bool {
	return m.KelSN != "" || m.KelSAID != "" || m.CiphertextDigestQB64 != "" ||
		m.ContentKeyCommitmentB64 != "" || len(m.IdentitySigs) > 0
}

// ArchiveText is the text an identity signs for its archive, in the one form.
func ArchiveText(m Manifest) ([]byte, error) {
	unsigned, err := UnsignedHeaderDigest(m)
	if err != nil {
		return nil, err
	}
	complete := "false"
	if m.SnapshotType == SnapshotFull && m.SelfSufficient {
		complete = "true"
	}
	return oneform.Text(map[string]string{
		"ciphertext_digest":          m.CiphertextDigestQB64,
		"complete":                   complete,
		"content_key_commitment_b64": m.ContentKeyCommitmentB64,
		"created_at":                 m.CreatedAt,
		"identifier":                 m.IdentityAID,
		"kel_said":                   m.KelSAID,
		"kel_sn":                     m.KelSN,
		"role":                       ArchiveTextRole,
		"unsigned_header_digest":     unsigned,
	})
}

// VerifyIdentitySigs checks that sigs is exactly one indexed signature over
// text by the key at index 0 of place's key list, the machine's own, verified
// by that key's own type, and answers that key. It does not ask for the identity's whole signing
// threshold: the signature is the writing machine's own key's (see the top of
// this file), and whoever restores checks that the archive's seed derives the
// key answered.
func VerifyIdentitySigs(text []byte, sigs []string, place KeyLogPlace) (string, error) {
	if len(sigs) != 1 {
		return "", fmt.Errorf("an archive carries one signature by its identity's own key, and this one carries %d", len(sigs))
	}
	sig, err := keri.ParseIndexedSignature(sigs[0])
	if err != nil {
		return "", fmt.Errorf("the identity's signature is unreadable: %w", err)
	}
	i := sig.At.Index
	if i < 0 || i >= len(place.Keys) {
		return "", fmt.Errorf("the identity's signature names key %d, and the key state in force has %d", i, len(place.Keys))
	}
	if i != 0 {
		return "", fmt.Errorf("%w: the identity's signature is by key %d, and an archive is signed by the machine's own key, at index 0",
			ErrNotTheMachinesKey, i)
	}
	if err := keri.VerifySignature(place.Keys[i], text, sig.Raw); err != nil {
		return "", fmt.Errorf("the identity's signature by key %d does not check: %w", i, err)
	}
	return place.Keys[i], nil
}

// signAsTheIdentity fills in the fields an archive signed by its identity
// carries, signing last. The header must be otherwise complete: slots, policy,
// sections, nonce and the writer's key are all covered.
func signAsTheIdentity(m *Manifest, ciphertext, bek []byte, signer ArchiveSigner) error {
	place, err := signer.Place()
	if err != nil {
		return err
	}
	digest, err := CiphertextDigest(ciphertext)
	if err != nil {
		return err
	}
	signed := *m
	signed.KelSN, signed.KelSAID = place.SN, place.SAID
	signed.CiphertextDigestQB64 = digest
	signed.ContentKeyCommitmentB64 = ContentKeyCommitment(bek)
	signed.IdentitySigs = nil
	text, err := ArchiveText(signed)
	if err != nil {
		return err
	}
	sigs, err := signer.Sign(text, place)
	if err != nil {
		return err
	}
	signed.IdentitySigs = sigs
	*m = signed
	return nil
}

// The ways an archive's identity fields fail their check. Each wraps the detail.
var (
	ErrIdentityFieldsIncomplete = errors.New("the archive carries some of its identity's fields and not all of them")
	ErrCiphertextMismatch       = errors.New("the archive's ciphertext is not the one its header names")
	ErrContentKeyMismatch       = errors.New("the archive's commitment does not match its content key")
	ErrArchiveNotInLog          = errors.New("the archive's place in its identity's key log is not that log's")
	ErrIdentitySignatureInvalid = errors.New("the archive's signatures by its identity do not check")
)

// ErrNotTheMachinesKey is that an archive's signature is by a key of the
// identity other than the one at index 0, the machine's own.
var ErrNotTheMachinesKey = errors.New("the archive is not signed by the machine's own key")

// ErrNotEligible is that a complete archive signed by its identity is not one
// a restore by an owner's approval can open: a slot not sealed to an owner, a
// policy other than or, a passphrase layer, a split, or more sealed slots than
// a restore searches (MaxSealedSlots).
var ErrNotEligible = errors.New("this archive carries its identity's signature and has a way in other than an owner's sealed slot")

// checkTheIdentitySigned checks an archive's identity fields: every one is
// present, the ciphertext is the one named, the content key matches the
// commitment where it is still held (bek), the identity's signatures check
// against the key state the signer finds at kel_sn, and a complete archive is
// one only an owner's sealed slot opens.
func checkTheIdentitySigned(arch *ArchiveFile, bek []byte, signer ArchiveSigner) error {
	m := arch.Manifest
	if m.KelSN == "" || m.KelSAID == "" || m.CiphertextDigestQB64 == "" ||
		m.ContentKeyCommitmentB64 == "" || len(m.IdentitySigs) == 0 {
		return ErrIdentityFieldsIncomplete
	}
	digest, err := CiphertextDigest(arch.Ciphertext)
	if err != nil {
		return err
	}
	if digest != m.CiphertextDigestQB64 {
		return ErrCiphertextMismatch
	}
	if len(bek) > 0 && !hmac.Equal([]byte(ContentKeyCommitment(bek)), []byte(m.ContentKeyCommitmentB64)) {
		return ErrContentKeyMismatch
	}
	if signer == nil {
		return errors.New("there is no key log here to check the identity's signature against")
	}
	place, err := signer.KeysAt(m.KelSN)
	if err != nil {
		return fmt.Errorf("%w: the key state at %s cannot be read: %v", ErrArchiveNotInLog, m.KelSN, err)
	}
	if place.SAID != m.KelSAID {
		return fmt.Errorf("%w: it says the log stood at %s with %s, and the log holds %s there",
			ErrArchiveNotInLog, m.KelSN, m.KelSAID, place.SAID)
	}
	text, err := ArchiveText(m)
	if err != nil {
		return err
	}
	if _, err := VerifyIdentitySigs(text, m.IdentitySigs, place); err != nil {
		return fmt.Errorf("%w: %v", ErrIdentitySignatureInvalid, err)
	}
	if m.SnapshotType == SnapshotFull && m.SelfSufficient {
		if !OnlyOwnersCanOpen(m) || m.BootstrapB64 != "" || m.SlotPolicy != PolicyOR ||
			len(m.KeySlots) > MaxSealedSlots {
			return ErrNotEligible
		}
	}
	return nil
}

// RecoveryByApprovalEligible is what status says of an archive a restore by an
// owner's approval can open.
const RecoveryByApprovalEligible = "eligible"

// recoveryByApproval says whether an archive written for an Identity Agent
// with an owner is eligible for a restore by an owner's approval, or why not.
func recoveryByApproval(m Manifest, notSigned string) string {
	switch {
	case notSigned != "":
		return "not eligible for recovery by approval: " + notSigned
	case m.SnapshotType != SnapshotFull || !m.SelfSufficient:
		return "not eligible for recovery by approval: it is not a complete archive"
	default:
		return RecoveryByApprovalEligible
	}
}
