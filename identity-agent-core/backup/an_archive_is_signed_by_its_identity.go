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
// The signatures are indexed signatures of whatever types the key state in
// force lists, meeting its threshold. Where this Identity Agent's own keys do
// not meet that threshold (an identity whose owners hold keys of their own
// in its key state), it signs nothing, and the archive is written without these
// fields, as before.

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
	// Sign signs text with the keys this Identity Agent holds of the key state
	// at place, as indexed signatures that together meet its threshold, or
	// answers ErrCannotSignAsTheIdentity.
	Sign(text []byte, place KeyLogPlace) ([]string, error)
	// KeysAt is the key state in force at sn in the identity's own key log.
	KeysAt(sn string) (KeyLogPlace, error)
}

// ErrCannotSignAsTheIdentity is that this Identity Agent does not hold keys of
// its identity that meet the threshold in force. The archive is then written
// without the identity's signature, as before.
var ErrCannotSignAsTheIdentity = errors.New("this Identity Agent does not hold keys of its identity that meet the threshold in force")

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

// VerifyIdentitySigs checks that sigs are indexed signatures over text, each by
// the key at its index in place's key list, that together meet place's
// threshold. Each key verifies by its own type.
func VerifyIdentitySigs(text []byte, sigs []string, place KeyLogPlace) error {
	if len(sigs) == 0 {
		return errors.New("the archive carries no signature by its identity")
	}
	var positions []int
	seen := map[int]bool{}
	for _, s := range sigs {
		sig, err := keri.ParseIndexedSignature(s)
		if err != nil {
			return fmt.Errorf("a signature by the identity is unreadable: %w", err)
		}
		i := sig.At.Index
		if i < 0 || i >= len(place.Keys) {
			return fmt.Errorf("a signature by the identity names key %d, and the key state in force has %d", i, len(place.Keys))
		}
		if seen[i] {
			return fmt.Errorf("two signatures by the identity name key %d", i)
		}
		seen[i] = true
		if err := keri.VerifySignature(place.Keys[i], text, sig.Raw); err != nil {
			return fmt.Errorf("the identity's signature by key %d does not check: %w", i, err)
		}
		positions = append(positions, i)
	}
	ok, err := keri.SatisfiesThreshold(place.Threshold, positions)
	if err != nil {
		return fmt.Errorf("the key state's threshold cannot be read: %w", err)
	}
	if !ok {
		return errors.New("the identity's signatures do not meet the threshold of the keys in force")
	}
	return nil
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

// ErrNotEligible is that a complete archive signed by its identity is not one
// a restore by an owner's approval can open: a slot not sealed to an owner, a
// policy other than or, a passphrase layer or a split.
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
	if err := VerifyIdentitySigs(text, m.IdentitySigs, place); err != nil {
		return fmt.Errorf("%w: %v", ErrIdentitySignatureInvalid, err)
	}
	if m.SnapshotType == SnapshotFull && m.SelfSufficient {
		if !OnlyOwnersCanOpen(m) || m.BootstrapB64 != "" || m.SlotPolicy != PolicyOR {
			return ErrNotEligible
		}
	}
	return nil
}
