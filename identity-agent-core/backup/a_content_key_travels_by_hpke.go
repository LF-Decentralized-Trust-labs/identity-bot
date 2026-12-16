package backup

// The content key travels from an owner's device to a restoring machine
// sealed by HPKE (RFC 9180), and only so (ADR-029 Amendment 6,
// contracts/recovery/recovery-exchange.md): base mode, DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256, AES-256-GCM, to the restore key the machine made
// for one exchange, with a fixed info label and associated data the caller
// builds from values both sides hold before anything is sealed.

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"

	"identity-agent-core/diskspace"
	"identity-agent-core/iacrypto"
)

// RestoreContentKeyInfo is the HPKE info of a sealed content key.
const RestoreContentKeyInfo = "identity-agent-restore-content-key-v1"

// SealedContentKeySize is enc (32 bytes) then the ciphertext with its tag (48).
const SealedContentKeySize = 80

var restoreSuite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)

// ErrSealedKeyDoesNotOpen is a sealed content key that does not open: another
// restore key, other associated data, a changed byte, or a public key RFC 9180
// refuses.
var ErrSealedKeyDoesNotOpen = errors.New("the sealed content key does not open")

// NewRestoreKey makes a fresh X25519 restore key pair, the private half to be
// held in memory only for one exchange.
func NewRestoreKey() (private kem.PrivateKey, publicRaw []byte, err error) {
	pub, priv, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	raw, err := pub.MarshalBinary()
	return priv, raw, err
}

// SealContentKey seals a 32-byte content key to restorePublic with aad. ikmE is
// nil for fresh randomness; a vector passes its own (RFC 9180 DeriveKeyPair).
func SealContentKey(restorePublic, contentKey, aad, ikmE []byte) ([]byte, error) {
	if len(contentKey) != 32 {
		return nil, fmt.Errorf("a content key is 32 bytes")
	}
	pk, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(restorePublic)
	if err != nil {
		return nil, fmt.Errorf("the restore key is not an X25519 public key: %w", err)
	}
	sender, err := restoreSuite.NewSender(pk, []byte(RestoreContentKeyInfo))
	if err != nil {
		return nil, err
	}
	var rnd io.Reader = rand.Reader
	if ikmE != nil {
		rnd = bytes.NewReader(ikmE)
	}
	enc, sealer, err := sender.Setup(rnd)
	if err != nil {
		return nil, err
	}
	ct, err := sealer.Seal(contentKey, aad)
	if err != nil {
		return nil, err
	}
	return append(enc, ct...), nil
}

// OpenContentKey opens a sealed content key with the restore key and aad.
func OpenContentKey(restore kem.PrivateKey, sealed, aad []byte) ([]byte, error) {
	if len(sealed) != SealedContentKeySize {
		return nil, ErrSealedKeyDoesNotOpen
	}
	receiver, err := restoreSuite.NewReceiver(restore, []byte(RestoreContentKeyInfo))
	if err != nil {
		return nil, ErrSealedKeyDoesNotOpen
	}
	opener, err := receiver.Setup(sealed[:32])
	if err != nil {
		return nil, ErrSealedKeyDoesNotOpen
	}
	key, err := opener.Open(sealed[32:], aad)
	if err != nil || len(key) != 32 {
		return nil, ErrSealedKeyDoesNotOpen
	}
	return key, nil
}

// SealedKeyDigest is the Blake3-256 digest of a sealed content key, qb64.
func SealedKeyDigest(sealed []byte) (string, error) { return iacrypto.Blake3QB64(sealed) }

// RestorePrivateKeyFromSeed derives a restore key pair from a seed by RFC 9180
// DeriveKeyPair, for vectors.
func RestorePrivateKeyFromSeed(seed []byte) (kem.PrivateKey, []byte, error) {
	pub, priv := hpke.KEM_X25519_HKDF_SHA256.Scheme().DeriveKeyPair(seed)
	raw, err := pub.MarshalBinary()
	return priv, raw, err
}

// FreeBytes is the space free to this process on the file system holding dir.
func FreeBytes(dir string) (int64, error) { return diskspace.FreeBytes(dir) }
