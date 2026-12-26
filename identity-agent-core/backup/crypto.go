package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"identity-agent-core/ownkeys"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	BackupKEKInfoV1   = "identity-agent-backup-kek-v1"
	VaultKEKInfoV1    = "identity-agent-credential-vault-kek-v1"
	PairwiseHDInfoV1  = "identity-agent-pairwise-v1"
	Argon2MemoryKiB   = 64 * 1024 // 64 MiB — OWASP minimum class
	Argon2Iterations  = 3
	Argon2Parallelism = 4
	Argon2SaltLen     = 16
	GCMNonceLen       = 12
	BEKLen            = 32
)

// DefaultArgon2Params returns pinned Argon2id parameters stored in the archive manifest.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB:   Argon2MemoryKiB,
		Iterations:  Argon2Iterations,
		Parallelism: Argon2Parallelism,
		SaltLen:     Argon2SaltLen,
	}
}

// DeriveBackupKEK derives the 256-bit backup KEK from a BIP39 seed (64 bytes).
// Uses HKDF-SHA256 (for KEK slot; pairwise uses separate HD path).
func DeriveBackupKEK(bip39Seed []byte) ([]byte, error) {
	if len(bip39Seed) < 32 {
		return nil, fmt.Errorf("bip39 seed must be at least 32 bytes")
	}
	r := hkdf.New(sha256.New, bip39Seed, []byte("identity-agent-backup-salt-v1"), []byte(BackupKEKInfoV1))
	out := make([]byte, 32)
	if _, err := r.Read(out); err != nil {
		return nil, fmt.Errorf("hkdf backup kek: %w", err)
	}
	return out, nil
}

// DeriveVaultKEK derives the 256-bit credential-vault key from the root BIP39
// seed (64 bytes). Distinct HKDF salt/info domain-separate it from the backup KEK.
func DeriveVaultKEK(bip39Seed []byte) ([]byte, error) {
	if len(bip39Seed) < 32 {
		return nil, fmt.Errorf("bip39 seed must be at least 32 bytes")
	}
	r := hkdf.New(sha256.New, bip39Seed, []byte("identity-agent-vault-salt-v1"), []byte(VaultKEKInfoV1))
	out := make([]byte, 32)
	if _, err := r.Read(out); err != nil {
		return nil, fmt.Errorf("hkdf vault kek: %w", err)
	}
	return out, nil
}

// DeriveCeremonyInvitesTagKey derives the key that tags the file of invitations
// into ownership changes this device has accepted, from the root seed. Its own
// domain, so a key that says "this file is as this device wrote it" is not a
// key used for anything else.
func DeriveCeremonyInvitesTagKey(bip39Seed []byte) ([]byte, error) {
	if len(bip39Seed) < 32 {
		return nil, fmt.Errorf("bip39 seed must be at least 32 bytes")
	}
	r := hkdf.New(sha256.New, bip39Seed, []byte("identity-agent-ceremony-invites-salt-v1"), []byte("identity-agent/ceremony-invites-integrity/v1"))
	out := make([]byte, 32)
	if _, err := r.Read(out); err != nil {
		return nil, fmt.Errorf("hkdf ceremony invites tag key: %w", err)
	}
	return out, nil
}

// The fixed branches of m/44'/0'/0'/branch'/n' an identity's other keys come
// from, so the phrase alone finds them (ADR-061 section 1): the post-quantum
// next key of generation j at PostQuantumBranch/j, the messaging keyset of
// generation g at MessagingBranch/g.
const (
	PostQuantumBranch = ownkeys.PostQuantumBranch
	MessagingBranch   = 7000002
)

// DerivePairwisePostQuantumSeed derives the seed of the post-quantum next key
// that sits beside classical key [generation] of one relationship
// (ownkeys.DerivePairwisePostQuantumSeed).
func DerivePairwisePostQuantumSeed(bip39Seed []byte, relationshipIndex, generation int) ([]byte, error) {
	return ownkeys.DerivePairwisePostQuantumSeed(bip39Seed, relationshipIndex, generation)
}

// DerivePairwiseSeed derives an Ed25519 seed by SLIP-0010 from the root seed,
// at m / 44' / 0' / 0' / contactIndex' / keyIndex' (ownkeys.DerivePairwiseSeed).
func DerivePairwiseSeed(bip39Seed []byte, contactIndex, keyIndex int) ([]byte, error) {
	return ownkeys.DerivePairwiseSeed(bip39Seed, contactIndex, keyIndex)
}

// PairwisePublicKey returns the Ed25519 public key for a derived pairwise seed.
func PairwisePublicKey(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// The limits an archive's passphrase settings are held to before a key is
// derived with them. What this software writes, and has always written, is 3
// iterations, 64 MiB and a parallelism of 4 (DefaultArgon2Params), so the most
// memory is four times what any backup it made asks for.
const (
	argon2MostIterations = 16
	argon2LeastMemoryKiB = 8
	argon2MostMemoryKiB  = 256 * 1024 // 256 MiB
)

// check refuses settings outside the limits as a damaged archive's.
func (p Argon2Params) check() error {
	if p.Iterations < 1 || p.Iterations > argon2MostIterations ||
		p.MemoryKiB < argon2LeastMemoryKiB || p.MemoryKiB > argon2MostMemoryKiB ||
		p.Parallelism < 1 {
		return fmt.Errorf("%w: its passphrase settings are outside the limits (%d iterations, %d KiB of memory, parallelism %d)",
			ErrArchiveDamaged, p.Iterations, p.MemoryKiB, p.Parallelism)
	}
	return nil
}

// DerivePassphraseKEK stretches a user passphrase with Argon2id. Settings
// outside the limits are refused (ErrArchiveDamaged).
func DerivePassphraseKEK(passphrase string, salt []byte, params Argon2Params) ([]byte, error) {
	if len(salt) < 8 {
		return nil, fmt.Errorf("argon2 salt too short")
	}
	if err := params.check(); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(passphrase), salt, params.Iterations, params.MemoryKiB, params.Parallelism, 32)
	return key, nil
}

// NewBEK returns a random 256-bit Backup Encryption Key.
func NewBEK() ([]byte, error) {
	bek := make([]byte, BEKLen)
	if _, err := rand.Read(bek); err != nil {
		return nil, err
	}
	return bek, nil
}

// WrapBEK encrypts the BEK under a KEK using AES-256-GCM.
func WrapBEK(kek, bek []byte) (ciphertext, nonce []byte, err error) {
	if len(kek) != 32 || len(bek) != 32 {
		return nil, nil, fmt.Errorf("kek and bek must be 32 bytes")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, GCMNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return gcm.Seal(nil, nonce, bek, nil), nonce, nil
}

// UnwrapBEK decrypts a wrapped BEK.
func UnwrapBEK(kek, wrapped, nonce []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("kek must be 32 bytes")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("bek unwrap failed: the nonce is %d bytes, not %d", len(nonce), gcm.NonceSize())
	}
	plain, err := gcm.Open(nil, nonce, wrapped, nil)
	if err != nil {
		return nil, fmt.Errorf("bek unwrap failed: %w", err)
	}
	if len(plain) != 32 {
		return nil, fmt.Errorf("unexpected bek length %d", len(plain))
	}
	return plain, nil
}

// EncryptPayload seals plaintext under the BEK with AES-256-GCM.
func EncryptPayload(bek, plaintext []byte) (ciphertext, nonce []byte, err error) {
	if len(bek) != 32 {
		return nil, nil, fmt.Errorf("bek must be 32 bytes")
	}
	block, err := aes.NewCipher(bek)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, GCMNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nonce, nil
}

// DecryptPayload opens AES-256-GCM ciphertext.
func DecryptPayload(bek, ciphertext, nonce []byte) ([]byte, error) {
	if len(bek) != 32 {
		return nil, fmt.Errorf("bek must be 32 bytes")
	}
	block, err := aes.NewCipher(bek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("payload decrypt failed: the nonce is %d bytes, not %d", len(nonce), gcm.NonceSize())
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("payload decrypt failed: %w", err)
	}
	return plain, nil
}

// MnemonicToBIP39Seed converts a space-separated mnemonic to the standard BIP39 seed.
// Mirrors the Flutter Bip39.mnemonicToSeed implementation (PBKDF2-HMAC-SHA512).
func MnemonicToBIP39Seed(mnemonic string, passphrase string) ([]byte, error) {
	words := strings.Fields(strings.TrimSpace(mnemonic))
	// Exactly 24 words (BIP39, 256 bits), never another count. A recovery
	// phrase is not a password on the identity, it is the identity, so any
	// other count is refused rather than trusted: it is a mistyped phrase, a
	// phrase of another length, or not a phrase.
	//
	// And every word is in BIP39's list with the checksum matching, before
	// anything is derived (CheckRecoveryPhrase): PBKDF2 would make a seed from
	// any twenty-four strings.
	if err := CheckRecoveryPhrase(mnemonic); err != nil {
		return nil, err
	}
	return bip39PBKDF2(strings.Join(words, " "), passphrase)
}

// RecoveryPhraseWords is how many words a recovery phrase has: BIP39's 256
// bits of entropy and 8 of checksum.
const RecoveryPhraseWords = 24

// checkRecoveryPhraseLength is the one place the count of words in a recovery
// phrase is decided: 24.
func checkRecoveryPhraseLength(n int) error {
	if n != RecoveryPhraseWords {
		return fmt.Errorf("a recovery phrase is %d words, got %d", RecoveryPhraseWords, n)
	}
	return nil
}

// SeedKEKFromMnemonic derives the backup KEK from a mnemonic phrase.
func SeedKEKFromMnemonic(mnemonic string) ([]byte, error) {
	seed, err := MnemonicToBIP39Seed(mnemonic, "")
	if err != nil {
		return nil, err
	}
	return DeriveBackupKEK(seed)
}

// SeedKEKFromBIP39 derives the backup KEK from raw BIP39 seed bytes.
func SeedKEKFromBIP39(bip39Seed []byte) ([]byte, error) {
	return DeriveBackupKEK(bip39Seed)
}

// HMACBlake3Placeholder — delta state integrity uses Blake3 in manifest; local HMAC for delta file.
func DeltaStateHMAC(key, deltaJSON []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(deltaJSON)
	return mac.Sum(nil)
}

// EncodeB64 standard base64 without padding (for API transport).
func EncodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// DecodeB64 decodes standard base64.
func DecodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}
