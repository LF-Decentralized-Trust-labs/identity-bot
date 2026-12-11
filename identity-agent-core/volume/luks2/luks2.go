// Package luks2 reads and checks the LUKS2 header of a sealed machine's data
// volume, and recovers the volume key from it.
//
// The data device is supplied by the machine's host, so nothing on it is
// trusted until it has been checked here. The check is an allow-list: a header
// is accepted only if it has exactly the shape this software formats, and
// every field outside that shape is a refusal. What is checked is the copy the
// machine then uses, so it cannot change between the check and the use.
//
// References are to the LUKS2 On-Disk Format Specification, version 1.1.4
// ("on-disk format" below), and to cryptsetup's reference implementation.
package luks2

// The shape this software formats a data volume with. Every value here is
// passed to cryptsetup explicitly when the volume is formatted (FormatArgs),
// so the check below compares against what was asked for rather than against
// a default that could differ between versions.
const (
	// HeaderSize is hdr_size: one 4096-byte binary header and a 12 KiB JSON
	// area (on-disk format section 2.1, table 1, the smallest size).
	HeaderSize       = 0x4000
	binaryHeaderSize = 4096
	jsonAreaSize     = HeaderSize - binaryHeaderSize

	// KeyslotsSize is config.keyslots_size: the binary keyslot area, so that
	// the data segment starts at 16 MiB.
	KeyslotsSize = 16744448

	// DataOffset is where the encrypted data segment starts, and the length of
	// the header region read and checked: both header copies and the keyslot
	// area.
	DataOffset = 2*HeaderSize + KeyslotsSize

	// VolumeKeySize is the volume key, 512 bits for AES-256 in XTS mode.
	VolumeKeySize = 64

	// Cipher is the data segment's and every keyslot area's encryption, in
	// dm-crypt notation.
	Cipher = "aes-xts-plain64"

	// SectorSize is the data segment's encryption sector size.
	SectorSize = 512

	// The keyslot KDF: argon2id at exactly time cost KDFTime, memory
	// KDFMemoryKiB and KDFThreads threads, the values slotArgs writes for
	// every keyslot.
	KDFTime      = 4
	KDFMemoryKiB = 32768
	KDFThreads   = 1

	// The anti-forensic splitter (on-disk format section 3.2.4).
	afStripes = 4000
	afHash    = "sha256"

	// The key digest (section 3.4): PBKDF2-SHA256 over the volume key, at
	// exactly digestIterations. With --pbkdf-force-iterations, cryptsetup does
	// not benchmark the digest and writes PBKDF2's minimum, 1000
	// (lib/luks2/luks2_digest_pbkdf2.c, CRYPT_PBKDF_NO_BENCHMARK).
	digestIterations = 1000

	saltSize = 32
)

// The keyslots this software creates: the launch's own, and the owners'
// recovery slot added at adoption.
const (
	LaunchSlot   = "0"
	RecoverySlot = "1"
)

// RecoveryTokenType is the one token this software writes: the owners'
// recovery record, naming the recovery slot. Version 2 carries 32 owner bytes
// in every entry (ADR-089 Amendment 1).
const RecoveryTokenType = "identity-agent-owner-recovery-v2"

// The owners' recovery record's bounds. Each entry is an X25519 ephemeral
// public key, an AES-256-GCM sealed 32-byte secret, its nonce and 32 owner
// bytes (an owner identity's, or random for an entry that has none); the list is
// padded to a multiple of recoveryPadTo and is never longer than
// recoveryOwnersMax.
const (
	recoveryPadTo      = 8
	recoveryOwnersMax  = 64
	recoveryEPKLen     = 32
	recoveryWrappedLen = 48
	recoveryNonceLen   = 12
	recoveryOwnerLen   = 32
)

// FormatArgs are the cryptsetup luksFormat options that produce the shape this
// package accepts. The key is read from standard input.
func FormatArgs(device string) []string {
	return append([]string{"luksFormat", "--type", "luks2"}, append(slotArgs(),
		"--cipher", Cipher, "--key-size", "512", "--sector-size", "512",
		"--luks2-metadata-size", "16k", "--luks2-keyslots-size", "16352k",
		"--batch-mode", "--key-file", "-", device)...)
}

// AddKeyArgs are the cryptsetup luksAddKey options that add the recovery slot
// to a detached header file, authorised by the volume key read from
// volumeKeyFile and with the new key read from newKeyFile.
func AddKeyArgs(headerFile, volumeKeyFile, newKeyFile string) []string {
	return append([]string{"luksAddKey"}, append(slotArgs(),
		"--key-slot", RecoverySlot, "--volume-key-file", volumeKeyFile,
		"--batch-mode", headerFile, newKeyFile)...)
}

// slotArgs pins how a keyslot's key is stretched.
//
// Both keys a volume carries are 32 bytes of randomness rather than anything a
// person chose, so the only job left for the KDF is to be present and
// consistent: Argon2's memory hardness makes dictionary attacks on chosen
// passphrases expensive, and there is no dictionary here. The costs are pinned
// rather than benchmarked so that every instance writes the same costs and any
// instance can open a volume another created; and 32 MiB fits beside a running
// Identity Agent in the smallest instance, where a benchmarked cost sized
// against free memory can take the whole guest and be stopped by the kernel's
// out-of-memory killer while a keyslot is being added.
func slotArgs() []string {
	return []string{"--hash", "sha256", "--pbkdf", "argon2id",
		"--pbkdf-memory", "32768", "--pbkdf-parallel", "1", "--pbkdf-force-iterations", "4"}
}
