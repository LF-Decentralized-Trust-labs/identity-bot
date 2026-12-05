package volume

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os/exec"
	"strings"

	"golang.org/x/crypto/curve25519"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
)

// A way back in when the processor stops handing over the key.
//
// The volume opens with a key derived from this software's measurement, which
// is what keeps the operator out. It is also what makes the volume fragile: the
// measurement moves whenever the image is rebuilt, and the key the processor
// derives moves with the firmware level — so an ordinary security patch from
// the processor's manufacturer, applied by an operator who has done nothing
// wrong, leaves every volume on the machine unopenable.
//
// Without a second way in, that is not an outage. It is permanent data loss on
// a maintenance event nobody chose.
//
// So a second key slot holds a random secret, and that secret is sealed to the
// owner's public key. The instance keeps no copy: it can create the way back in
// and can never use it. Only the owner can, from a seed phrase that never
// touches this machine.
//
// The sealed secret lives in the volume's own header, outside the encrypted
// area, because it is needed precisely when the encrypted area cannot be
// opened. Storing it inside would be a key locked in the box it opens.

// recoveryTokenType marks the header entry as ours: v1 where no owner has
// owner bytes, v2 where one has (ADR-089 Amendment 1). In v2 every entry
// carries 32 bytes, the owner identity's own or, for an entry of the earlier
// scheme and for padding, random ones, so the entries stay alike.
const (
	recoveryTokenType   = "identity-agent-owner-recovery-v1"
	recoveryTokenTypeV2 = "identity-agent-owner-recovery-v2"
)

// OwnerArg is one owner as add-owner-recovery takes it: the seal key in
// base64, and where its owner identity has bytes, a colon and those bytes in
// base64. Standard base64 has no colon, so the two never run together.
func OwnerArg(keyB64, ownerBytesB64 string) string {
	if ownerBytesB64 == "" {
		return keyB64
	}
	return keyB64 + ":" + ownerBytesB64
}

// readOwnerArg reads OwnerArg back.
func readOwnerArg(arg string) (keyB64 string, ownerBytes []byte, err error) {
	keyB64, b64, has := strings.Cut(arg, ":")
	if !has {
		return keyB64, nil, nil
	}
	ownerBytes, err = backup.ReadOwnerBytes(b64)
	return keyB64, ownerBytes, err
}

// ownerRecoverySlot is what is written into the volume header.
//
// Everything here is safe in the clear: the sealed secret is useless without
// the owner's private half, and the header is readable by anyone holding the
// volume — which is the point, since recovery happens when nothing else works.
type ownerRecoverySlot struct {
	Type string `json:"type"`
	// Keyslots is the LUKS field naming which slots this token unlocks.
	Keyslots []string `json:"keyslots"`
	// Owners holds one sealed copy per owner, any of which recovers alone. An
	// organisation has an owner per signer, and requiring several to agree
	// would mean losing the data when one is unreachable.
	//
	// Padded — see recoveryPadTo. The number of entries here is deliberately
	// not the number of owners.
	Owners []sealedForOwner `json:"owners"`
}

// recoveryPadTo is the block the entry count is rounded up to.
//
// Naming no owner still left their number in plain sight, and for an
// organisation that number is its count of signers, published on every copy of
// its volume — including one an operator has taken away. That is a fact about
// how a company is run, readable by counting, and nobody consented to it.
//
// So the list is rounded up to a multiple of this and filled with entries
// sealed to keys that exist for one instruction and are never written down.
// Eight because it covers a sole trader and a normal board with one shape, and
// because the cost is bytes in a header.
//
// This bounds the leak rather than removing it: nine owners still shows as
// sixteen entries, so a very large organisation is distinguishable from a small
// one. Removing it entirely would mean a fixed count that either truncates
// somebody or wastes space on everybody, and truncating an owner means the one
// person who could recover the volume cannot.
const recoveryPadTo = 8

type sealedForOwner struct {
	// No owner is named. An organisation's list of owners is not something to
	// publish on every copy of its volume, and trying a handful of slots costs
	// nothing.
	EphemeralPublicKeyB64 string `json:"epk_b64"`
	WrappedSecretB64      string `json:"wrapped_b64"`
	NonceB64              string `json:"nonce_b64"`
	// OwnerBytesB64, in a v2 record, is the 32 bytes of the owner identity
	// this entry is sealed to, from which the owner's words make its key
	// (keyderivation.MachineOwnerSealKey), or random bytes for an entry that
	// has none. Random and naming nobody, as the rest of the entry.
	OwnerBytesB64 string `json:"owner_bytes_b64,omitempty"`
}

// ownerSealKey reads an owner's X25519 sealing key: 32 bytes in base64, in
// any of the four spellings but each in its one canonical string, as every
// key is read (iacrypto.DecodeSized). It arrives in the adoption request, so
// whitespace around it is not trimmed: it is not part of any spelling.
func ownerSealKey(pubB64 string) ([]byte, error) {
	pub, err := iacrypto.DecodeSized(pubB64, backup.X25519KeyLen, false)
	if err != nil {
		return nil, fmt.Errorf("not an X25519 public key: %w", err)
	}
	return pub, nil
}

// addOwnerRecovery gives the owner a way to open this volume.
//
// Called once the owner is known, which is at adoption rather than at first
// boot: before that there is no owner to seal anything to. The window between
// the two is the one time a volume exists with no way back in, and it is short
// by construction because an instance is adopted before it is used.
func addOwnerRecovery(device string, sealPublicKeysB64 []string, currentKey []byte) error {
	if len(sealPublicKeysB64) == 0 {
		return fmt.Errorf("no owner keys supplied, so there is nobody to give a way back in to")
	}

	// The secret that opens the second slot. Random, used once, and never
	// stored anywhere this machine can read it afterwards.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("could not generate a recovery secret: %w", err)
	}
	defer zero(secret)

	slot := ownerRecoverySlot{
		Type:     recoveryTokenType,
		Keyslots: []string{"1"},
	}
	withBytes := false
	ownersBytes := make([][]byte, len(sealPublicKeysB64))
	for i, arg := range sealPublicKeysB64 {
		_, b, err := readOwnerArg(arg)
		if err != nil {
			return fmt.Errorf("owner %d: %w", i, err)
		}
		ownersBytes[i] = b
		withBytes = withBytes || b != nil
	}
	if withBytes {
		slot.Type = recoveryTokenTypeV2
	}
	for i, arg := range sealPublicKeysB64 {
		pubB64, _, _ := readOwnerArg(arg)
		pub, err := ownerSealKey(pubB64)
		if err != nil {
			return fmt.Errorf("owner key %d: %w", i, err)
		}
		epk, wrapped, nonce, err := backup.SealBEK(pub, secret)
		if err != nil {
			return fmt.Errorf("could not seal the recovery secret to owner key %d: %w", i, err)
		}
		entry := sealedForOwner{
			EphemeralPublicKeyB64: base64.StdEncoding.EncodeToString(epk),
			WrappedSecretB64:      base64.StdEncoding.EncodeToString(wrapped),
			NonceB64:              base64.StdEncoding.EncodeToString(nonce),
		}
		if withBytes {
			b := ownersBytes[i]
			if b == nil {
				if b, err = randomOwnerBytes(); err != nil {
					return err
				}
			}
			entry.OwnerBytesB64 = base64.StdEncoding.EncodeToString(b)
		}
		slot.Owners = append(slot.Owners, entry)
	}

	if err := padOwners(&slot); err != nil {
		return err
	}

	// The slot is added using the key that already opens the volume, which is
	// the only key this instance has. Adding it before sealing would leave a
	// volume with a slot nobody can reach if the sealing then failed.
	if err := addKeySlot(device, currentKey, secret); err != nil {
		return err
	}

	body, err := json.Marshal(slot)
	if err != nil {
		return fmt.Errorf("could not encode the recovery record: %w", err)
	}
	if err := importToken(device, body); err != nil {
		// The slot exists and its secret is sealed, but nothing records how to
		// find it — which is the same as having no way back in, and worse
		// because it looks like there is one. Removed rather than left.
		_ = removeKeySlot(device, currentKey, secret)
		return fmt.Errorf("could not record how to use the recovery slot, so it was removed "+
			"rather than left looking usable: %w", err)
	}
	return nil
}

// padOwners brings the entry count up to a multiple of recoveryPadTo and
// shuffles the result, so neither the number of entries nor their order says
// anything about the owners.
//
// A padding entry is made the same way a real one is: a fresh X25519 keypair
// stands in for an owner, a random secret is sealed to it, and the private half
// is discarded before the function returns. That makes it a genuine sealed
// entry whose recipient does not exist — indistinguishable from a real one by
// anybody, including us, because the only thing that distinguishes them is a
// key nobody holds. Writing random bytes instead would have been cheaper and
// would have failed: sealed output is not uniform, and an entry that is uniform
// stands out from the ones that are not.
func padOwners(slot *ownerRecoverySlot) error {
	realCount := len(slot.Owners)
	target := ((realCount + recoveryPadTo - 1) / recoveryPadTo) * recoveryPadTo

	for len(slot.Owners) < target {
		decoyPriv := make([]byte, backup.X25519KeyLen)
		if _, err := rand.Read(decoyPriv); err != nil {
			return fmt.Errorf("could not generate a padding key: %w", err)
		}
		decoyPub, err := curve25519.X25519(decoyPriv, curve25519.Basepoint)
		zero(decoyPriv)
		if err != nil {
			return fmt.Errorf("could not derive a padding key: %w", err)
		}

		filler := make([]byte, backup.BEKLen)
		if _, err := rand.Read(filler); err != nil {
			return fmt.Errorf("could not generate a padding secret: %w", err)
		}
		epk, wrapped, nonce, err := backup.SealBEK(decoyPub, filler)
		zero(filler)
		if err != nil {
			return fmt.Errorf("could not seal a padding entry: %w", err)
		}
		entry := sealedForOwner{
			EphemeralPublicKeyB64: base64.StdEncoding.EncodeToString(epk),
			WrappedSecretB64:      base64.StdEncoding.EncodeToString(wrapped),
			NonceB64:              base64.StdEncoding.EncodeToString(nonce),
		}
		if slot.Type == recoveryTokenTypeV2 {
			b, err := randomOwnerBytes()
			if err != nil {
				return err
			}
			entry.OwnerBytesB64 = base64.StdEncoding.EncodeToString(b)
		}
		slot.Owners = append(slot.Owners, entry)
	}

	// Otherwise the real entries are the first ones, and padding that can be
	// identified by position is not padding.
	//
	// Fisher-Yates over crypto/rand rather than math/rand.Shuffle: the order is
	// the thing being hidden, so it cannot come from a generator whose output
	// is predictable from its seed.
	for i := len(slot.Owners) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return fmt.Errorf("could not shuffle the recovery entries: %w", err)
		}
		k := j.Int64()
		slot.Owners[i], slot.Owners[k] = slot.Owners[k], slot.Owners[i]
	}
	return nil
}

// HasOwnerRecovery reports whether this volume carries an owner's way back in.
//
// Exported because the agent needs to tell its owner. A volume encrypted to a
// launch measurement and nothing else is one firmware update from being
// unopenable, and that is a fact its owner is entitled to see before it
// happens rather than after.
func HasOwnerRecovery(device string) (bool, error) { return hasOwnerRecovery(device) }

// hasOwnerRecovery reports whether a way back in already exists.
//
// Checked before adding one, because adding a second would consume a key slot
// on every adoption attempt and leave secrets nobody holds.
func hasOwnerRecovery(device string) (bool, error) {
	// Stderr is captured, not discarded. cryptsetup says what went wrong there
	// and reports only a number through the exit status, so Output() — which
	// keeps stdout and drops stderr — turns every failure here into "exit
	// status 5" and leaves whoever reads the log with a number to search for.
	// This is the one command in the recovery path that was written that way,
	// and it is the one that has been failing.
	cmd := exec.Command("cryptsetup", "luksDump", "--dump-json-metadata", device)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = "and said nothing about why"
		}
		return false, fmt.Errorf("could not read the volume's header at %s: %w: %s",
			device, err, detail)
	}
	var meta struct {
		Tokens map[string]struct {
			Type string `json:"type"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(out, &meta); err != nil {
		return false, fmt.Errorf("the volume's header could not be read as JSON: %w", err)
	}
	for _, t := range meta.Tokens {
		if t.Type == recoveryTokenType || t.Type == recoveryTokenTypeV2 {
			return true, nil
		}
	}
	return false, nil
}

func addKeySlot(device string, existing, added []byte) error {
	// Same pinned derivation as the format, for the same reasons — and here it
	// is not a preference. Left to benchmark itself this is the call the
	// out-of-memory killer stopped, which is how a volume ended up with no way
	// back in while adoption reported success.
	cmd := exec.Command("cryptsetup", "luksAddKey", "--batch-mode",
		"--pbkdf", pbkdfAlgorithm, "--pbkdf-memory", pbkdfMemoryKB,
		"--key-file", "-", "--keyfile-size", fmt.Sprint(len(existing)),
		device, "/dev/stdin")
	// Both keys go in on the same pipe: the one that proves we may add a slot,
	// then the one being added. Neither is ever an argument, which every
	// process on the machine could read.
	cmd.Stdin = strings.NewReader(string(existing) + string(added))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("could not add the recovery slot: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeKeySlot(device string, existing, remove []byte) error {
	cmd := exec.Command("cryptsetup", "luksRemoveKey", "--batch-mode", device, "/dev/stdin")
	cmd.Stdin = strings.NewReader(string(remove))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("could not remove the recovery slot: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = existing
	return nil
}

func importToken(device string, body []byte) error {
	cmd := exec.Command("cryptsetup", "token", "import", device)
	cmd.Stdin = strings.NewReader(string(body))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("could not write the recovery record into the volume header: %w (%s)",
			err, strings.TrimSpace(string(out)))
	}
	return nil
}

// addOwnerRecoveryCommand is the operator-facing entry point.
//
//	identity-agent-core add-owner-recovery /dev/vdb <owner-seal-key-b64>[:<owner-bytes-b64>]...
//
// Idempotent: a volume that already has a way back in is left alone rather than
// given a second one, because each attempt would consume a key slot and leave a
// secret nobody holds.
func addOwnerRecoveryCommand(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: identity-agent-core add-owner-recovery <device> <owner-seal-key-b64>...")
	}
	device := args[0]

	already, err := hasOwnerRecovery(device)
	if err != nil {
		return err
	}
	if already {
		// Not an error. Adoption can be retried, and a retry must not keep
		// adding slots.
		return nil
	}

	key, err := secureenclave.DeriveKey("tenant-data-volume-v1")
	if err != nil {
		return fmt.Errorf("could not derive this volume's current key, so no recovery slot "+
			"can be added to it: %w", err)
	}
	defer zero(key)

	return addOwnerRecovery(device, args[1:], key)
}

// addOwnerRecoveryFor is addOwnerRecoveryCommand with the volume key
// supplied rather than derived, so the idempotence can be exercised off a
// processor that can derive one.
func addOwnerRecoveryFor(device string, sealPublicKeysB64 []string, currentKey []byte) error {
	already, err := hasOwnerRecovery(device)
	if err != nil {
		return err
	}
	if already {
		return nil
	}
	return addOwnerRecovery(device, sealPublicKeysB64, currentKey)
}

// randomOwnerBytes are bytes for an entry with no owner bytes of its own in a
// v2 record, so it looks like one that has them.
func randomOwnerBytes() ([]byte, error) {
	b := make([]byte, backup.OwnerBytesLen)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("could not make bytes for a recovery entry: %w", err)
	}
	return b, nil
}
