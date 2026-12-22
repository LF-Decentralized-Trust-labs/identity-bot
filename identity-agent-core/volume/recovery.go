package volume

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/crypto/curve25519"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/volume/luks2"
)

// A way back in when the processor stops handing over the key.
//
// The volume opens with a key derived from this software's launch measurement
// and launch policy, which is what keeps the operator out. It is also what
// makes the volume fragile: the measurement moves whenever the image is
// rebuilt, and a change to how the processor derives the key — a firmware
// update applied by an operator who has done nothing wrong — can leave every
// volume on the machine unopenable.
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

// recoveryTokenType marks the header entry as ours; the header check accepts
// this one token and no other (luks2.RecoveryTokenType). Every entry carries
// 32 bytes (ADR-089 Amendment 1): the owner identity's own, from which the
// owner's words make its key, or, for a key given without them and for
// padding, random ones, so the entries stay alike.
const recoveryTokenType = luks2.RecoveryTokenType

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

// MostOwnerKeys is the most owners' keys the recovery record has room for in
// the header's metadata area: a slot for more is refused before it is written.
const MostOwnerKeys = 40

type sealedForOwner struct {
	// No owner is named. An organisation's list of owners is not something to
	// publish on every copy of its volume, and trying a handful of slots costs
	// nothing.
	EphemeralPublicKeyB64 string `json:"epk_b64"`
	WrappedSecretB64      string `json:"wrapped_b64"`
	NonceB64              string `json:"nonce_b64"`
	// OwnerBytesB64 is the 32 bytes of the owner identity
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
	return makeOwnerRecovery(device, sealPublicKeysB64, currentKey, false)
}

// makeOwnerRecovery writes the owners' recovery slot and its record. Where the
// volume has one already it is left alone, or with again set, taken out and
// made anew for the owners given: a fresh secret, so nothing that opened the
// slot before opens it now. Both changes are made to one checked copy, so a
// step that fails leaves the device as it was. A stop while the header is
// written back can leave a recovery slot that opens for nobody until it is
// made again; the launch slot is never changed.
func makeOwnerRecovery(device string, sealPublicKeysB64 []string, currentKey []byte, again bool) error {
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
		Keyslots: []string{luks2.RecoverySlot},
	}
	for i, arg := range sealPublicKeysB64 {
		pubB64, b, err := readOwnerArg(arg)
		if err != nil {
			return fmt.Errorf("owner %d: %w", i, err)
		}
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
		if b == nil {
			if b, err = randomOwnerBytes(); err != nil {
				return err
			}
		}
		entry.OwnerBytesB64 = base64.StdEncoding.EncodeToString(b)
		slot.Owners = append(slot.Owners, entry)
	}

	if err := padOwners(&slot); err != nil {
		return err
	}

	body, err := json.Marshal(slot)
	if err != nil {
		return fmt.Errorf("could not encode the recovery record: %w", err)
	}

	// From a checked copy of the header, never from the device: the launch
	// slot is unwrapped here to the volume key, the recovery slot and its
	// record are added to that copy, the result is checked again, and only
	// then is it written to the device. A copy that fails at any step is
	// discarded and the device is left as it was.
	hdr, err := readCheckedHeader(device)
	if err != nil {
		return err
	}
	if hdr.HasRecovery() && !again {
		return nil
	}
	volumeKey, err := luks2.Unwrap(hdr, luks2.LaunchSlot, currentKey)
	if err != nil {
		return fmt.Errorf("the volume's launch slot does not open with this launch's key: %w", err)
	}
	defer zero(volumeKey)

	region := hdr.Region
	if hdr.HasRecovery() {
		if region, err = dropRecoveryFromCopy(region); err != nil {
			return err
		}
		without, err := luks2.Check(region)
		if err != nil {
			return fmt.Errorf("the header without the earlier recovery slot did not pass the check, so nothing was written: %w", err)
		}
		if without.HasRecovery() {
			return fmt.Errorf("the earlier recovery slot is still in the header, so nothing was written")
		}
	}
	updated, err := addRecoveryToCopy(region, volumeKey, secret, body)
	if err != nil {
		return err
	}
	checked, err := luks2.Check(updated)
	if err != nil {
		return fmt.Errorf("the header with the recovery slot did not pass the check, so it was not written: %w", err)
	}
	for _, s := range []struct {
		slot string
		key  []byte
	}{{luks2.LaunchSlot, currentKey}, {luks2.RecoverySlot, secret}} {
		got, err := luks2.Unwrap(checked, s.slot, s.key)
		if err != nil || !bytes.Equal(got, volumeKey) {
			return fmt.Errorf("keyslot %s of the header with the recovery slot does not give the volume key, so it was not written", s.slot)
		}
		zero(got)
	}
	return writeBackHeader(device, updated)
}

// dropRecoveryFromCopy takes the recovery record and the recovery slot out of
// a copy of the header region in memory, with cryptsetup, which overwrites the
// slot's key material, and returns the copy. A test in this package stands
// another in its place.
var dropRecoveryFromCopy = func(region []byte) ([]byte, error) {
	var updated []byte
	err := withHeaderCopy(region, func(header string) error {
		for _, args := range [][]string{
			{"token", "remove", "--token-id", "0", header},
			{"luksKillSlot", "--batch-mode", header, luks2.RecoverySlot},
		} {
			if out, err := exec.Command("cryptsetup", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("could not take the earlier recovery slot out of the header (%s): %w (%s)",
					args[0], err, strings.TrimSpace(string(out)))
			}
		}
		b, err := os.ReadFile(header)
		updated = b
		return err
	})
	return updated, err
}

// addRecoveryToCopy adds the recovery slot, holding volumeKey under secret,
// and the recovery record to a copy of the header region in memory, with
// cryptsetup (luks2.AddKeyArgs), and returns the copy. A test in this package
// stands another in its place.
var addRecoveryToCopy = func(region, volumeKey, secret, record []byte) ([]byte, error) {
	var updated []byte
	err := withHeaderCopy(region, func(header string) error {
		if err := runWithKeys([][]byte{volumeKey, secret}, "cryptsetup",
			luks2.AddKeyArgs(header, "/dev/fd/3", "/dev/fd/4")...); err != nil {
			return fmt.Errorf("could not add the recovery slot: %w", err)
		}
		cmd := exec.Command("cryptsetup", "token", "import", "--token-id", "0", header)
		cmd.Stdin = bytes.NewReader(record)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("could not write the recovery record into the header: %w (%s)",
				err, strings.TrimSpace(string(out)))
		}
		b, err := os.ReadFile(header)
		updated = b
		return err
	})
	return updated, err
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
		b, err := randomOwnerBytes()
		if err != nil {
			return err
		}
		entry.OwnerBytesB64 = base64.StdEncoding.EncodeToString(b)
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
// Exported because the Identity Agent needs to tell its owner. A volume
// encrypted to its launch and nothing else is one image or firmware update from
// being unopenable, and that is a fact its owner is entitled to see before it
// happens rather than after.
func HasOwnerRecovery(device string) (bool, error) { return hasOwnerRecovery(device) }

// hasOwnerRecovery reports whether a way back in already exists.
//
// Checked before adding one, because adding a second would consume a key slot
// on every adoption attempt and leave secrets nobody holds.
func hasOwnerRecovery(device string) (bool, error) {
	hdr, err := readCheckedHeader(device)
	if err != nil {
		return false, err
	}
	return hdr.HasRecovery(), nil
}

// addOwnerRecoveryCommand is the operator-facing entry point.
//
//	identity-agent-core add-owner-recovery /dev/vdb <owner-seal-key-b64>[:<owner-bytes-b64>]...
//
// Idempotent: a volume that already has a way back in is left alone rather than
// given a second one, because each attempt would consume a key slot and leave a
// secret nobody holds.
func addOwnerRecoveryCommand(args []string) error {
	return ownerRecoveryCommand("add-owner-recovery", args, false)
}

// replaceOwnerRecoveryCommand makes the recovery slot again, for the owners
// given and no others, whether or not the volume has one: the owners changed.
//
//	identity-agent-core replace-owner-recovery /dev/vdb <owner-seal-key-b64>[:<owner-bytes-b64>]...
//
// The volume key does not change. Whoever holds the disk as it was before and
// was an owner then can still open that earlier copy.
func replaceOwnerRecoveryCommand(args []string) error {
	return ownerRecoveryCommand("replace-owner-recovery", args, true)
}

func ownerRecoveryCommand(name string, args []string, again bool) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: identity-agent-core %s <device> <owner-seal-key-b64>...", name)
	}
	device := args[0]

	// Nothing is derived while a swap area is active.
	if err := noSwapIsActive(); err != nil {
		return err
	}

	// One change to the header at a time: the Identity Agent asks for this at
	// adoption, at a restore and at every start.
	unlock, err := lockDevice(device)
	if err != nil {
		return err
	}
	defer unlock()

	already, err := hasOwnerRecovery(device)
	if err != nil {
		return err
	}
	if already && !again {
		// Not an error. Adoption can be retried, and a retry must not keep
		// adding slots.
		return nil
	}

	key, err := launchKey()
	if err != nil {
		return fmt.Errorf("could not derive this volume's current key, so no recovery slot "+
			"can be added to it: %w", err)
	}
	defer zero(key)

	return makeOwnerRecovery(device, args[1:], key, again)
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

// randomOwnerBytes are bytes for an entry with no owner bytes of its own, so
// it looks like one that has them.
func randomOwnerBytes() ([]byte, error) {
	b := make([]byte, backup.OwnerBytesLen)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("could not make bytes for a recovery entry: %w", err)
	}
	return b, nil
}
