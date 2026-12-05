package backup

// The key an owner opens one owned Identity Agent's backups with.
//
// An Identity Agent with owners seals its backups to each owner's public key. That key is not the owner's
// own (DeriveSealKeypair, which seals the owner's own identity): it is one key per owner identity, and an
// owner's device mints one owner identity for each Identity Agent it owns. So one leaked key opens one
// owned Identity Agent's backups, and the key an owner hands a machine says nothing about the owner's
// other machines or their own identity.
//
// An owner identity is made from 32 random bytes (ADR-089 Amendment 1), and its sealing key from the
// owner's root and those bytes (keyderivation.MachineOwnerSealKey). The machine writes the bytes in each
// sealed slot's header (KeySlot.OwnerBytesB64), so the recovery words alone find the key: for each slot
// that carries bytes, one derivation, and nothing searched. A sealed slot with no bytes is opened from
// the words only by their own key.

import (
	"encoding/base64"
	"fmt"

	"identity-agent-core/keyderivation"
)

const (
	// OwnerBytesLen is the length of the random bytes an owner identity is made from.
	OwnerBytesLen = 32
)

// MaxSealedSlots is the most owners an Identity Agent seals its backups to, and the most sealed slots
// an archive may carry for a restore to try. An Identity Agent has one slot per owner, and 64 owners is
// far past any that seals to them.
const MaxSealedSlots = 64

// ErrTooManySealedSlots is that an archive carries more sealed slots than a restore tries.
var ErrTooManySealedSlots = fmt.Errorf("this backup carries more than %d sealed slots, more than a restore "+
	"tries, so it is not opened", MaxSealedSlots)

// ReadOwnerBytes reads an owner identity's bytes: exactly OwnerBytesLen bytes, in standard base64 with
// padding, in that one spelling.
func ReadOwnerBytes(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(raw) != OwnerBytesLen || base64.StdEncoding.EncodeToString(raw) != b64 {
		return nil, fmt.Errorf("an owner identity's bytes are %d bytes in standard base64", OwnerBytesLen)
	}
	return raw, nil
}

// ErrNoSealKeyFromTheseWords is that no key the words give opens any sealed slot: neither the words' own
// key nor the key of the owner identity whose bytes a slot carries. It does not say the words are wrong,
// because it cannot tell that from an archive sealed to somebody else.
var ErrNoSealKeyFromTheseWords = fmt.Errorf("no key these words give opens a sealed slot of this backup: " +
	"neither their own key nor the key of an owner identity whose bytes a slot carries")

// sealedSlot is a sealed_x25519_v1 slot, decoded.
type sealedSlot struct{ eph, wrapped, nonce, ownerBytes []byte }

func sealedSlotsOf(slots []KeySlot) []sealedSlot {
	var out []sealedSlot
	for _, slot := range slots {
		if slot.Type != SlotSealedX25519 {
			continue
		}
		eph, err1 := DecodeB64(slot.EphemeralPubB64)
		wrapped, err2 := DecodeB64(slot.WrappedBEKB64)
		nonce, err3 := DecodeB64(slot.NonceB64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		var ownerBytes []byte
		if slot.OwnerBytesB64 != "" {
			b, err := ReadOwnerBytes(slot.OwnerBytesB64)
			if err != nil {
				continue
			}
			ownerBytes = b
		}
		out = append(out, sealedSlot{eph, wrapped, nonce, ownerBytes})
	}
	return out
}

func openAnySealed(priv []byte, slots []sealedSlot) []byte {
	for _, sl := range slots {
		if secret, err := UnsealBEK(priv, sl.eph, sl.wrapped, sl.nonce); err == nil {
			return secret
		}
	}
	return nil
}

// openSealedWithSeed opens a sealed slot with a key the seed gives (sealKeyThatOpens) and returns what the
// slot held.
func openSealedWithSeed(seed []byte, slots []KeySlot) ([]byte, error) {
	priv, secret, _, err := sealKeyThatOpens(seed, slots)
	wipe(priv)
	return secret, err
}

// SealedSlotKeyFrom is the public half of the key the seed gives that opens one of the archive's sealed
// slots, found as a restore finds it (sealKeyThatOpens), and the owner bytes that slot carries (nil where
// it was the seed's own key). ok is false where none does.
func SealedSlotKeyFrom(m Manifest, bip39Seed []byte) (pub, ownerBytes []byte, ok bool) {
	priv, _, ownerBytes, err := sealKeyThatOpens(bip39Seed, m.KeySlots)
	if err != nil {
		return nil, nil, false
	}
	defer wipe(priv)
	pub, err = PublicFromPrivate(priv)
	return pub, ownerBytes, err == nil
}

// sealKeyThatOpens finds the key the seed gives that opens a sealed slot: its own key first, which seals
// an Identity Agent with no owners, and then, for each slot that carries an owner identity's bytes, the
// key of that owner identity (keyderivation.MachineOwnerSealKey), tried on that slot. It returns that
// private key, what the slot held, and the slot's owner bytes (nil where it was the seed's own key).
func sealKeyThatOpens(seed []byte, slots []KeySlot) (priv, secret, ownerBytes []byte, err error) {
	sealed := sealedSlotsOf(slots)
	if len(sealed) == 0 {
		return nil, nil, nil, ErrNoSealKeyFromTheseWords
	}
	if len(sealed) > MaxSealedSlots {
		return nil, nil, nil, ErrTooManySealedSlots
	}
	own, _, err := DeriveSealKeypair(seed)
	if err != nil {
		return nil, nil, nil, err
	}
	if secret := openAnySealed(own, sealed); secret != nil {
		return own, secret, nil, nil
	}
	wipe(own)
	for _, sl := range sealed {
		if sl.ownerBytes == nil {
			continue
		}
		k, _, err := keyderivation.MachineOwnerSealKey(seed, sl.ownerBytes)
		if err != nil {
			// A seed that is not a root of the contract's size opens no owner's slot.
			continue
		}
		if opened, uerr := UnsealBEK(k, sl.eph, sl.wrapped, sl.nonce); uerr == nil {
			return k, opened, sl.ownerBytes, nil
		}
		wipe(k)
	}
	return nil, nil, nil, ErrNoSealKeyFromTheseWords
}
