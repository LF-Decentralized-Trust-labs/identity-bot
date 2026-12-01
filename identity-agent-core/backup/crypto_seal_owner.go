package backup

// The key an owner opens one owned Identity Agent's backups with.
//
// An Identity Agent with owners seals its backups to each owner's public key. That key is not the owner's
// own (DeriveSealKeypair, which seals the owner's own identity): it is one key per owner identity, and an
// owner's device mints one owner identity for each Identity Agent it owns. So one leaked key opens one
// owned Identity Agent's backups, and the key an owner hands a machine says nothing about the owner's
// other machines or their own identity.
//
// It is keyed on the owner identity's derivation index, not its identifier, so the recovery phrase alone
// finds it: the seed gives every index, while an identifier also depends on the witnesses chosen when it
// was minted. A restore tries the indexes from OwnerIdentityIndexBase upward, OwnerIdentitySearchBound of
// them, against every sealed slot. Other implementations check their keys against the committed vectors
// in testdata/seal-owner-vectors.json.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	// SealOwnerInfoV1 labels the HKDF of an owner's key for one owned Identity Agent. It is neither
	// SealInfoV1 (a person's own key) nor SealAppInfoV1 (a utility app's), so none of them is ever another.
	SealOwnerInfoV1 = "identity-agent-backup-seal-owner-v1"

	// OwnerIdentityIndexBase is the first derivation index an owner identity is minted at: the base of the
	// pool owner identities are allocated from. It is part of the contract, because a restore searches
	// from it.
	OwnerIdentityIndexBase = 2000001

	// OwnerIdentitySearchBound is how many indexes from the base a restore tries. Every owner identity a
	// device mints takes the next index and none is reused: one for each Identity Agent owned, and a fresh
	// one after a founding is given up, a duplicitous owner log or a break-glass replacement. 1024 is far
	// past what one person mints, and searching all of it is about a thousand derivations per sealed slot.
	// A device mints no seal key for an index past it, so nothing is sealed that a restore cannot find.
	OwnerIdentitySearchBound = 1024
)

// MaxSealedSlots is the most sealed slots an archive may carry for a restore from the recovery phrase to
// search. Each slot costs the whole range of owner identity keys, OwnerIdentitySearchBound X25519 exchanges,
// so an archive with many slots could make a restore run for minutes; an Identity Agent has one slot per
// owner, and 64 owners is far past any that seals to them.
const MaxSealedSlots = 64

// ErrTooManySealedSlots is that an archive carries more sealed slots than a restore searches.
var ErrTooManySealedSlots = fmt.Errorf("this backup carries more than %d sealed slots, more than a restore "+
	"from the recovery phrase searches, so it is not opened", MaxSealedSlots)

// ErrOwnerIndexOutOfBound is that an owner identity's derivation index is outside the indexes a restore
// searches, so a key derived for it could seal backups nobody could find the key to open.
var ErrOwnerIndexOutOfBound = fmt.Errorf("an owner identity's index must be from %d to %d, the indexes a restore searches",
	OwnerIdentityIndexBase, OwnerIdentityIndexBase+OwnerIdentitySearchBound-1)

// DeriveOwnerSealKeypair derives the X25519 key an owner opens one owned Identity Agent's backups with,
// from the owner's root seed and the derivation index of the owner identity it minted for that Identity
// Agent: HKDF-SHA256, salt SealSaltV1, info = SealOwnerInfoV1 then the index in four bytes, big endian.
// The construction is DeriveAppSealKeypair's, with the index in place of the utility app's identifier
// and epoch.
func DeriveOwnerSealKeypair(rootSeed []byte, index int) (private, public []byte, err error) {
	if len(rootSeed) < 32 {
		return nil, nil, errors.New("the root seed must be at least 32 bytes")
	}
	if index < OwnerIdentityIndexBase || index >= OwnerIdentityIndexBase+OwnerIdentitySearchBound {
		return nil, nil, ErrOwnerIndexOutOfBound
	}
	private, err = deriveOwnerSealPrivate(rootSeed, uint32(index))
	if err != nil {
		return nil, nil, err
	}
	public, err = curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("derive owner seal public key: %w", err)
	}
	return private, public, nil
}

func deriveOwnerSealPrivate(rootSeed []byte, index uint32) ([]byte, error) {
	info := binary.BigEndian.AppendUint32([]byte(SealOwnerInfoV1), index)
	private := make([]byte, X25519KeyLen)
	if _, err := hkdf.New(sha256.New, rootSeed, []byte(SealSaltV1), info).Read(private); err != nil {
		return nil, fmt.Errorf("hkdf owner seal key: %w", err)
	}
	return private, nil
}

// OwnerSealPublicKeys is the public key of every owner identity index a restore searches, in index order.
// For a caller that must recognise any of them, such as a check that a restore key is none of its own.
func OwnerSealPublicKeys(rootSeed []byte) ([][]byte, error) {
	out := make([][]byte, 0, OwnerIdentitySearchBound)
	for i := 0; i < OwnerIdentitySearchBound; i++ {
		_, pub, err := DeriveOwnerSealKeypair(rootSeed, OwnerIdentityIndexBase+i)
		if err != nil {
			return nil, err
		}
		out = append(out, pub)
	}
	return out, nil
}

// ErrNoSealKeyFromTheseWords is that no key the words give opens any sealed slot: neither the words' own
// key nor an owner key at any index a restore searches. It does not say the words are wrong, because it
// cannot tell that from an archive sealed to somebody else or to an owner identity past the bound.
var ErrNoSealKeyFromTheseWords = fmt.Errorf("no key these words give opens a sealed slot of this backup: "+
	"neither their own key nor the key of an owner identity at any index from %d to %d",
	OwnerIdentityIndexBase, OwnerIdentityIndexBase+OwnerIdentitySearchBound-1)

// sealedSlot is a sealed_x25519_v1 slot, decoded.
type sealedSlot struct{ eph, wrapped, nonce []byte }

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
		out = append(out, sealedSlot{eph, wrapped, nonce})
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
	priv, secret, err := sealKeyThatOpens(seed, slots)
	wipe(priv)
	return secret, err
}

// SealedSlotKeyFrom is the public half of the key the seed gives that opens one of the archive's sealed
// slots, found as a restore finds it: the seed's own key, or an owner identity's key at an index a restore
// searches. ok is false where none does.
func SealedSlotKeyFrom(m Manifest, bip39Seed []byte) (pub []byte, ok bool) {
	priv, _, err := sealKeyThatOpens(bip39Seed, m.KeySlots)
	if err != nil {
		return nil, false
	}
	defer wipe(priv)
	pub, err = PublicFromPrivate(priv)
	return pub, err == nil
}

// sealKeyThatOpens finds the key the seed gives that opens a sealed slot: its own key first, which seals
// an Identity Agent with no owners, and then the owner key at every index from the base to the bound.
// It returns that private key and what the slot held.
//
// The owner search runs to the bound whether or not a key has already opened a slot, and says nothing
// about which index did, so how long it takes and what it returns are the same for every index.
func sealKeyThatOpens(seed []byte, slots []KeySlot) (priv, secret []byte, err error) {
	sealed := sealedSlotsOf(slots)
	if len(sealed) == 0 {
		return nil, nil, ErrNoSealKeyFromTheseWords
	}
	if len(sealed) > MaxSealedSlots {
		return nil, nil, ErrTooManySealedSlots
	}
	own, _, err := DeriveSealKeypair(seed)
	if err != nil {
		return nil, nil, err
	}
	if secret := openAnySealed(own, sealed); secret != nil {
		return own, secret, nil
	}
	wipe(own)
	for i := uint32(0); i < OwnerIdentitySearchBound; i++ {
		k, err := deriveOwnerSealPrivate(seed, OwnerIdentityIndexBase+i)
		if err != nil {
			return nil, nil, err
		}
		if opened := openAnySealed(k, sealed); opened != nil && secret == nil {
			priv, secret = k, opened
			continue
		}
		wipe(k)
	}
	if secret == nil {
		return nil, nil, ErrNoSealKeyFromTheseWords
	}
	return priv, secret, nil
}
