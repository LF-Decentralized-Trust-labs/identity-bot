package backup

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"fmt"
	"identity-agent-core/keyderivation"
)

// ErrNotEligibleForApproval is an archive a restore by an owner's approval
// does not open: a field it adds is missing, or it is not complete
// (archive_not_eligible).
var ErrNotEligibleForApproval = errors.New("this archive is not one a restore by an owner's approval opens")

// CheckEligible reads an archive's header and answers ErrNotEligibleForApproval
// (an added field missing, or not complete) or ErrNotEligible (a way in other
// than one to 64 owner's sealed slots, a policy other than or, a passphrase
// layer or a split), as contracts/recovery/recovery-exchange.md says.
func CheckEligible(m Manifest) error {
	if m.KelSN == "" || m.KelSAID == "" || m.CiphertextDigestQB64 == "" ||
		m.ContentKeyCommitmentB64 == "" || len(m.IdentitySigs) == 0 {
		return fmt.Errorf("%w: it does not carry its identity's signature", ErrNotEligibleForApproval)
	}
	if m.SnapshotType != SnapshotFull || !m.SelfSufficient {
		return fmt.Errorf("%w: it is not a complete archive", ErrNotEligibleForApproval)
	}
	if !OnlyOwnersCanOpen(m) || m.BootstrapB64 != "" || m.SlotPolicy != PolicyOR || len(m.KeySlots) > MaxSealedSlots {
		return ErrNotEligible
	}
	return nil
}

// ContentKeyMatches reports whether key is the one an archive commits to.
func ContentKeyMatches(m Manifest, key []byte) bool {
	return hmac.Equal([]byte(ContentKeyCommitment(key)), []byte(m.ContentKeyCommitmentB64))
}

// OpenArchiveWithContentKey decrypts an archive with its content key, given
// by an owner's device, and checks its sections. Nothing else opens it here.
func OpenArchiveWithContentKey(arch *ArchiveFile, key []byte) (*PayloadBundle, error) {
	if !ContentKeyMatches(arch.Manifest, key) {
		return nil, ErrContentKeyMismatch
	}
	return decryptBody(key, arch)
}

// SealedSlotOpensWithKey opens an archive's sealed slots with one owner seal
// private key and answers the content key a slot holds, for an owner's device.
func SealedSlotOpensWithKey(m Manifest, private []byte) ([]byte, bool) {
	secret := openAnySealed(private, sealedSlotsOf(m.KeySlots))
	return secret, secret != nil
}

// OwnerSlotOpenedFromItsBytes opens a sealed slot as a device with only the
// owner's root would: for each slot that carries an owner identity's bytes,
// the key made from the root and THOSE bytes, tried on that slot. It returns
// what the slot held and the bytes it carries. An owner's device runs it to
// prove the archive opens from the words alone, and then compares the bytes
// with the ones it holds for the owner identity.
//
// Where a slot carrying want opens, that slot is the answer, wherever it is in
// the header; otherwise the first slot that opens, so a caller can say its
// bytes are not want.
func OwnerSlotOpenedFromItsBytes(m Manifest, root, want []byte) (secret, ownerBytes []byte, ok bool) {
	for _, sl := range sealedSlotsOf(m.KeySlots) {
		if sl.ownerBytes == nil {
			continue
		}
		k, _, err := keyderivation.MachineOwnerSealKey(root, sl.ownerBytes)
		if err != nil {
			return nil, nil, false
		}
		opened, uerr := UnsealBEK(k, sl.eph, sl.wrapped, sl.nonce)
		wipe(k)
		if uerr != nil {
			continue
		}
		if bytes.Equal(sl.ownerBytes, want) {
			wipe(secret)
			return opened, sl.ownerBytes, true
		}
		if secret == nil {
			secret, ownerBytes, ok = opened, sl.ownerBytes, true
		} else {
			wipe(opened)
		}
	}
	return secret, ownerBytes, ok
}

// HeaderIsCanonical refuses a header that is not in its one form
// (contracts/recovery/recovery-exchange.md): a duplicate or unknown member,
// another order or spelling, or null for an empty list where the identity's
// fields are present.
func HeaderIsCanonical(arch *ArchiveFile) error { return manifestIsCanonical(arch) }
