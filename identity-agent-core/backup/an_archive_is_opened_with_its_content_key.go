package backup

import (
	"crypto/hmac"
	"errors"
	"fmt"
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

// HeaderIsCanonical refuses a header that is not in its one form
// (contracts/recovery/recovery-exchange.md): a duplicate or unknown member,
// another order or spelling, or null for an empty list where the identity's
// fields are present.
func HeaderIsCanonical(arch *ArchiveFile) error { return manifestIsCanonical(arch) }
