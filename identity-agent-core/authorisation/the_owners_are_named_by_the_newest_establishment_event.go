package authorisation

import (
	"identity-agent-core/drivers"
)

// Who owns an identity is read from its own key log, one way, everywhere.
//
// An organisation names its owners, as KERI event seals, in its establishment
// events. The Identity Agent reads them here to decide who may act as an
// owner, and an offline verifier reads them here to check that an owner-signed
// request was signed by an owner the organisation names. The reading is
// drivers.OwnersFromKEL, which the two-log ownership check applies too, so the
// Identity Agent obeys exactly the owners every verifier sees. Why the seal has
// this shape is set out where the seal is written (ownerAnchorSeal, in the
// server).

// OwnerSealSN is the position an owner seal names: the owner's inception.
const OwnerSealSN = drivers.OwnerSealSN

// OwnersFromKEL returns the owners an identity's key log names now, in the
// order its establishment event lists them. The inception decides whether the
// identity is owned at all; its establishment events say by whom.
//
// Returns none when the identity names no owner, which is the ordinary case for
// a person's own Identity Agent: its identity is delegated, so its delegator is
// already in the event and it needs no separate anchor.
func OwnersFromKEL(kel []map[string]interface{}) ([]string, error) {
	return drivers.OwnersFromKEL(kel)
}

// IsNamedOwner reports whether aid is one of the owners the key log names now.
func IsNamedOwner(kel []map[string]interface{}, aid string) (bool, error) {
	owners, err := OwnersFromKEL(kel)
	if err != nil {
		return false, err
	}
	for _, o := range owners {
		if aid != "" && o == aid {
			return true, nil
		}
	}
	return false, nil
}

// OwnerFromSeal returns the owner an anchored seal names, if it is one. The
// reading is drivers.OwnerFromSeal, so a seal is read one way wherever it is
// read.
func OwnerFromSeal(seal map[string]interface{}) (owner string, isOwner bool, err error) {
	return drivers.OwnerFromSeal(seal)
}
