package recovery

import (
	"encoding/base64"
	"encoding/json"

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
)

// A person's recovery words restore that person's own identity and nothing
// else. An identity with owners, an organisation's, is restored only by an
// owner's approval, signed from the owner's own device (ADR-029 Amendment 12):
// the owner proves who they are with their own identity's signature, and the
// words that recover that identity are never typed anywhere else. So a
// restore by the words is refused, before anything is written, where:
//
//   - this device is a machine: a machine holds an identity with owners, and
//     a person's own identity is restored only onto a person's device;
//   - the archive carries a machine's own root seed, which is an Identity
//     Agent with owners; or
//   - the archive's key log names owners, by an owner seal in any of its
//     establishment events.

// CodeTheOwnersApproveThisRestore is a restore by the words of an identity
// with owners, or onto a machine.
const CodeTheOwnersApproveThisRestore = "the_owners_approve_this_restore"

// ErrTheOwnersApproveThisRestore refuses a restore by the words of an
// identity with owners, or onto a machine.
type ErrTheOwnersApproveThisRestore struct{ Why string }

func (e *ErrTheOwnersApproveThisRestore) Error() string {
	return "recovery words restore only their own person's identity, and " + e.Why +
		": an owner approves its restore from their own device instead"
}

// theWordsAreNotTakenOn refuses a restore by the words before the words are
// used at all, on any device but a person's: on a machine because an owner
// approves its restore, and on a front end only, or a core told no kind,
// because nothing is restored there.
func theWordsAreNotTakenOn(kind devicekind.Kind) error {
	if kind == devicekind.Machine {
		return &ErrTheOwnersApproveThisRestore{Why: "this is a machine, which holds an identity with owners"}
	}
	if kind != devicekind.PersonsDevice {
		return &ErrNotOnThisKindOfDevice{Kind: kind, Why: "recovery words are used only on a person's device"}
	}
	return nil
}

// whyTheWordsDoNotRestoreThis is why a restore by the words of payload, once
// open, is refused, or nil where it is a person's own identity.
func whyTheWordsDoNotRestoreThis(payload *RestoredPayload) error {
	switch {
	case payload.rootSeed() != nil && !payload.TheWordsReproduceItsRootSeed():
		return &ErrTheOwnersApproveThisRestore{Why: "this archive carries a machine's own root seed, so its identity has owners"}
	case theLogNamesOwners(payload):
		return &ErrTheOwnersApproveThisRestore{Why: "this archive's key log names owners"}
	}
	return nil
}

// theLogNamesOwners is whether any establishment event of the archive's key
// log names owners, read from its signed bytes where it has them.
func theLogNamesOwners(payload *RestoredPayload) bool {
	if payload == nil {
		return false
	}
	for _, rec := range payload.KelEvents {
		raw := []byte(rec.EventJSON)
		if b, err := base64.StdEncoding.DecodeString(rec.RawBytesB64); err == nil && len(b) > 0 {
			raw = b
		}
		var fields map[string]interface{}
		if json.Unmarshal(raw, &fields) != nil {
			continue
		}
		switch fields["t"] {
		case "icp", "rot", "dip", "drt":
		default:
			continue
		}
		if owners, found, err := drivers.OwnerSetFromEvent(fields); err != nil || (found && len(owners) > 0) {
			return true
		}
	}
	return false
}
