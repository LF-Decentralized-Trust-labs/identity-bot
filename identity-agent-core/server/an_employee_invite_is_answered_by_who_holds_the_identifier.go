package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"identity-agent-core/login"
)

// An answer to an employee invite proves control of the identifier it names.
//
// An invite's code is carried in a link, so holding the code says nothing
// about who the holder is. The answer therefore carries the key log of the
// identifier it names and a signature, by the key that log puts in force, over
// the invite, the organisation, the identifier, everything the roster records
// from it and the time it was signed. The check is the one an owner's redeem
// and a machine's claim take (aKeyLogAndSignatureProveControl).
//
// FRESHNESS. An invite may be for several people, so using it does not end
// it, and its code alone would not make an old answer stale as it does for an
// owner's. So the time is signed too, and an answer is taken only within
// EmployeeRedeemSkew of it. Within that time a captured answer can add nobody
// but the person who signed it, whom the roster has already unless their row
// was deleted in that time.
//
// WHAT IT DOES NOT SAY. Who the person is: whoever holds the link can answer
// it as themselves. The organisation approves each person before they are
// admitted anywhere.

// employeeRedeemRole is in what is signed, so the signature is never taken for
// another exchange's, nor another's for this one.
const employeeRedeemRole = "redeem_employee_invite"

// EmployeeRedeemSkew is how far the time an answer was signed may be from this
// Identity Agent's clock, either way.
const EmployeeRedeemSkew = login.DefaultMaxSkewSeconds * time.Second

// EmployeeRedeemRequest is the body of an answer to an employee invite, as the
// person's device sends it.
//
// Exported for a project that keeps a roster of its own: it decodes this type,
// embedded in its own if it reads more (a photo, say), and asks
// VerifyEmployeeRedeem before it writes anything.
type EmployeeRedeemRequest struct {
	PairwiseAID string `json:"pairwise_aid"`
	Name        string `json:"name"`
	OOBI        string `json:"oobi"`
	// SignedAt is when it was signed, in RFC 3339.
	SignedAt string `json:"signed_at"`
	// KeyLog is the key log of PairwiseAID, in the form an owner's redeem
	// carries its own, and Signature is by the key it puts in force, over
	// EmployeeRedeemSigningInput.
	KeyLog    []map[string]interface{} `json:"key_log"`
	Signature string                   `json:"signature"`
}

// EmployeeRedeemSigningInput is the exact bytes a person's device signs to
// answer the employee invite with this code from the organisation orgAID, in
// the form SignerRedeemSigningInput describes.
func EmployeeRedeemSigningInput(inviteToken, orgAID string, b EmployeeRedeemRequest) []byte {
	return plainSortedJSON(map[string]string{
		"role":         employeeRedeemRole,
		"invite_token": inviteToken,
		"org_aid":      orgAID,
		"pairwise_aid": b.PairwiseAID,
		"name":         b.Name,
		"oobi":         b.OOBI,
		"signed_at":    b.SignedAt,
	})
}

// VerifyEmployeeRedeem refuses an answer to the employee invite with this code
// that does not prove its sender holds the identifier it names. Nothing is
// recorded. StatusOfARefusedRedeem is the status a route answers the refusal
// with.
//
// The caller looks the invite up first, so only somebody who holds a code has
// a key log checked.
func (s *CoreServer) VerifyEmployeeRedeem(inviteToken string, b EmployeeRedeemRequest) error {
	if b.PairwiseAID == "" {
		return fmt.Errorf("%w: pairwise_aid required", ErrRedeemMalformed)
	}
	// An earlier version sends neither. The person reads this on their device.
	if len(b.KeyLog) == 0 && b.Signature == "" {
		return anAgreementRefused{errors.New("this answer does not prove who sent it, because it was made by an earlier " +
			"version of the Identity Agent: update it on that device and open the invitation again")}
	}
	orgAID := s.thisIdentityAgentsIdentifier()
	if orgAID == "" {
		return fmt.Errorf("%w: this Identity Agent has no identity to invite anybody as", ErrInviteNotRedeemable)
	}
	// Nothing would be found wrong with it, so it is not called unproven.
	if s.KeriDriver == nil {
		return fmt.Errorf("%w: this Identity Agent cannot check a key log right now, so open the invitation again later", errCouldNotCheck)
	}
	at, err := time.Parse(time.RFC3339, b.SignedAt)
	if err != nil {
		return fmt.Errorf("%w: it does not say when it was signed", ErrRedeemNotProven)
	}
	if d := time.Since(at); d > EmployeeRedeemSkew || d < -EmployeeRedeemSkew {
		return anAgreementRefused{errors.New("this answer was signed too long ago, or the clock of that device is wrong: " +
			"check the clock and open the invitation again")}
	}
	if len(b.KeyLog) > login.MaxKeyLogEvents {
		return fmt.Errorf("%w: its key log has %d events, and at most %d are taken",
			ErrRedeemNotProven, len(b.KeyLog), login.MaxKeyLogEvents)
	}
	err = s.aKeyLogAndSignatureProveControl(b.PairwiseAID, "", b.KeyLog, b.Signature,
		EmployeeRedeemSigningInput(inviteToken, orgAID, b))
	if err == nil {
		// As at an owner's redeem, a history a witness contradicts is refused
		// and one nobody confirmed is not: an identifier made for one
		// relationship may name no witness.
		err = refusedByItsWitnesses(s.askTheWitnesses(b.PairwiseAID, b.KeyLog))
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRedeemNotProven, err)
	}
	return nil
}

// whyNoInviteAddsThem is the answer to somebody already on the roster who
// proved they are that person: an invite adds somebody new and changes no row.
// Somebody still waiting is told so, since the first answer may have been lost.
func whyNoInviteAddsThem(w http.ResponseWriter, status string) {
	switch status {
	case "pending":
		writeJSON(w, map[string]string{"status": "pending"})
	case "active":
		http.Error(w, "you are already an active employee of this organization", http.StatusConflict)
	default:
		http.Error(w, "this organization declined or removed you before, so an invitation does not add you: "+
			"ask its owner to approve you from the employee list", http.StatusConflict)
	}
}
