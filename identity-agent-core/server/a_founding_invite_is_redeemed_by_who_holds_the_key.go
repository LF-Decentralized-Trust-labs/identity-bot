package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"

	"identity-agent-core/login"
)

// Redeeming a signer invite proves control of the identity it names.
//
// WHAT THIS CLOSES. The invite token is carried in a link or a QR code, and the
// identifier an organisation's inception names as its owner is public: an
// inception is part of the identifier's own content. A redeem used to need only
// those two and a key, which it sealed as the owner's. So whoever saw the link
// could redeem first, under the anchored identifier, with a key of their own.
// The guards that were there (nothing sealed yet, and the identifier matches
// the anchor) were both met by that request. Once sealed, the stranger's key
// answered for the owner, and a verified log of the real owner never reached it,
// so the seal kept outranking the owner.
//
// The fix is the one a machine's claim already uses (claim_proves_control.go):
// the redeem carries the named identity's key log and a signature, by the key
// that log puts in force, over text that binds this invite and every field the
// redeem records. Both are checked by aKeyLogAndSignatureProveControl, the same
// function that checks a claimant, so the two cannot be held to different
// standards. The token stops being a bearer secret and becomes one factor of
// two.
//
// FRESHNESS. A machine's claim signs a challenge the machine issued. A redeem
// has no round trip to carry one, and needs none: the invite token is a random
// value the inviter minted, it is spent by the redeem that uses it, and it is in
// what is signed. A signature captured from one redeem therefore redeems no
// other invite, and the invite it was made for is spent by the honest redeem.
//
// WHAT IS PROVEN, AND WHAT IS NOT. This proves that whoever redeemed holds the
// identity they named. Where the organisation's inception already names its
// owner, that settles who may found it. Where it names nobody, the first holder
// of the token who proves an identity of their own is accepted, as before: an
// invite to a person not yet known can say nothing more about who they are.

// signerRedeemRole is in what a redeemer signs, so its signature can never be
// offered as another exchange's, nor another's as a redeem.
const signerRedeemRole = "redeem_signer_invite"

// SignerRedeemSigningInput is the exact bytes an invited owner's device signs to
// redeem a signer invite.
//
// Every field the redeem records is in it. Leaving one out would let it be
// changed on the way while the signature still verified: the key that is
// sealed, the keys committed to for the next rotations, the key backups are
// sealed to, the identity a machine will be claimed with, and the address the
// owner's name is read from.
//
// The form, for an implementation in another language: one JSON object of
// these eleven string fields, keys in sorted order, no whitespace, and no HTML
// escaping (an address carrying "&" is written as "&", not "\u0026"). Exported
// so that an extension which mounts its own redeem route, and a device that
// redeems, build the same bytes from the same function.
func SignerRedeemSigningInput(a SignerAcceptance) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]string{
		"role":                           signerRedeemRole,
		"invite_token":                   a.InviteToken,
		"pairwise_aid":                   a.PairwiseAID,
		"public_key":                     a.PublicKey,
		"next_public_key":                a.NextPublicKey,
		"next_post_quantum_digest":       a.NextPostQuantumDigest,
		"after_next_public_key":          a.AfterNextPublicKey,
		"after_next_post_quantum_digest": a.AfterNextPostQuantumDigest,
		"backup_seal_public_key_b64":     a.BackupSealPublicKeyB64,
		"machine_owner_aid":              a.MachineOwnerAID,
		"oobi":                           a.OOBI,
	})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// verifyTheRedeemerHoldsTheIdentity is the gate this file exists for. It runs
// before anything is recorded or sealed.
func (s *CoreServer) verifyTheRedeemerHoldsTheIdentity(a SignerAcceptance) error {
	if a.PairwiseAID == "" {
		return fmt.Errorf("a redeem has to say which identity is redeeming")
	}
	if a.PublicKey == "" {
		return fmt.Errorf("a redeem has to say which key will sign for %s", a.PairwiseAID)
	}
	if a.OwnerSignature == "" {
		return fmt.Errorf("this redeem carries no owner_signature, so it proves only that "+
			"somebody has the invite, not that they hold %s", a.PairwiseAID)
	}
	if len(a.OwnerKEL) == 0 {
		return fmt.Errorf("this redeem carries no owner_kel for %s, so there is nothing to "+
			"check its signature against", a.PairwiseAID)
	}
	// A public route checks this log for anybody who asks, so its length is
	// bounded as a sign-in's is. An identity minted for one relationship has an
	// inception and at most a little after it.
	if len(a.OwnerKEL) > login.MaxKeyLogEvents {
		return fmt.Errorf("the key log for %s has %d events; a redeem carries at most %d",
			a.PairwiseAID, len(a.OwnerKEL), login.MaxKeyLogEvents)
	}
	if err := s.aKeyLogAndSignatureProveControl(a.PairwiseAID, a.PublicKey, a.OwnerKEL,
		a.OwnerSignature, SignerRedeemSigningInput(a)); err != nil {
		return err
	}

	// Authorship is established. Whether the log is the whole history is asked
	// of the witnesses it designates, and a history they contradict, or one that
	// cannot be checked, is refused.
	//
	// A history nobody confirmed is accepted and recorded, not refused. The
	// identity an owner's device mints for one relationship names no witnesses,
	// so refusing would refuse every owner. What that leaves open is an
	// identity that rotated and is presented without its rotation by somebody
	// holding its retired key, which needs the retired key as well as the invite.
	c := s.askTheWitnesses(a.PairwiseAID, a.OwnerKEL)
	if c.Unverified != "" {
		return fmt.Errorf("this history cannot be corroborated: %s", c.Unverified)
	}
	if c.Contradicted {
		return fmt.Errorf("this history is not the whole history: %s", c.Why)
	}
	if !c.Corroborated() && c.Designated > 0 {
		log.Printf("[signer] %s redeemed on a history its witnesses did not confirm "+
			"(%d named, %d answered signed, %d held the events of %d needed)",
			a.PairwiseAID, c.Designated, c.Asked, c.Held, c.Required)
	}
	return nil
}
