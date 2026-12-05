package server

import (
	"fmt"
	"log"

	"identity-agent-core/iacrypto"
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
// sealed to, the identity a machine will be claimed with, the address the
// owner's name is read from, and the name and vouch the roster shows. A
// redeem refused after its proof was checked hands its invite back, so a
// captured body is still worth replaying, and everything in it is signed.
//
// The form, for an implementation in another language: one JSON object of
// these fifteen string fields, keys in sorted order, no whitespace, and no
// HTML escaping, so "<", ">" and "&" are written as themselves. Two characters
// ARE escaped, as encoding/json always escapes them: U+2028 is written as the
// six characters \u2028 and U+2029 as \u2029. Every other character is
// written as UTF-8, apart from the escapes JSON itself requires: the quotation
// mark and backslash as \" and \\, and control characters below U+0020 as \b,
// \f, \n, \r or \t where those exist and \u00XX (lower-case hex) otherwise.
// Bytes that are not valid UTF-8 are written as \ufffd, so a signer must send
// valid UTF-8 or its text will not match. The published vectors in
// TestTheSignedRedeemTextIsPlainSortedJSON pin these bytes. Exported so that
// an extension which mounts its own redeem route, and a device that redeems,
// build the same bytes from the same function.
//
// backup_seal_owner_bytes_b64 is in the text only where the redeem carries
// it, so the text of a redeem without it is the bytes it always was.
func SignerRedeemSigningInput(a SignerAcceptance) []byte {
	fields := map[string]string{
		"role":                                 signerRedeemRole,
		"invite_token":                         a.InviteToken,
		"pairwise_aid":                         a.PairwiseAID,
		"public_key":                           a.PublicKey,
		"owner_key":                            a.OwnerKey,
		"owner_next_key":                       a.OwnerNextKey,
		"owner_next_post_quantum_digest":       a.OwnerNextPostQuantumDigest,
		"owner_after_next_key":                 a.OwnerAfterNextKey,
		"owner_after_next_post_quantum_digest": a.OwnerAfterNextPostQuantumDigest,
		"backup_seal_public_key_b64":           a.BackupSealPublicKeyB64,
		"machine_owner_aid":                    a.MachineOwnerAID,
		"oobi":                                 a.OOBI,
		"name":                                 a.Name,
		"vouch_sig":                            a.VouchSig,
		"vouch_payload":                        a.VouchPayload,
	}
	if a.BackupSealOwnerBytesB64 != "" {
		fields["backup_seal_owner_bytes_b64"] = a.BackupSealOwnerBytesB64
	}
	return plainSortedJSON(fields)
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
	if err := theOwnerKeySignedTheRedeem(a); err != nil {
		return err
	}

	// Authorship is established. Whether the log is the whole history is asked
	// of the witnesses it designates, and a history they contradict, or one that
	// cannot be checked, is refused.
	//
	// A history nobody confirmed is accepted and recorded, not refused. The
	// identity an owner's device mints for one relationship names no witnesses,
	// so refusing would refuse every owner.
	//
	// THE CONCESSION, AND HOW LONG IT LASTS. An identity that names no
	// witnesses is accepted on its own log, and a presented log cannot show
	// an event withheld from it. So somebody holding a RETIRED key of such an
	// identity, who presents its log cut short before the rotation that
	// retired the key, passes this check. A machine's claim makes the same
	// concession, but there it is bounded by the claim's window and by a code
	// shown on the machine's own screen. Here nothing shortens it: it lasts as
	// long as the invite is outstanding, and is kept out only by the secrecy of
	// the invite's link. The attacker needs the link AND a retired key.
	// An identity that names witnesses closes it, because they are asked and a
	// longer history they hold contradicts the cut-short one (pinned by
	// TestARetiredKeyIsRefusedWhereTheIdentityNamesWitnesses, and the
	// concession by TestARetiredKeyWithALogCutShortRedeemsWhereNoWitnessIsNamed).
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

// theOwnerKeySignedTheRedeem is the second half of the two-way proof. The
// identifier's signature says "these owner keys are mine"; the owner key's own
// signature over the same text, which names the invite, the identifier and
// the owner keys, says "I belong with this identifier, at this invite". An
// owner key is never the identifier's own key: the two are made for
// different purposes, and one key in an organisation's list that also signed
// the person's sign-ins would tie the two together for anybody who saw both.
func theOwnerKeySignedTheRedeem(a SignerAcceptance) error {
	if a.OwnerKey == "" || a.OwnerNextKey == "" {
		return fmt.Errorf("a redeem has to give the key %s will own the organization with, and the one it commits to", a.PairwiseAID)
	}
	// An owner's next key is never committed to without the post-quantum key
	// of the same generation beside it (the key derivation contract), so a
	// redeem that gives a next owner key without its post-quantum digest, or
	// the key after next without its own, is refused.
	if !isABlake3Digest(a.OwnerNextPostQuantumDigest) {
		return fmt.Errorf("a redeem has to give the post-quantum digest beside the next owner key")
	}
	if a.OwnerAfterNextKey != "" && !isABlake3Digest(a.OwnerAfterNextPostQuantumDigest) {
		return fmt.Errorf("a redeem that gives the owner key after next has to give its post-quantum digest too")
	}
	owner := []string{a.OwnerKey, a.OwnerNextKey}
	if a.OwnerAfterNextKey != "" {
		owner = append(owner, a.OwnerAfterNextKey)
	}
	seen := map[string]bool{}
	for _, k := range owner {
		if k == a.PublicKey {
			return fmt.Errorf("an owner key given is %s's own key, and an owner key is a key of its own", a.PairwiseAID)
		}
		if seen[k] {
			return fmt.Errorf("the owner keys given for two generations are the same key")
		}
		seen[k] = true
	}
	if a.OwnerKeySignature == "" {
		return fmt.Errorf("this redeem carries no owner_key_signature, so the owner key it gives was not shown to agree to it")
	}
	key, err := iacrypto.KeyFromVerkeyQB64(a.OwnerKey)
	if err != nil {
		return fmt.Errorf("the owner key is not a key: %w", err)
	}
	ok, err := login.VerifyString(string(SignerRedeemSigningInput(a)), a.OwnerKeySignature, key)
	if err != nil || !ok {
		return fmt.Errorf("the owner key's signature over this redeem does not verify")
	}
	return nil
}
