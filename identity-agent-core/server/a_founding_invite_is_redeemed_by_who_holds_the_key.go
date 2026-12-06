package server

import (
	"encoding/json"
	"fmt"
	"log"

	"identity-agent-core/enrolsecret"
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
//
// founding says the invite is one to found an organisation that has no
// identity yet (its own record says so, never the request). Such a redeem
// gives no owner key, because an owner key is made from the identifier an
// organisation's key log names its owner by, and there is none yet: it is
// refused if it gives one. Every other redeem gives owner keys, and each is
// shown to agree.
func (s *CoreServer) verifyTheRedeemerHoldsTheIdentity(a SignerAcceptance, founding bool) error {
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
	if founding {
		if err := aFoundingRedeemGivesNoOwnerKey(a); err != nil {
			return err
		}
	} else if err := theOwnerKeySignedTheRedeem(a); err != nil {
		return err
	}

	// Authorship is established. Whether the log is the whole history is asked
	// of the witnesses it designates, and a history they contradict, or one that
	// cannot be checked, is refused.
	//
	// A history nobody confirmed is accepted and recorded, not refused. The
	// identity an owner's device mints for one relationship names no witnesses,
	// so refusing would refuse every owner. (The identity a founding redeem is
	// made as is founded only with a witness that receipts it, so at a
	// founding one that names none is refused below. One whose witnesses do
	// not answer is accepted and logged, as anywhere else.)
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
	// AT A FOUNDING THE CONCESSION DOES NOT APPLY. The identity a founding
	// redeem is made as is founded only with a witness that receipts it, so
	// one that names none was not made as an honest device makes it, and is
	// refused (ADR-030 Amendment 3).
	if founding && c.Designated == 0 {
		return fmt.Errorf("the identity an organisation is founded with names witnesses, and %s names none", a.PairwiseAID)
	}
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

// aFoundingRedeemGivesNoOwnerKey refuses a founding redeem that gives an owner
// key or an owner key's signature. Nothing would check such a key against an
// organisation's log, because there is none yet.
func aFoundingRedeemGivesNoOwnerKey(a SignerAcceptance) error {
	if a.OwnerKeys != (OwnerKeys{}) || a.OwnerKeySignature != "" {
		return fmt.Errorf("a redeem of an invite to found an organisation gives no owner key: " +
			"an owner key is made from the identifier the organisation's key log names its owner by, and there is none yet")
	}
	return nil
}

// foundingVouchAction is the action a founding vouch names. No other check
// accepts it: an owner list shows a name only from a vouch that names the
// organisation's identifier (signedNameOf), and a founding vouch names none.
const foundingVouchAction = "found_org"

// foundingVouchText is what a person signs to agree to found an organisation
// that has no identity yet: that the identity signerAID agrees, at the invite
// whose token digests to "invite", to found an organisation of the name the
// invitation showed, and the name the person gives.
//
// The invite is named by its digest (enrolsecret.Digest), never by its token,
// so the vouch can be kept and shown without the code that redeems it.
func foundingVouchText(signerAID, inviteToken, orgName, name string) []byte {
	b, _ := json.Marshal(map[string]string{
		"v":          "VOUCH1",
		"action":     foundingVouchAction,
		"signer_aid": signerAID,
		"invite":     enrolsecret.Digest(inviteToken),
		"org_name":   orgName,
		"name":       name,
	})
	return b
}

// verifyTheFoundingVouch checks the founding vouch a redeem carries: the
// agreement to found THIS organisation, at THIS invite, as THIS identity,
// signed by the key the redeem already proved the identity holds. orgName is
// the name this organisation invites under.
func verifyTheFoundingVouch(a SignerAcceptance, orgName string) error {
	// The text is checked byte for byte against the one form a founding vouch
	// has, so no reader can take it for anything else: another key order,
	// another case of a key, or a key given twice is refused.
	if a.VouchPayload != string(foundingVouchText(a.PairwiseAID, a.InviteToken, orgName, a.Name)) {
		var v struct {
			Action  string `json:"action"`
			OrgName string `json:"org_name"`
		}
		_ = json.Unmarshal([]byte(a.VouchPayload), &v)
		switch {
		case v.Action != foundingVouchAction:
			return fmt.Errorf("the vouch is not an agreement to found an organisation")
		case v.OrgName != orgName:
			return fmt.Errorf("the agreement is to found an organisation named %q, and this one is named %q", v.OrgName, orgName)
		}
		return fmt.Errorf("the agreement to found the organisation is not one made by %s, at this invite, "+
			"in the name the redeem gives", a.PairwiseAID)
	}
	key, err := iacrypto.KeyFromVerkeyQB64(a.PublicKey)
	if err != nil {
		return fmt.Errorf("the key the redeem gives is not a key: %w", err)
	}
	if ok, err := login.VerifyString(a.VouchPayload, a.VouchSig, key); err != nil || !ok {
		return fmt.Errorf("the agreement to found the organisation is not signed by %s", a.PairwiseAID)
	}
	return nil
}
