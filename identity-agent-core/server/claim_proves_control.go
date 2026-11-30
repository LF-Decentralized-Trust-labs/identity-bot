package server

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"

	"identity-agent-core/login"
)

// Proving that whoever is claiming a computer controls the identity they claim
// as.
//
// WHAT THIS REPLACES. The whole of the old check was two string comparisons:
// the presented token against the expected one, and the presented identifier
// against the expected one. The claimant also supplied the public key that
// would be sealed in as the owner's, and it was taken at face value. So the
// token was a bearer secret — whoever held it could claim as any identifier
// they liked, with any key, and the machine would seal it in permanently.
//
// A machine in a data centre survived that only because of WHEN it is told who
// to expect: while it is reachable by the host that started it and by nobody
// else. That window, not the token, was doing the work. A computer on an
// ordinary network has no such window — it is reachable from the moment it
// starts — so the same code there is a race that anybody on the network can
// enter.
//
// So the fix is not a second mechanism for computers you are sitting at. It is
// the missing half of the first one: MAKE THE CLAIMANT PROVE CONTROL. Once a
// claim proves who is making it, where the machine sits stops mattering, and
// both cases become the same exchange.
//
// WHAT IS PROVEN, AND WHAT IS NOT. This establishes that whoever sent the claim
// holds the private key of the identifier they are claiming as. It does not
// establish that they are the person the machine was meant for. On a machine
// that was told an identifier in advance, that second question is answered by
// the comparison against what it was told. On a machine offered from its own
// screen there is nothing to compare against, so the answer is: the first valid
// claim wins, and the code was only ever displayed on the machine itself. That
// is a race an attacker has to win while standing at your desk, rather than
// something they can do later from a photograph — which is worth stating
// plainly rather than implying the signature settles it.

// pairingChallenge is the nonce a claimant has to sign.
//
// Signed over rather than merely echoed, and bound to this machine and this
// offer, so a signature captured from one exchange cannot be replayed into
// another — including against a different machine that happens to be mid-offer.
func newPairingChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// kelToPresent finds the key log for one of this device's own pairwise
// identities.
//
// Two places to look, because a pairwise identity minted for a machine may be
// claimed minutes later or days later. The in-memory registry has it
// immediately; the store has it across a restart. A rental reserved today and
// collected tomorrow depends on the second, so an identity that exists only in
// memory is not good enough on its own.
func (s *CoreServer) kelToPresent(aid string) []map[string]interface{} {
	// The stored form first: it carries the canonical bytes each event was
	// signed over and the signature itself, which is what proves authorship.
	// The in-memory registry holds the parsed events only — readable, and
	// unverifiable, so it is the fallback rather than the answer.
	if kel := s.ownKELForIntroduction(aid); len(kel) > 0 {
		return kel
	}
	if kel, ok := s.getPairwiseKEL(aid); ok {
		return kel
	}
	return nil
}

// aKeyLogAndSignatureProveControl checks that a presented key log proves its
// own authorship and that a signature over this exchange was made by the key
// that log puts in force.
//
// One check for every identity a claim names, the claimant and a separately
// named owner alike, so that the two cannot come to be held to different
// standards.
func (s *CoreServer) aKeyLogAndSignatureProveControl(
	aid, offeredKey string, kel []map[string]interface{}, signature string, signed []byte,
) error {
	if s.KeriDriver == nil {
		// Refuse rather than skip. A machine that cannot check the proof must
		// not seal an owner in on the strength of an unchecked one.
		return fmt.Errorf("%w: this instance cannot verify a key log right now, and sealing "+
			"an owner in without verifying one is how a machine ends up answering to whoever asked first", errCouldNotCheck)
	}

	result, err := s.KeriDriver.ValidateKEL(aid, kel)
	if err != nil {
		return fmt.Errorf("%w: could not check the key log for %s: %v", errCouldNotCheck, aid, err)
	}
	// KelVerified is the strict question — every event signed, and signed by
	// the key the log itself puts in force. LogSound only says it parses and
	// chains, which a log somebody wrote themselves also does.
	if !result.KelVerified {
		return fmt.Errorf("the key log for %s does not prove its own authorship (%v), so it "+
			"establishes nothing about who controls that identity", aid, result.ValidationErrors)
	}
	if result.CurrentPublicKey == "" {
		return fmt.Errorf("the key log for %s names no key currently in force", aid)
	}

	// THE KEY IS TAKEN FROM THE LOG, NOT FROM THE REQUEST. This is what stops
	// a claimant sealing in a key of their own choosing: the value they sent is
	// checked against what the log actually puts in force, and disagreement is
	// refused rather than resolved in their favour.
	if offeredKey != "" && offeredKey != result.CurrentPublicKey {
		return fmt.Errorf("the key offered for %s is not the one its own log puts in "+
			"force; the log says %s", aid, result.CurrentPublicKey)
	}

	pub, err := login.DecodeVerkey(result.CurrentPublicKey)
	if err != nil {
		return fmt.Errorf("the key %s's log puts in force cannot be read: %w", aid, err)
	}
	ok, err := login.VerifyString(string(signed), signature, pub)
	if err != nil {
		return fmt.Errorf("the signature offered for %s could not be checked: %w", aid, err)
	}
	if !ok {
		return fmt.Errorf("the signature offered for %s was not made over this exchange by the "+
			"key its log puts in force, so whoever sent it does not hold that identity", aid)
	}
	return nil
}

// theWitnessesDoNotRefuse asks somebody other than the presenter whether a key
// log is the whole history of its identity.
//
// A presented log cannot reveal an event that was withheld from it: somebody
// who held a key, and kept back the rotation that retired it, can present the
// earlier log and sign with the old key. So every identity a claim names is put
// to the witnesses its own log designates, the claimant and a separately named
// owner alike. A history a witness contradicts, or one that cannot be checked,
// is refused on every machine. One that nobody could confirm is refused where
// this machine can always reach a witness (see mustBeCorroborated) and recorded
// where it cannot.
func (s *CoreServer) theWitnessesDoNotRefuse(aid string, kel []map[string]interface{}) error {
	c := s.askTheWitnesses(aid, kel)
	if c.Unverified != "" {
		return fmt.Errorf("this history cannot be corroborated: %s", c.Unverified)
	}
	if c.Contradicted {
		return fmt.Errorf("this history is not the whole history: %s", c.Why)
	}
	if !c.Corroborated() && s.mustBeCorroborated() {
		return fmt.Errorf("nobody other than whoever presented it could confirm %s's history "+
			"(%d witnesses named, %d answered signed, %d held the events and %d are needed, %d were empty, %d behind, %d failed; receipts to the threshold at every establishment event: %v). A machine that somebody else set up can "+
			"always reach a witness, so being unable to is a reason to refuse rather than "+
			"to proceed", aid, c.Designated, c.Asked, c.Held, c.Required, c.Empty, c.Behind, c.Failed, c.ReceiptsMet)
	}
	if !c.Corroborated() {
		// Recorded, not refused. This is a computer somebody is sitting at: it
		// may have no working network at all, which is the case the presented
		// log exists for. Refusing would make a machine unable to be set up in
		// exactly the situation setting it up is most normal.
		log.Printf("[pairing] %s accepted on an UNCORROBORATED history (%d witnesses named, "+
			"%d answered signed, %d held the events of %d needed, %d empty, %d behind, %d failed, receipts met: %v) — accepted because this machine was offered from its own screen, "+
			"where the person is present; a rented machine would refuse",
			aid, c.Designated, c.Asked, c.Held, c.Required, c.Empty, c.Behind, c.Failed, c.ReceiptsMet)
	}
	return nil
}

// mustBeCorroborated reports whether this machine should refuse a history
// nobody else could confirm.
//
// The distinction is not about how much a machine is trusted; it is about what
// it can reach. A machine somebody else set up was reached by a provisioning
// host before anyone could claim it, so it has a network and can always ask a
// witness — being unable to is a genuine signal. A computer being set up on
// somebody's desk may have no route out at all, and refusing there would make
// the ordinary case impossible while stopping nobody: the person is standing in
// front of it.
//
// So the question is answered by HOW THIS MACHINE WAS OFFERED, which it already
// knows: told by a host, or offered from its own screen.
func (s *CoreServer) mustBeCorroborated() bool {
	_, live := localPairingOffer()
	return !live
}
