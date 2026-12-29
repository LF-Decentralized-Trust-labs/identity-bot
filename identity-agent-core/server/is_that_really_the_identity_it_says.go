package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/endpointrecord"
)

// Checking that the identity answering at an address is the one it claims.
//
// A COMPUTER ASKING TO ACT FOR AN IDENTITY HAS TO CHECK THE OTHER WAY TOO.
// Everything else in this area is about the agent satisfying itself that a
// request came from a machine it authorised. This is the reverse, and it was
// missing entirely: the machine took the identifier the agent reported at face
// value and wrote it down as the identity it now fronts for. Anything at that
// address could name any identity and be believed — and once it is written
// down, every later launch trusts it.
//
// WHAT MAKES THE ANSWER WORTH ANYTHING is two checks, and neither is enough
// alone. A key event log is self-verifying: the identifier is derived from the
// inception event, so a log that checks out cannot name an identifier other
// than the one it belongs to. It does not say who is answering. So the address
// is then asked to prove, to a challenge made now,
// that it holds the keys the log has in force (ADR-062, "an address also shows
// it holds the keys"). The proof is of the address's host and port. What it does
// not tell apart is in the limits there.
//
// It runs on the ASKING computer's own core, because that is the only party
// with an engine it controls. Asking the agent to verify itself would be asking
// the thing under question to answer for itself.

type verifyIdentityRequest struct {
	// AID is what the far side claims to be.
	AID string `json:"aid"`
	// OobiURL is where its key history is published.
	OobiURL string `json:"oobi_url"`
}

type verifyIdentityResponse struct {
	// Verified is the whole answer. False for every reason — unreachable, no
	// history published, a history that did not check out, one that names a
	// different identity — because a caller acting on this has the same choice
	// in all of them, and telling them apart invites treating some as good
	// enough.
	Verified bool `json:"verified"`
	// AID as established by the log, which the caller compares against what it
	// was told. Empty when nothing was established.
	AID string `json:"aid,omitempty"`
	// PublicKey the log puts in force, for a caller that wants to check a
	// signature against it later.
	PublicKey string `json:"public_key,omitempty"`
	// Why, in words for a person, when it is not verified.
	Why string `json:"why,omitempty"`
}

func (s *CoreServer) handleVerifyAnIdentityElsewhere(w http.ResponseWriter, r *http.Request) {
	var req verifyIdentityRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be JSON", err.Error())
		return
	}
	aid := strings.TrimSpace(req.AID)
	oobi := strings.TrimSpace(req.OobiURL)
	if aid == "" || oobi == "" {
		writeError(w, http.StatusBadRequest,
			"say which identity, and where its key history is published", "")
		return
	}

	if s.KeriDriver == nil {
		// Said rather than assumed. A machine with no engine cannot check this,
		// and answering "not verified" would be indistinguishable from a failed
		// check — which is the difference between "do not trust that" and "this
		// computer cannot tell".
		writeError(w, http.StatusNotImplemented,
			"this computer has no key engine, so it cannot check who is at that address",
			"an identity that cannot be checked must not be acted on")
		return
	}

	writeJSON(w, s.verifyAnIdentityElsewhere(aid, oobi, nil))
}

// verifyAnIdentityElsewhere is that check, for a caller that already has a key engine. holds, when
// given, is an entry the identity's log must have.
func (s *CoreServer) verifyAnIdentityElsewhere(aid, oobi string, holds *keyLogEntry) verifyIdentityResponse {
	// The address the identity's own routes hang off, which is what will be
	// dialled from now on and so what has to prove itself.
	at, err := whereAnIdentityIsServed(oobi, aid)
	if err != nil {
		return verifyIdentityResponse{Why: err.Error()}
	}

	client := s.peerClient(15*time.Second, oobi)
	events, err := fetchKELWith(client, oobi)
	if err != nil {
		return verifyIdentityResponse{
			Why: fmt.Sprintf("could not read the key history at %s: %v", oobi, err)}
	}
	if len(events) == 0 {
		return verifyIdentityResponse{
			Why: "that address published no key history, so nothing there can be checked"}
	}

	// key log not taken in: reports what that address proves of itself; nothing of it is kept.
	val, verr := s.KeriDriver.ValidateKEL(aid, events)
	if verr != nil {
		return verifyIdentityResponse{
			Why: fmt.Sprintf("the check could not run: %v", verr)}
	}
	if !val.KelVerified {
		why := "that key history did not check out"
		if len(val.ValidationErrors) > 0 {
			why = val.ValidationErrors[0]
		}
		return verifyIdentityResponse{Why: why}
	}
	// VERIFIED WITH NO KEY IS NOT VERIFIED, the same rule as the contact check
	// next door and for the same reason: an answer of yes with nothing to check
	// signatures against is one nobody can act on, and it would be acted on
	// anyway.
	if val.CurrentPublicKey == "" {
		return verifyIdentityResponse{
			Why: "that key history checked out and named no current key, which is " +
				"not something this computer can act on"}
	}

	if holds != nil {
		if err := logHoldsTheEntry(aid, events, *holds); err != nil {
			return verifyIdentityResponse{Why: err.Error()}
		}
	}

	if err := addressProvesTheKey(client, at, aid, events); err != nil {
		// An Identity Agent that carried a note is new enough to give a proof. That an older identity's
		// log says nothing of the keys proved is no matter of version, and the owner named that identity.
		cannotProve := errors.Is(err, didcomm.ErrNothingTiesTheKeys) || (holds == nil && errors.Is(err, errNoKeyProofGiven))
		if !cannotProve || !s.isAlreadyAFrontEndFor(aid, at) {
			why := fmt.Sprintf("that address did not prove it holds the identity's keys: %v", err)
			if errors.Is(err, errNoKeyProofGiven) {
				why += " (the Identity Agent there may need updating)"
			}
			return verifyIdentityResponse{Why: why}
		}
		log.Printf("[front-end] %s gave no proof that it holds the keys of %s; this computer already acts "+
			"for that identity there, so it goes on as before", at, aid)
	}

	return verifyIdentityResponse{
		Verified:  true,
		AID:       aid,
		PublicKey: val.CurrentPublicKey,
	}
}

// isAlreadyAFrontEndFor is whether this computer is recorded as a front end for
// aid at address, its path included: several Identity Agents can share one host.
//
// Such a computer asks this question again when its authorisation has ended and
// it asks to act once more. An Identity Agent from before the key proof gives
// none, and one whose log commits to no keyset may give one that nothing ties
// to the identity. Refusing either would lock out a computer paired with it. The
// record is the address this computer already dials every day, so going on there
// lets in no other. An address whose proof does not hold is refused here like
// any other, and a computer not yet paired is never let past without one.
func (s *CoreServer) isAlreadyAFrontEndFor(aid, address string) bool {
	f, err := s.whatThisCoreIsAFrontEndFor()
	return err == nil && f != nil && f.AgentAID == aid && isTheSameAddress(f.AgentURL, address)
}

// isTheSameAddress is whether a and b are one origin and one path under it, a
// slash at the end aside.
func isTheSameAddress(a, b string) bool {
	where := func(address string) (origin, path string) {
		u, err := url.Parse(address)
		if err != nil {
			return "", ""
		}
		if origin, err = endpointrecord.OriginOf(address); err != nil {
			return "", ""
		}
		return origin, strings.TrimRight(u.EscapedPath(), "/")
	}
	originA, pathA := where(a)
	originB, pathB := where(b)
	return originA != "" && originA == originB && pathA == pathB
}
