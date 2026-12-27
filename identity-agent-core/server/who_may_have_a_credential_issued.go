package server

import (
	"fmt"
	"net/http"

	"identity-agent-core/schemas"
)

// mayBeIssuedHere reports whether whoever sent r may have a credential of this
// schema issued, and answers r where they may not. Every route that issues,
// builds or records a credential of a schema its caller names asks it, before
// anything is signed, anchored or kept, and so does a route that issues one
// beside what it makes (ADR-045 Amendment 5, ADR-050 Amendment 9).
//
// Who may is the schema's own to say (schemas.MayHaveItIssued). The owner is
// asked for by name: a caller who is not a computer is not the owner for that.
func (s *CoreServer) mayBeIssuedHere(w http.ResponseWriter, r *http.Request, schemaSAID string) bool {
	// A placeholder identifier proves nothing about what a credential claims.
	// Credentials already issued under one are still honored; no new one is issued.
	if current := schemas.Legacy(schemaSAID); current != nil {
		writeError(w, http.StatusBadRequest, "Retired schema identifier",
			fmt.Sprintf("%s is a placeholder, not the digest of a schema. Issue %q under %s.", schemaSAID, current.Name, current.SAID))
		return false
	}
	name := "a credential of a schema this Identity Agent does not carry"
	if known := schemas.Get(schemaSAID); known != nil {
		name = fmt.Sprintf("a credential of the schema %q", known.Name)
	}
	switch schemas.WhoMayHaveItIssued(schemaSAID) {
	case schemas.TheOwnerOrAComputer:
		if s.isOwnerOrItsController(r) {
			return true
		}
		denyAuthorizationBecause(w, reasonNotAllowed, name+" is issued for the owner of this identity, or a computer they authorized")
	case schemas.TheOwner:
		if theGateAdmittedTheOwner(r) || s.isOwner(r) {
			return true
		}
		denyAuthorizationBecause(w, reasonOwnerOnly, name+" is issued only for the owner of this identity")
	default:
		denyAuthorizationBecause(w, reasonNotAllowed, name+" is not issued by this route: "+
			"it is issued when an asset is granted, or its machine approved")
	}
	return false
}

// mayBeWithdrawnHere reports whether whoever sent r may revoke a credential of
// this schema, and answers r where they may not. A credential of a schema that is
// the owner's only the owner withdraws, whoever had it issued, so a computer
// cannot end by its credential what is the owner's to end. Every other credential
// a computer withdraws as before: an employee's, and the grants and bodies it is
// answerable for.
func (s *CoreServer) mayBeWithdrawnHere(w http.ResponseWriter, r *http.Request, schemaSAID string) bool {
	if schemas.WhoMayHaveItIssued(schemaSAID) != schemas.TheOwner || theGateAdmittedTheOwner(r) || s.isOwner(r) {
		return true
	}
	denyAuthorizationBecause(w, reasonOwnerOnly, "a credential of this schema is issued only for the owner of an identity, so no computer revokes it")
	return false
}

// claimsFit reports whether a credential to holder may carry these claims, and
// answers where it may not: they name another holder ("i") than the one its record
// would, or a verifier holding this schema would refuse them. What a schema this
// core does not carry asks for is the caller's to get right.
func claimsFit(w http.ResponseWriter, schemaSAID, holder string, claims map[string]interface{}) bool {
	if named, says := claims["i"]; says && named != holder {
		writeError(w, http.StatusBadRequest, "The claims name another holder",
			`"i" among the claims is the holder: the same as holder_aid, or left out`)
		return false
	}
	built := schemas.Get(schemaSAID)
	if built == nil {
		return true
	}
	if err := built.CheckClaims(claims); err != nil {
		writeError(w, http.StatusBadRequest, "Claims do not match the schema", err.Error())
		return false
	}
	return true
}

// mayNameEdges reports whether whoever sent r may say what a credential rests on,
// and answers r where they may not: edges are the owner's to name. For a computer
// they are left out or empty, and /credential/issue finds the one there is to name.
func (s *CoreServer) mayNameEdges(w http.ResponseWriter, r *http.Request, edges map[string]interface{}) bool {
	if len(edges) == 0 || theGateAdmittedTheOwner(r) || s.isOwner(r) {
		return true
	}
	denyAuthorizationBecause(w, reasonOwnerOnly, "what a credential rests on (edges) is named only by the owner of this identity")
	return false
}
