package server

import (
	"fmt"
	"log"
	"slices"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A grant or body of an AI agent or an app is issued into the identity's
// registry, where its withdrawal is an event anybody can check
// (issueAssetCredential). One whose record names no registry is not taken for
// one: whoever asks whether it is in force passes over it (ADR-045 Amendment 5).
// Whoever asks what there is to withdraw still finds it.
//
// A computer's Controller Grant is not among them. What lets a computer in is
// its row in the list of computers its owner authorized, which only authorizing
// it makes (theGrantDoesNotStand), and what it may authorize rests on its
// grant's log in the registry (grantStillStands).

// isOutsideARegistry reports whether c is a grant or body of an AI agent or an
// app whose record names no registry.
func isOutsideARegistry(c store.CredentialRecord) bool {
	return c.RegistrySAID == "" && schemas.IsAssetCredential(c.SchemaSAID) && !schemas.IsControllerGrantSchema(c.SchemaSAID)
}

// isInForce reports whether c may be taken as standing by its record.
func isInForce(c store.CredentialRecord) bool {
	return isUsableStatus(c.Status) && !isOutsideARegistry(c)
}

// toWithdrawOf are the grants of these schemas that this identity issued to
// holder and that are not withdrawn, newest first, those outside a registry too:
// what a new grant replaces.
func (s *CoreServer) toWithdrawOf(holder string, schemaSAIDs []string) []store.CredentialRecord {
	var out []store.CredentialRecord
	for _, c := range s.credentialsOfAnyHeldBy(holder, schemaSAIDs, s.OwnerRootAID(), false) {
		if isUsableStatus(c.Status) {
			out = append(out, c)
		}
	}
	return out
}

// sayWhichGrantsArePassedOver writes one Activity row for each grant or body
// that is passed over and not withdrawn, once, so its owner reads which it is
// and what to do. It changes no record. One that cannot be written is tried
// again at the next start.
func (s *CoreServer) sayWhichGrantsArePassedOver() {
	own := s.OwnerRootAID()
	if own == "" {
		return
	}
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		log.Printf("[identity-agent-core] which grants name no registry could not be read: %v", err)
		return
	}
	for _, c := range creds {
		if c.IssuerAID == own && isUsableStatus(c.Status) && isOutsideARegistry(c) && !s.itsOwnerCanReadWhy(c, whyItIsPassedOver(c)) {
			log.Printf("[identity-agent-core] credential %s names no registry and is passed over, and that could not be written to Activity", c.SAID)
		}
	}
}

// whyItIsPassedOver is what the owner reads of a grant or body whose record names
// no registry, and what to do if it is still wanted: a grant is given again, and a
// body comes from approving the machine it runs on. What to do is said before the
// name it was given, since a name too long for the row is cut.
func whyItIsPassedOver(c store.CredentialRecord) string {
	kind, again := "credential", "grant it again"
	if known := schemas.Get(c.SchemaSAID); known != nil {
		kind = known.Name + " credential"
	}
	if !slices.Contains(grantSchemaSAIDsHeld, c.SchemaSAID) {
		again = "approve its machine again"
	}
	holder := c.HolderAID
	if name, _ := credentialAttributes(&c)["name"].(string); name != "" {
		holder = fmt.Sprintf("%s (%s)", holder, name)
	}
	return fmt.Sprintf("This %s is not in force here, because its record names no registry, so nothing kept here shows that it was issued. "+
		"If it is still wanted, %s. Issued %s to %s.", kind, again, c.IssuedAt, holder)
}
