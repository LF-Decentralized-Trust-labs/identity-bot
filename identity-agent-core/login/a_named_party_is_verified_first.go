package login

import (
	"crypto/ed25519"
	"fmt"

	"identity-agent-core/keyderivation"

	keri "github.com/grapeid/keri-go"
)

// A person's key with a named party is made from that party's identifier
// (purpose 2 of the key derivation contract, contracts/key-derivation/), and
// only after the party's own key log has been verified to derive it. A name
// nobody proved is not a context.
//
// VerifiedParty is how that is kept: its one field is unexported, and the only
// code that fills it is in this file, after the party's key log has been
// fetched and checked (IdentityFromOOBI), and, where the party's founding is a
// delegated one, its delegator's log and its approval of the party
// (verifyDelegationAnchor). Every relationship this package makes takes one,
// so a caller cannot make a key for a party it did not verify.

// VerifiedParty is a named party whose key log was verified, reduced to the
// identifier a person's key with it is made from.
type VerifiedParty struct {
	context string
	// key is the party's own key in force, from its verified log; the zero
	// value for a party read back from a stored relationship.
	key ed25519.PublicKey
}

// Identifier is the identifier the person's key with this party is made
// from: the party's own, or its delegator's where its founding is delegated.
func (p VerifiedParty) Identifier() string { return p.context }

// VerifyParty fetches aid's key log at its introduction (oobi, or the
// development relay's address for it when none is named), checks that it
// derives aid and shows the key in force, and answers the identifier a key
// with aid is made from. Where aid's founding is delegated that is its
// delegator's, whose log is fetched at delegatorOOBI and must carry the
// approval of aid; with no delegatorOOBI such a party is refused.
func (h *Handler) VerifyParty(aid, oobi, delegatorOOBI string) (VerifiedParty, error) {
	site, err := h.resolveSite(oobi, aid)
	if err != nil {
		return VerifiedParty{}, fmt.Errorf("%s's key log does not establish it: %w", aid, err)
	}
	return h.partyOfVerifiedLog(aid, site, delegatorOOBI)
}

// partyOfVerifiedLog is the party whose verified log is site.
func (h *Handler) partyOfVerifiedLog(aid string, site VerifiedIdentity, delegatorOOBI string) (VerifiedParty, error) {
	if len(site.RawEvents) == 0 {
		return VerifiedParty{}, fmt.Errorf("%s's key log was not verified", aid)
	}
	icp, err := keri.ParseEvent(site.RawEvents[0])
	if err != nil {
		return VerifiedParty{}, fmt.Errorf("%s's founding event does not parse: %w", aid, err)
	}
	if icp.Identifier != aid {
		return VerifiedParty{}, fmt.Errorf("the key log verified is %s's, not %s's", icp.Identifier, aid)
	}
	context := aid
	if icp.Ilk == "dip" {
		// Every party one delegator founds sees the same identifier for the
		// person, so the delegator is the context, and its approval of this
		// party is checked before it is believed.
		if err := h.verifyDelegationAnchor(&ChallengeBundle{
			SiteAID: aid, RelationshipAnchorAID: icp.Delegator, RelationshipAnchorOOBI: delegatorOOBI,
		}, site); err != nil {
			return VerifiedParty{}, fmt.Errorf("%s is delegated by %s, whose approval could not be checked: %w",
				aid, icp.Delegator, err)
		}
		context = icp.Delegator
	}
	if err := keyderivation.Check(keyderivation.NamedParty, 0, []byte(context), keyderivation.Ed25519, 0); err != nil {
		return VerifiedParty{}, fmt.Errorf("%s cannot be the party a key is made for: %w", context, err)
	}
	return VerifiedParty{context: context, key: site.Key}, nil
}

// partyOfRelationship is the party a stored relationship was made for. Its
// identifier was verified when the relationship was made, and it is read back
// only to make that relationship's keys again.
func partyOfRelationship(rel *SiteRelationship) VerifiedParty {
	return VerifiedParty{context: rel.SiteAID}
}

// namedPartyKey is the person's key with party at instance and generation.
func namedPartyKey(root []byte, party VerifiedParty, instance, generation uint32) (ed25519.PrivateKey, error) {
	return keyderivation.Ed25519Key(root, keyderivation.NamedParty, instance, []byte(party.context), generation)
}

// namedPartyFounding is the founding event of the person's relationship with
// party at instance, as the contract fixes it to the byte.
func namedPartyFounding(root []byte, party VerifiedParty, instance uint32) (keyderivation.Founding, error) {
	return keyderivation.NamedPartyFounding(root, party.context, instance)
}
