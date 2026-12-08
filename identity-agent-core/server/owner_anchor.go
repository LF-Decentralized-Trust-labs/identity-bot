package server

import (
	"encoding/json"
	"fmt"
	"strings"

	"identity-agent-core/authorisation"
)

// Reading who owns an organisation out of its own key event log.
//
// An organisation names its owner in the event that creates it. That placement
// is the point: a self-addressing identifier is the digest of its inception
// event, so the owner is part of what the identity IS. It cannot be added,
// removed or altered afterwards without producing a different organisation.
//
// The alternative — a record beside the database — was what this replaces, and
// it failed in three ways at once. It could be rewritten by anyone who could
// write the file, silently. It could not be read by anyone not on that machine,
// so nobody could verify who owned an organisation running on somebody else's
// hardware. And it left a window, between creating the identity and writing the
// record, in which an organisation answered to itself.
//
// None of those are guarded against here. They stop being reachable, because
// there is no earlier moment for an organisation to be unowned in.

// How an owner is written into an event, and why it is a plain KERI seal.
//
// It used to be {"i": <owner>, "r": "owner"} — an identifier and a role. That
// shape is not one KERI defines. The specification has a closed set of seals,
// and a strict reader parses this field as one of them: measured against an
// independent implementation (keriox), an inception carrying the old shape
// could not be PARSED at all. Not "failed validation" — the event was
// unreadable, so an owned organisation's entire log was unreadable to anything
// that did not already agree with us about the shape. For a project whose value
// is that anyone can verify ownership without our software, that was fatal.
//
// So an owner is now an event seal: {"i": <owner>, "s": "0", "d": <owner>},
// naming the owner's inception event exactly. The repeated value is not a
// shortcut — every identity here is self-addressing, so its identifier IS the
// digest of its inception event, and the seal resolves.
//
// The role label is gone, and what replaces it is position. An owner seal is an
// event seal in an ESTABLISHMENT event. That distinction does real work and is
// checked rather than assumed:
//
//   - Interactions anchor event seals too — a registry, a credential issuance,
//     a delegation approval. Reading those as owner changes would let issuing a
//     credential silently reassign an organisation. Establishment-only excludes
//     them.
//   - Rotations already anchor something else: break-glass recovery anchors a
//     DIGEST seal, {"d": ...}. A different shape, so it cannot be confused with
//     an owner however it is read.
//
// Anything that later anchors an event seal in an establishment event for some
// other purpose breaks this, and must be given a shape that cannot be mistaken
// for an owner — or this scheme has to change.

// ownerSealSN is the position an owner seal names: the owner's inception.
const ownerSealSN = authorisation.OwnerSealSN

// ownerAnchorSeal builds the seal that names an owner, so the shape is written
// in one place and read in one place.
//
// Returned as raw JSON rather than a map, because a seal's field order is part
// of it and marshalling a Go map sorts the keys. The same seal is accepted in
// the specified order and refused in sorted order — measured, not assumed.
func ownerAnchorSeal(ownerAID string) (json.RawMessage, error) {
	if ownerAID == "" {
		return nil, fmt.Errorf("an owner seal must name an owner")
	}
	// Every identity this agent creates is self-addressing, so the identifier is
	// the digest of the inception event and the seal below resolves to a real
	// event. An identifier of another kind would produce a seal whose digest
	// refers to nothing, which reads as valid and cannot be resolved by anyone.
	if !strings.HasPrefix(ownerAID, "E") {
		return nil, fmt.Errorf("%q is not a self-addressing identifier, so its inception "+
			"digest is not its identifier and an owner seal naming it would point at no "+
			"event", ownerAID)
	}
	return json.RawMessage(fmt.Sprintf(`{"i":%q,"s":%q,"d":%q}`,
		ownerAID, ownerSealSN, ownerAID)), nil
}

// namedOwner picks, from the owners the log names, the one a request speaks
// for: the one it claims, which must be an owner, or the only owner where it
// claims none. With several owners and no claim nobody is picked, because a
// request must say which owner signed it.
func namedOwner(owners []string, claimed string) (string, error) {
	if claimed != "" {
		for _, o := range owners {
			if o == claimed {
				return o, nil
			}
		}
		return "", errNotAnOwner
	}
	if len(owners) == 1 {
		return owners[0], nil
	}
	return "", fmt.Errorf("this identity has %d owners, so a request must say which of them signed it (%s)",
		len(owners), headerOwnerAID)
}

// errNotAnOwner is a request that names an identity the log does not name as
// an owner.
var errNotAnOwner = fmt.Errorf("this Identity Agent's owners are different identities")

// publicKeyOf resolves the current signing key of an identity this agent knows
// about — the owner is a counterparty, so it is on the contact side.
func (s *CoreServer) publicKeyOf(aid string) (string, error) {
	if s.DataStore == nil {
		return "", fmt.Errorf("no store to resolve %s from", aid)
	}
	if record, err := s.DataStore.GetContactKEL(aid); err == nil && record != nil {
		// Only a key a verified log yielded: an unverified record holds the key
		// the peer served, which is the peer's say-so about itself.
		if record.KelVerified && record.CurrentPublicKey != "" {
			return record.CurrentPublicKey, nil
		}
	}
	contacts, err := s.DataStore.GetContacts()
	if err != nil {
		return "", err
	}
	for _, c := range contacts {
		if c.AID == aid && c.PublicKey != "" {
			return c.PublicKey, nil
		}
	}
	return "", fmt.Errorf("no key on file for %s", aid)
}
