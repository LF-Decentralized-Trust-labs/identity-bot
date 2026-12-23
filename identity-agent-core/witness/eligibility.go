package witness

import (
	"strings"

	"identity-agent-core/store"
)

// IsBackendEligible returns true for always-on desktop or rented (attestation-backed) backends.
func IsBackendEligible(backendType string) bool {
	switch backendType {
	case BackendDesktop, BackendRented, BackendCommercial:
		return true
	default:
		return false
	}
}

// IsContactWitnessEligible applies witness enrollment rules.
func IsContactWitnessEligible(c store.ContactRecord) bool {
	if c.Status != "accepted" {
		return false
	}
	if c.ContactSource == ContactSourceTransactional {
		return false
	}
	switch c.ContactCategory {
	case "general", "trusted", "professional", "transactional":
		return true
	default:
		return c.ContactCategory == "" || c.ContactCategory == "general"
	}
}

// MajorityThreshold returns the minimum safe threshold for N witnesses.
func MajorityThreshold(n int) int {
	if n <= 0 {
		return DefaultThreshold
	}
	return (n / 2) + 1
}

// ClassifyAID returns pairwise when aid differs from the agent root AID.
func ClassifyAID(aid, rootAID string) AidKind {
	if rootAID != "" && aid != rootAID {
		return AidKindPairwise
	}
	return AidKindRoot
}

// ContactWitnessAllowedForAID decides whether a contact may witness a given
// identity. A pairwise AID takes commercial witnesses only.
//
// This is permanent, not a default somebody should feel free to relax later.
// Witness lists are public — they are named in the inception event — so the SET
// is an identifier in its own right. Two pairwise AIDs naming the same
// distinctive handful of friends are linkable to one person, which defeats the
// entire reason for holding separate AIDs per relationship: separate keys and
// separate relay URLs buy nothing if the witness list rejoins them.
//
// A commercially operated witness does not carry that signal, because it serves
// a large population. Naming one says almost nothing about who you are.
//
// This is the one place where two otherwise-good instincts pull against each
// other. Elsewhere the intent is that a person's own contacts displace
// commercial witnesses as they accumulate — peer witnessing is the design, and
// depending on somebody's business is the thing being grown out of. On a
// pairwise AID that instinct is inverted: the peers are precisely what leaks,
// so they never displace here, no matter how many of them there are.
func ContactWitnessAllowedForAID(kind AidKind, isCommercial bool) bool {
	if isCommercial {
		return true
	}
	return kind == AidKindRoot
}

// EntityType is what kind of thing an Identity Agent belongs to.
type EntityType string

const (
	EntityIndividual   EntityType = "individual"
	EntityOrganization EntityType = "organization"
	// EntityUnknown is a contact that has not said. It is not a third kind of
	// entity; it is the absence of an answer, and it is treated as such.
	EntityUnknown EntityType = ""
)

// NormaliseEntityType maps what a contact publishes onto the two kinds.
//
// Anything unrecognised becomes unknown rather than being guessed at. Guessing
// here would decide, on no evidence, whether somebody's root identifier gets
// published in a stranger's key log.
func NormaliseEntityType(v string) EntityType {
	switch EntityType(v) {
	case EntityIndividual:
		return EntityIndividual
	case EntityOrganization:
		return EntityOrganization
	default:
		return EntityUnknown
	}
}

// unprovedKindMark is what a kind nobody proved is stored behind.
const unprovedKindMark = "unproved:"

// UnprovedKind is how the kind v, stated for a contact at an address that did
// not prove it holds the contact's keys, is stored: a value NormaliseEntityType
// takes as unknown, so that no boundary can count it. "" where v is no kind.
func UnprovedKind(v string) string {
	if NormaliseEntityType(v) == EntityUnknown {
		return ""
	}
	return unprovedKindMark + v
}

// KindToShow is the kind stored as v for a person to see, proved or not. It
// decides nothing.
func KindToShow(v string) EntityType {
	return NormaliseEntityType(strings.TrimPrefix(v, unprovedKindMark))
}

// PeerAllowedAcross reports whether one entity may act as a peer for another —
// as a witness, and equally as a watcher.
//
// An individual is witnessed by individuals and an organization by
// organizations. Never across, and this is a boundary rather than a preference.
//
// The two kinds treat their root identifier in opposite ways. An organization
// publishes its root AID — being findable is the point of it. An individual's
// root AID is kept as unexposed as possible, because everything that names it
// becomes a way to correlate them. A witness list is named in the inception
// event, so it is public and permanent and cannot be amended away.
//
// So an organization witnessing an individual writes that organization
// permanently into the individual's founding event, where anyone who resolves
// the org's witness key can read it — an employer, a clinic, a shelter, a place
// of worship. The person never chose to publish that and cannot unpublish it.
// The reverse leaks the same fact in the other direction: an individual
// witnessing an organization ties that person to it just as publicly.
//
// The asymmetry is the whole reason. Mixing costs the organization nothing and
// costs the individual something they cannot take back, so the two are kept
// apart rather than balanced against each other.
//
// The same rule governs WATCHING, for reasons that rhyme rather than repeat. A
// watcher is not named in any key event, so it carries none of the permanence —
// but a watcher learns which identities its subject is checking on, an
// organization accumulates that across everybody it serves, and the watchers an
// agent publishes as hints disclose who has seen its log. An organization
// watching for individuals therefore builds a picture of many people's
// activity, and an individual watching for an organization is drawn into
// business it has no standing in.
//
// SERVICE PROVIDERS ARE NOT PEERS and are not governed by this. A registered
// witness or watcher serves a large population, so naming one says almost
// nothing about who its subject is — the same reason pairwise AIDs may use them
// and may not use contacts. Without that exemption a newly created individual
// identity could be witnessed by nobody at all, since it has no contacts yet.
//
// It also resolves the case that looks like it needs a special rule: an
// individual who wants an organization to watch for them. The answer is that
// such an organization registers as a watcher service. That is not a loophole,
// it is the point — registering converts a private arrangement into a declared
// one that serves a population, which is exactly the property that makes naming
// it safe.
func PeerAllowedAcross(ours, theirs EntityType) bool {
	if ours == EntityUnknown || theirs == EntityUnknown {
		// Refused rather than assumed. The cost of wrongly allowing it is a
		// permanent disclosure in somebody's founding event; the cost of
		// wrongly refusing is one fewer witness, recoverable the moment the
		// contact says what it is.
		return false
	}
	return ours == theirs
}
