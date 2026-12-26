package witness

import (
	"context"
	"log"
	"slices"
)

// Who witnesses an identity before it knows anybody.
//
// The design here is peer-to-peer: every Identity Agent is a witness for its
// contacts, so most people's witnesses are the people they already know, at no
// cost and with no third party involved. `enrolledWitnesses` reflects that — it
// draws entirely from contacts marked as witnesses.
//
// Which leaves one gap, and it is a gap of ordering rather than principle: a
// brand-new identity has no contacts. It must be witnessed by somebody before
// it has anybody, and the moment it is most worth witnessing — inception, when
// its keys are established — is the moment it has the fewest people to ask.
//
// So a small bootstrap pool covers the distance between inception and having
// contacts of one's own. It is deliberately not the network. An identity still
// relying only on these a year later has not been onboarded properly, and the
// intent is that contacts displace them as they accumulate.
//
// There is also a lasting reason to keep one or two beyond bootstrap, which is
// not about availability. A professionally operated witness is systematically
// run, and that makes it badly placed to do somebody a favour: bending the
// rules for one person would mean changing a process or opening a back door,
// and staking a business on it — a poor trade for a service given away free. A
// friend's agent offers a different assurance, held for different reasons.
// Having both is worth more than having either.

// BootstrapWitness is a service an identity can rely on before it has contacts.
type BootstrapWitness struct {
	// AID identifies the service as a contact. The URL is how to reach it.
	AID string
	// WitnessKey is the non-transferable identifier this service signs receipts
	// with, and it — not AID — is what an inception event designates.
	//
	// The distinction is not bookkeeping. A witness identifier has to BE its
	// verifying key, or checking a receipt means first resolving that witness's
	// key log and working out which key was in force when the receipt was
	// issued, for every receipt and every verifier, forever. Designating a
	// transferable AID produces receipts nobody can check cheaply, and a
	// witness that rotates leaves its old receipts unverifiable.
	//
	// Empty until each service publishes one. A witness with no published
	// witness key is NOT designated: writing it into an inception event would
	// name an observer whose receipts can never be verified, and the identifier
	// is permanent.
	WitnessKey string
	// URL is where events are submitted and receipts collected.
	URL string
	// Operator names who runs it, so somebody deciding whether to rely on it
	// knows whom they are relying on.
	Operator string
	// Default marks the one endpoint a new root identity designates at
	// inception. Every other entry is the address book: kept resolvable for an
	// identity that already designates it, never picked for a new one.
	Default bool
}

// BootstrapWitnesses is what a freshly incepted identity uses until its own
// contacts can take over.
//
// Read from the provider registry rather than kept here. There was a hard-coded
// list in this file as well, which meant two answers to "which services does
// this agent use", and they had already drifted: this file named one operator
// by the key it signs with while the registry named three by identifiers two of
// which belonged to services that do not exist.
//
// The registry is the right home because these are not contacts. A peer witness
// IS a contact and is marked as one on the contact record; a service witness is
// an operator this agent has no relationship with at all, which is precisely
// what the registry describes. Keeping each in the place that matches what it
// is means neither can drift from the other, because there is no other.
//
// Set by the implementation at startup; nil until then, and an agent with no
// registry simply has no bootstrap witnesses, which it reports honestly.
var BootstrapWitnesses func() []BootstrapWitness

// LookupWitnesses is the service witnesses this Identity Agent may find
// and never choose: those the registry lists for lookup only. Set at startup
// beside BootstrapWitnesses; nil means there are none. Read through FindableWitnesses.
var LookupWitnesses func() []BootstrapWitness

// BootstrapPool returns every service witness this Identity Agent may CHOOSE
// for an identity. It is wider than what a NEW root identity designates (see
// defaultBootstrapWitness): a one-relationship identifier may be given any of
// them, and an identity founded earlier may designate any of them.
//
// Code that looks a witness up by the key a log names reads FindableWitnesses
// instead. A test finds every reader of either pool and has it classified.
func BootstrapPool() []BootstrapWitness {
	if BootstrapWitnesses == nil {
		return nil
	}
	return BootstrapWitnesses()
}

// FindableWitnesses returns every service witness this Identity Agent can FIND by
// the key a log names it by: those it may choose, then those it may only find. It is
// for reading what a witness holds, sending it an event, and judging a witness
// somebody else named. Nothing that decides whom an identity names may read it.
//
// A witness in both lists is given once, as one that may be chosen, so an entry
// for lookup never moves where such a witness is asked. No entry for lookup is
// the default, whatever its listing says. The slice is the caller's own.
func FindableWitnesses() []BootstrapWitness {
	pool := slices.Clone(BootstrapPool())
	if LookupWitnesses == nil {
		return pool
	}
	listed := map[string]bool{}
	for _, b := range pool {
		listed[b.WitnessKey] = true
	}
	for _, b := range LookupWitnesses() {
		if b.WitnessKey == "" || listed[b.WitnessKey] {
			continue
		}
		listed[b.WitnessKey] = true
		b.Default = false
		pool = append(pool, b)
	}
	return pool
}

// mayOnlyBeFound is whether the witness with this key is listed to be found and
// not to be chosen.
func mayOnlyBeFound(witnessKey string) bool {
	named := func(b BootstrapWitness) bool { return b.WitnessKey == witnessKey }
	return !slices.ContainsFunc(BootstrapPool(), named) && slices.ContainsFunc(FindableWitnesses(), named)
}

// withBootstrap tops a contact-derived witness list up with ONE bootstrap
// witness while there are too few contacts to reach a threshold worth having.
//
// One default witness service means one provider and one endpoint. Once a root
// identity designates its bootstrap witness, that same endpoint serves for the
// life of the identity until a rotation changes it, so the choice must be the
// same every time it is made: the endpoint is the registry's marked default
// (defaultBootstrapWitness), never chosen by listing order or by how many
// entries it holds today.
//
// Appended rather than preferred, so an identity with enough contacts of its own
// leans on them and not on us. `want` is a floor rather than a target: a contact
// list that already reaches it is left entirely alone. A contact who happens to
// be the chosen endpoint is not a second witness, so nothing is added then.
func withBootstrap(contactWitnesses []witnessTarget, want int) []witnessTarget {
	if len(contactWitnesses) >= want {
		return contactWitnesses
	}
	b, ok := defaultBootstrapWitness()
	if !ok {
		return contactWitnesses
	}
	for _, w := range contactWitnesses {
		// Counting it twice would inflate the threshold while adding no
		// independent observer.
		if w.AID == b.AID || (b.WitnessKey != "" && w.WitnessKey == b.WitnessKey) {
			return contactWitnesses
		}
	}
	return append(contactWitnesses, witnessTarget{AID: b.AID, WitnessKey: b.WitnessKey, URL: b.URL, Commercial: true})
}

// defaultBootstrapWitness is the one endpoint a root identity designates at
// inception: the entry the registry marks as the default. That is an explicit
// choice by the provider, not a property of key ordering.
//
// A registry that marks none (a user-added provider, say) still gets one stable
// answer: the smallest witness key. If several are marked, the smallest of those.
// Neither depends on listing order, so every reselection lands on the same one.
func defaultBootstrapWitness() (BootstrapWitness, bool) {
	pick := func(onlyDefault bool) (best BootstrapWitness, found bool) {
		for _, b := range BootstrapPool() {
			if b.WitnessKey == "" || (onlyDefault && !b.Default) {
				continue
			}
			if !found || b.WitnessKey < best.WitnessKey {
				best, found = b, true
			}
		}
		return best, found
	}
	if b, ok := pick(true); ok {
		return b, true
	}
	return pick(false)
}

// oneBootstrapFor picks a single bootstrap witness for a pairwise AID.
//
// A pairwise AID cannot be witnessed by contacts — a distinctive contact set
// shared across two pairwise AIDs would let an observer link them to one
// person, which is exactly what separate AIDs exist to prevent. Witness lists
// are public, so the set itself is a fingerprint. Commercial witnesses avoid
// this because they serve a large population: naming one says nothing about
// who you are.
//
// That leaves the question of WHICH one, and the honest answer is that using
// the same one for all of somebody's pairwise AIDs hands that operator the
// contact graph in its own logs. So the choice is spread across the pool by
// the AID itself: stable for a given AID (the same event always goes to the
// same place, and a receipt can be chased), uniform across the pool, and
// requiring no stored state.
//
// One rather than three because a pairwise AID needs an observer that will
// notice duplicity, not a quorum. Three would triple the correlation surface
// to buy availability that a single relationship does not need.
func oneBootstrapFor(aid string) (witnessTarget, bool) {
	pool := BootstrapPool()
	if len(pool) == 0 {
		return witnessTarget{}, false
	}
	// FNV-1a over the AID. Any stable spread does; this one needs no imports
	// beyond what the file already has and does not pretend to be a security
	// property — it is a bucketing function, not a secret.
	var h uint32 = 2166136261
	for i := 0; i < len(aid); i++ {
		h ^= uint32(aid[i])
		h *= 16777619
	}
	b := pool[int(h%uint32(len(pool)))]
	return witnessTarget{AID: b.AID, WitnessKey: b.WitnessKey, URL: b.URL, Commercial: true}, true
}

// DesignatableWitnesses returns the witnesses that can actually be written into
// an inception event, with the threshold to require of them.
//
// Only witnesses whose non-transferable witness key is known are returned. That
// filter is the whole function: a witness list is written into the inception
// event and is therefore permanent and public, so designating somebody whose
// receipts can never be verified is a mistake that cannot be taken back — the
// identifier is a digest of the event that names them.
//
// Returning nothing is a valid answer and an honest one. An identity with no
// witnesses is correctly reported as unwitnessed, which is a smaller problem
// than one that appears witnessed by observers who cannot corroborate anything.
func DesignatableWitnesses(candidates []witnessTarget) (keys []string, toad int) {
	return DesignatableWitnessesChecked(context.Background(), candidates, nil)
}

// DesignatableWitnessesChecked confirms each candidate is the party it is
// pinned as before allowing it to be designated.
//
// The check is the reason the pin is worth having. Without it a service
// redeployed onto a new volume, or one whose address now resolves somewhere
// else, is written permanently into an inception event as a witness that cannot
// receipt — and nothing notices, because nothing ever compared the two.
//
// A candidate that cannot be confirmed is left out rather than designated
// hopefully. An identity with fewer witnesses is a smaller problem than one
// naming an observer that does not exist, because the second cannot be undone.
func DesignatableWitnessesChecked(ctx context.Context, candidates []witnessTarget, check IdentityChecker) (keys []string, toad int) {
	targets, toad := designatableTargetsChecked(ctx, candidates, check)
	for _, t := range targets {
		keys = append(keys, t.WitnessKey)
	}
	return keys, toad
}

// NotDesignated is a candidate that was left out of an inception, and why.
type NotDesignated struct {
	Key    string `json:"aid"`
	URL    string `json:"url"`
	Reason string `json:"reason"`
}

// designatableTargetsChecked is DesignatableWitnessesChecked keeping where each
// witness is reached, with the key it is named by confirmed.
func designatableTargetsChecked(ctx context.Context, candidates []witnessTarget, check IdentityChecker) (out []witnessTarget, toad int) {
	out, toad, _ = designatableWithReasons(ctx, candidates, check)
	return out, toad
}

// designatableWithReasons is designatableTargetsChecked that also says which
// candidates were left out because they could not be confirmed, and why, so
// the person founding an identity is told rather than left with a log line.
func designatableWithReasons(ctx context.Context, candidates []witnessTarget, check IdentityChecker) (out []witnessTarget, toad int, skipped []NotDesignated) {
	for _, c := range candidates {
		if c.WitnessKey == "" {
			continue
		}
		// Only services are checked this way. A contact's witness key was
		// learned from its own OOBI rather than pinned in a shipped file, so
		// there is no second opinion to compare it against.
		if c.Commercial && c.URL != "" {
			confirmed, err := ConfirmWitnessIdentity(ctx, check, c.URL, c.WitnessKey)
			if err != nil {
				log.Printf("[witness] not designating %s: %v", c.URL, err)
				skipped = append(skipped, NotDesignated{Key: c.WitnessKey, URL: c.URL, Reason: err.Error()})
				continue
			}
			c.WitnessKey = confirmed
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, 0, skipped
	}
	// A simple majority: enough that a minority of unavailable or dishonest
	// witnesses can neither stall the identity nor corroborate a forgery.
	return out, len(out)/2 + 1, skipped
}

// RegistryWitness is one witness endpoint as the provider registry lists it.
type RegistryWitness struct {
	Operator, URL, AID string
	Default            bool
}

// WitnessesFromRegistry adapts a provider registry's witness endpoints into
// BootstrapWitnesses, or into LookupWitnesses.
//
// offering is the registry's own listing for the one capability or the other, passed in
// rather than imported so that this package does not depend on the registry's
// type — the witness engine should not need to know how operators are catalogued.
//
// An endpoint with no witness key is skipped. What an event names is the key its
// receipts verify against, so an entry without one could be reached and never
// designated, and writing it into an inception would be permanent.
func WitnessesFromRegistry(offering func() []RegistryWitness) func() []BootstrapWitness {
	return func() []BootstrapWitness {
		var out []BootstrapWitness
		for _, e := range offering() {
			if e.AID == "" {
				continue
			}
			out = append(out, BootstrapWitness{
				AID:        e.AID,
				WitnessKey: e.AID,
				URL:        e.URL,
				Operator:   e.Operator,
				Default:    e.Default,
			})
		}
		return out
	}
}
