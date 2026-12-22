package drivers

import (
	"encoding/json"
	"fmt"
	"identity-agent-core/iacrypto"
)

// OwnerSeal is the seal an establishment event carries to name an owner: an
// event seal naming the owner's inception event. It is the one writer of an
// owner seal; the engine's founding, the server's prepared events and its
// ceremonies all call it, and OwnerFromSeal below is its one reader.
//
// It was once {"i": <owner>, "r": "owner"}, which is not a shape KERI defines:
// a strict reader parses this field as one of a closed set of seals and could
// not parse an inception carrying the old form at all, so an owned identity's
// whole log was unreadable outside this project.
//
// Every identity here is self-addressing, so the identifier IS the digest of
// its inception event, which is what lets the seal name that event using only
// the identifier, and what makes it resolvable by anyone holding the owner's
// log. So the owner must be a self-addressing identifier as this core makes
// one (code E and a 32-byte digest, in canonical qb64): an identifier of
// another kind, length or spelling would produce a seal pointing at nothing.
//
// The bytes are EventSeal's, in the field order the specification lists.
func OwnerSeal(ownerAID string) (json.RawMessage, error) {
	if ownerAID == "" {
		return nil, fmt.Errorf("an owner seal must name an owner")
	}
	if _, err := iacrypto.DecodeQB64("E", ownerAID, ownerAIDDigestBytes); err != nil {
		return nil, fmt.Errorf("%q is not a self-addressing identifier, so an owner seal "+
			"naming it would point at no event: %w", ownerAID, err)
	}
	return EventSeal(ownerAID, OwnerSealSN, ownerAID)
}

// ownerAIDDigestBytes is the size of the digest a self-addressing identifier
// is: code E, a 32-byte Blake3 digest, 44 characters of qb64.
const ownerAIDDigestBytes = 32

// Reading who an identity names as its owners, out of its own events.
//
// The reading lives here, beside the seal's writer and the log validator, so
// everything that asks "whom does this log name" reads it one way: the server
// for its own identity, an offline verifier for a request an owner signed, and
// the two-log ownership check. What a name proves is not decided here: a log
// names its owners, and ownership needs the owner's own log as well (ADR-087).

// OwnerSealSN is the position an owner seal names: the owner's inception.
const OwnerSealSN = "0"

// OwnerFromSeal returns the owner an anchored seal names, if it is one.
//
// Three outcomes, not two. A seal can name an owner, be something else
// entirely, or be an owner seal that is broken — and the third must not
// collapse into the second. An identity whose ownership record is corrupt and
// one that was never owned need different answers: the first is a fault to
// report, the second is the ordinary state of a person's own Identity Agent.
func OwnerFromSeal(seal map[string]interface{}) (owner string, isOwner bool, err error) {
	// An owner seal is a KERI event seal: exactly these three fields, naming the
	// owner's inception. Anything else — a digest seal from break-glass
	// recovery, a seal with extra fields — is not this function's business.
	if len(seal) != 3 {
		return "", false, nil
	}
	iRaw, hasI := seal["i"]
	sRaw, hasS := seal["s"]
	dRaw, hasD := seal["d"]
	if !hasI || !hasS || !hasD {
		return "", false, nil
	}
	aid, _ := iRaw.(string)
	sn, _ := sRaw.(string)
	d, _ := dRaw.(string)

	if aid == "" || d == "" {
		// The shape of an owner seal with nothing in it. Reported rather than
		// skipped: silently ignoring it would let a broken identity look like
		// an unowned one.
		return "", false, fmt.Errorf("an event seal names no identity or no event, so the " +
			"ownership record is malformed rather than absent")
	}
	if sn != OwnerSealSN {
		// A seal naming a later event of some identity. Real, and not a
		// statement about ownership.
		return "", false, nil
	}
	// The seal names the owner's inception, whose digest IS its identifier
	// because every identity here is self-addressing. Where the two disagree the
	// seal refers to some other identity's event and is not an ownership claim.
	if d != aid {
		return "", false, nil
	}
	return aid, true, nil
}

// OwnerSetFromEvent reads an owner anchor out of one event.
//
// found reports that the event names owners. An establishment event that
// names none leaves the identity with no owners (OwnerSetsByEvent); an event
// whose owner seals name nobody readable is refused as an error rather than
// read as that.
func OwnerSetFromEvent(event map[string]interface{}) (owners []string, found bool, err error) {
	seals, ok := event["a"].([]interface{})
	if !ok {
		return nil, false, nil
	}

	// Only an establishment event can name owners.
	//
	// An interaction anchors event seals of exactly the same shape — a registry,
	// a credential issuance, a delegation approval. Without this, issuing a
	// credential would read as reassigning the organisation to the credential.
	if !establishmentEvent(event) {
		return nil, false, nil
	}

	seen := map[string]bool{}
	for _, raw := range seals {
		seal, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		aid, isOwner, err := OwnerFromSeal(seal)
		if err != nil {
			return nil, false, err
		}
		if !isOwner {
			continue
		}
		found = true
		// A set, not a list. The same owner twice would otherwise count twice
		// towards any threshold, which is how one person becomes a quorum.
		if seen[aid] {
			continue
		}
		seen[aid] = true
		owners = append(owners, aid)
	}

	if found && len(owners) == 0 {
		return nil, false, fmt.Errorf("an event claims to change the owners and names none")
	}
	return owners, found, nil
}

// establishmentEvent reports whether an event can carry an owner seal.
func establishmentEvent(event map[string]interface{}) bool {
	switch t, _ := event["t"].(string); t {
	case "icp", "dip", "rot", "drt":
		return true
	}
	return false
}

// OwnerSetsByEvent returns, for each event of a key log in order, the owner
// set in force once it is applied, in the order last recorded.
//
// The inception decides WHETHER the identity is owned, and by whom to begin
// with — one party or several. Every later establishment event names every
// owner again (ADR-087 Amendment 6, rule 7): one that names none has no owners
// from then on, and the Identity Agent obeys nobody. An interaction names
// nobody and leaves the set as it was. An identity whose inception names no
// owner has an empty set at every event no matter what later events say.
func OwnerSetsByEvent(kel []map[string]interface{}) ([][]string, error) {
	if len(kel) == 0 {
		return nil, fmt.Errorf("no key events to read an owner from")
	}
	inception := kel[0]
	if t, _ := inception["t"].(string); t != "icp" && t != "dip" {
		return nil, fmt.Errorf("the first event is %q, not an inception", t)
	}

	// EVERY owner named at inception, not just the first.
	//
	// An identity may be created already answering to more than one party. An
	// identity created for a child answers to whoever holds guardianship, and
	// that is frequently two people rather than one; anything created jointly is
	// the same. Reading only the first seal would silently drop the others, and
	// the identity would go on believing it answered to a smaller set than its
	// own inception event says — with nothing to indicate the difference.
	owners, found, err := OwnerSetFromEvent(inception)
	if err != nil {
		return nil, err
	}
	sets := make([][]string, len(kel))
	if !found {
		// Unowned at inception. Nothing later can change that, and this is also
		// the ordinary answer for an identity that needs no separate anchor
		// because its inception already names a delegator.
		return sets, nil
	}
	sets[0] = owners
	// Later events, newest last, so the final owner anchor wins. Read forwards
	// rather than backwards from the end: an event that is not an owner change
	// must not shadow one, and reading in order is how a log is meant to be
	// read.
	for i, event := range kel[1:] {
		set, found, err := OwnerSetFromEvent(event)
		if err != nil {
			return nil, err
		}
		switch {
		case found:
			owners = set
		case establishmentEvent(event):
			// Read as carried forward, a rotation that leaves the owners out
			// would keep them named while their keys are no longer listed.
			owners = nil
		}
		sets[i+1] = owners
	}
	return sets, nil
}

// OwnersFromKEL returns the current owner set, in the order last recorded:
// the last of OwnerSetsByEvent. It is the one reading of who an identity's
// owners are: the Identity Agent obeys these and no others, and an offline
// verifier and the two-log ownership check read the same set.
func OwnersFromKEL(kel []map[string]interface{}) ([]string, error) {
	sets, err := OwnerSetsByEvent(kel)
	if err != nil {
		return nil, err
	}
	return sets[len(sets)-1], nil
}

// NamedOwner is one owner of an organisation with the key the organisation's
// own key state holds for it.
type NamedOwner struct {
	// AID is the identifier the owner seal names.
	AID string
	// Key is the owner's key in the newest establishment event's list of keys.
	Key string
	// Next is the owner's commitment to its next keys: the classical digest,
	// then the post-quantum digest.
	Next []string
}

// OwnersWithKeys pairs each current owner with its key in the organisation's
// own key state.
//
// A KERI seal carries no position, so the pairing is by order. With N owner
// seals, the j-th owner goes with the j-th of the last N keys of the newest
// establishment event, and with the j-th pair of its next-key digests. The
// machine's key, where one is listed, comes first and has no next-key digest:
// the owners name the machine's next key when they rotate.
//
// A founding event lists the machine's key and then the owners' keys, so an
// inception whose list of keys is not one longer than its owners is refused:
// its owners hold no key in it. An identity that names no owner has none, and
// the answer is empty.
func OwnersWithKeys(kel []map[string]interface{}) ([]NamedOwner, error) {
	owners, err := OwnersFromKEL(kel)
	if err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		return nil, nil
	}
	founders, _, err := OwnerSetFromEvent(kel[0])
	if err != nil {
		return nil, err
	}
	if keys := stringList(kel[0]["k"]); len(keys) != len(founders)+1 {
		return nil, fmt.Errorf("the founding event lists %d keys for %d owners, so its owners hold no key in it",
			len(keys), len(founders))
	}
	var newest map[string]interface{}
	for i := len(kel) - 1; i >= 0; i-- {
		if establishmentEvent(kel[i]) {
			newest = kel[i]
			break
		}
	}
	keys := stringList(newest["k"])
	next := stringList(newest["n"])
	n := len(owners)
	if len(keys) != n && len(keys) != n+1 {
		return nil, fmt.Errorf("the newest establishment event lists %d keys for %d owners", len(keys), n)
	}
	if len(next) != 2*n {
		return nil, fmt.Errorf("the newest establishment event commits to %d next keys for %d owners, "+
			"and each owner commits to two", len(next), n)
	}
	first := len(keys) - n
	named := make([]NamedOwner, n)
	for j, aid := range owners {
		named[j] = NamedOwner{AID: aid, Key: keys[first+j], Next: []string{next[2*j], next[2*j+1]}}
	}
	return named, nil
}

// stringList reads a list of strings out of a decoded event field.
func stringList(v interface{}) []string {
	if list, ok := v.([]string); ok {
		return append([]string(nil), list...)
	}
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
