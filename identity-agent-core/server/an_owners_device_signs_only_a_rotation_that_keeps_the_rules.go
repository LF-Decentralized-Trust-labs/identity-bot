package server

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// An owner's device signs an organisation's rotation only when the rotation
// keeps the rules (ADR-087 Amendment 6, rule 6). The organisation's Identity
// Agent prepares the rotation; the device checks it against the
// organisation's own log, which it has read and checked with the witnesses,
// against what the person agreed to on this device, and against the keys only
// this device makes. Nothing here is taken on the organisation's word: an
// owner it brings in is held to the keys that owner's own identity signed for
// (an_incoming_owners_keys_are_its_own.go).
//
// The device refuses a rotation that:
//   - does not pair every owner it names with one key and one pair of next
//     digests (the one reading of owners, drivers.OwnersWithKeys);
//   - commits to the machine's key in its next keys, which would give the
//     machine a say in the next rotation that only the owners have;
//   - lists an owner who is named now with any key or pair other than the
//     log's, unless that owner reveals the key its pair commits to (the
//     present owners never change an absent owner's place);
//   - leaves out an owner named now whom the person did not agree to remove;
//   - brings in an owner the person did not agree to add, or leaves out one
//     they did: the owners it adds are exactly the ones agreed;
//   - lists an owner it brings in with a key or pair other than the ones
//     that owner's identity signed for, or with a key of the machine;
//   - has a signing or next threshold other than the one the owners' key
//     state gives for the threshold the person agreed to, or a next threshold
//     that fewer owners than that threshold could meet;
//   - lists no key for the machine, a hand-over, until a handed-over
//     organisation can rotate again through its owners' devices;
//   - changes the organisation's witnesses;
//   - does not list this device's owner key of the generation the log
//     committed to, with its next pair.
//
// The device of an owner carried forward unchanged does not sign: its key is
// listed at weight "0" and its pair is not revealed, so its signature would
// count for nothing and say it agreed to a change it took no part in.

// aHandOverIsNotSignedYet is rule 6's refusal of a rotation that lists no key
// for the machine, answered with refusedAsAHandOverNotSignedYet.
const aHandOverIsNotSignedYet = "that rotation lists no key for the organisation's machine, so it hands the organisation to its owners alone, " +
	"and after that no owner's device could change its keys again; this device does not sign a hand-over yet"

// refusedAsAHandOverNotSignedYet is the code of rule 6's refusal of a
// hand-over.
const refusedAsAHandOverNotSignedYet = "a_hand_over_is_not_signed_yet"

// ceremonyAgreed is what the person agreed to on this device, as its front
// end recorded it from the terms they were shown.
type ceremonyAgreed struct {
	// Threshold is how many owners must act in the next rotation.
	Threshold int
	// Removed is every owner named now that the change leaves out.
	Removed []string
	// Added is every owner the change brings in, as the person agreed to it,
	// each with the key and pair its own identity signed for
	// (theIncomingOwnersProved). A rotation adds exactly these.
	Added map[string]drivers.NamedOwner
}

// anOwnersSignaturePlace is where this device's signature goes in a rotation,
// and which generation of its owner key makes it.
type anOwnersSignaturePlace struct {
	Generation uint32 `json:"generation"`
	// Index is the place of the owner's key in the rotation's keys.
	Index int `json:"index"`
	// Ondex is the place, in the next keys of the event before, of the digest
	// the key opens; meaningless where CurrentOnly.
	Ondex int `json:"ondex"`
	// CurrentOnly is a key the event before did not commit to: an owner
	// brought in by this rotation.
	CurrentOnly bool `json:"current_only"`
}

// mostOwnersARotationIsCheckedFor bounds the search over sets of owners for
// one that meets the next threshold: 2^16 sets at most.
const mostOwnersARotationIsCheckedFor = 16

// whatRule6Refuses is why this device, owner me, does not sign the rotation
// raw (parsed as ev) of the organisation whose verified log is records, or ""
// with where its signature goes. root is this device's root seed.
func whatRule6Refuses(root []byte, me string, records []map[string]interface{}, raw []byte, ev *keri.Event,
	agreed ceremonyAgreed) (anOwnersSignaturePlace, string) {
	events, kel, newest, err := theLogOf(records)
	if err != nil {
		return anOwnersSignaturePlace{}, fmt.Sprintf("the organisation's key history cannot be read (%v), so this device will not sign a change to it", err)
	}
	return whatRule6RefusesOf(root, me, events, kel, newest, raw, ev, agreed)
}

// whatRule6RefusesOf is whatRule6Refuses of a log already read: its events,
// their fields and its newest establishment event.
func whatRule6RefusesOf(root []byte, me string, events []*keri.Event, kel []map[string]interface{}, newest *keri.Event,
	raw []byte, ev *keri.Event, agreed ceremonyAgreed) (anOwnersSignaturePlace, string) {
	none := anOwnersSignaturePlace{}
	before, err := drivers.OwnersWithKeys(kel)
	if err != nil || len(before) == 0 {
		return none, "the organisation's key history does not pair each of its owners with a key, so its owners cannot change its keys"
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return none, "that rotation is unreadable"
	}
	after, err := drivers.OwnersWithKeys(append(kel[:len(kel):len(kel)], fields))
	if err != nil {
		return none, fmt.Sprintf("that rotation does not pair every owner it names with one key and one pair of next keys: %v", err)
	}
	if len(after) == 0 {
		// Every establishment event names every owner (rule 7): one that
		// names none leaves the organisation owned by nobody.
		return none, "that rotation names no owner, so after it the organisation would have none"
	}
	n := len(after)
	if n > mostOwnersARotationIsCheckedFor {
		return none, fmt.Sprintf("that rotation names %d owners, more than this device checks", n)
	}
	// A rotation that lists no key for the machine hands the organisation to
	// its owners alone, and after one no device of this core makes or signs a
	// rotation of it. Whatever the organisation's machine let start, this
	// device does not sign one until a handed-over organisation can rotate
	// again through its owners' devices (ADR-087 Amendment 6, "Limits").
	if len(ev.Keys) == n && !handOversAreBuilt.get() {
		return none, aHandOverIsNotSignedYet
	}

	// A rotation's fields are the ones KERI gives it, and no others.
	for f := range fields {
		if !slices.Contains([]string{"v", "t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "c", "a"}, f) {
			return none, fmt.Sprintf("that rotation carries a field %q a rotation does not have", f)
		}
	}

	// It anchors the owners it names and nothing else: a rotation the owners
	// sign for their keys is not a way to anchor anything more.
	anchors, _ := fields["a"].([]interface{})
	for _, a := range anchors {
		seal, _ := a.(map[string]interface{})
		i, _ := seal["i"].(string)
		if len(seal) != 3 || i == "" || seal["d"] != i || seal["s"] != authorisation.OwnerSealSN {
			return none, "that rotation anchors something that is not an owner"
		}
	}

	// The witnesses are not the ceremony's to change.
	inForce := ""
	for i := len(kel) - 1; i >= 0; i-- {
		if events[i].Establishment() {
			inForce, _ = kel[i]["bt"].(string)
			break
		}
	}
	if bt, _ := fields["bt"].(string); len(ev.WitnessCut) != 0 || len(ev.WitnessAdd) != 0 || bt != inForce {
		return none, "that rotation changes the organisation's witnesses or how many must agree"
	}

	// No key and no next digest is used again across the log's establishment
	// events: one listed by an event before the newest, and not carried in
	// the newest, is refused. The newest event's own keys and digests are
	// what a carried owner and an unchanged machine key list again.
	if why := aKeyOrDigestUsedBefore(events, newest, ev); why != "" {
		return none, why
	}

	// The machine never commits to a next key of its own: whatever key the
	// owners list is its next.
	machine := len(ev.Keys) == n+1
	committed := map[string]bool{}
	for _, d := range ev.NextDigest {
		committed[d] = true
	}
	var machineKeys []string
	if machine {
		machineKeys = append(machineKeys, ev.Keys[0])
	}
	if len(newest.Keys) == len(before)+1 {
		machineKeys = append(machineKeys, newest.Keys[0])
	}
	for _, k := range machineKeys {
		if d, err := iacrypto.NextKeyDigest(k); err == nil && committed[d] {
			return none, "that rotation commits to the machine's key as a next key, and only the owners' keys are committed to next: the machine would meet the next threshold without the owners"
		}
	}

	// Every owner named now is carried forward exactly as the log lists them,
	// or reveals the key their pair commits to. Nobody else may change their
	// place.
	logged := map[string]drivers.NamedOwner{}
	place := map[string]int{}
	for j, o := range before {
		logged[o.AID], place[o.AID] = o, j
	}
	// What no owner who takes part may commit to next: a key this rotation
	// lists, or a next key the event before committed to. Either would let
	// one key count again where it was meant to count once.
	committedOnce := map[string]bool{}
	for _, d := range newest.NextDigest {
		committedOnce[d] = true
	}
	for _, k := range ev.Keys {
		if d, err := iacrypto.NextKeyDigest(k); err == nil {
			committedOnce[d] = true
		}
	}
	owners := make([]anOwnersPlace, 0, n)
	listed := map[string]bool{}
	for _, o := range after {
		listed[o.AID] = true
		p := anOwnersPlace{AID: o.AID, Key: o.Key, Next: o.Next}
		if prior, named := logged[o.AID]; named {
			switch {
			case o.Key == prior.Key && slices.Equal(o.Next, prior.Next):
				p.Carried = true
			case revealsItsCommittedKey(o.Key, prior.Next):
				if slices.Equal(o.Next, prior.Next) {
					return none, fmt.Sprintf("that rotation reveals %s's key and commits to it again", o.AID)
				}
			default:
				return none, fmt.Sprintf("that rotation lists %s, an owner now, with a key or next keys other than the log's, "+
					"and not the key their next keys commit to: only that owner changes their place", o.AID)
			}
		} else {
			// AN OWNER BROUGHT IN IS THE ONE AGREED, WITH THE KEYS THEIR OWN
			// IDENTITY SIGNED FOR, and never with a key of the machine.
			proved, agreedTo := agreed.Added[o.AID]
			switch {
			case !agreedTo:
				return none, fmt.Sprintf("that rotation brings in %s, whom the person did not agree to add", o.AID)
			case slices.Contains(machineKeys, o.Key):
				return none, fmt.Sprintf("that rotation lists the machine's key as the key of %s, an owner it brings in", o.AID)
			case o.Key != proved.Key || !slices.Equal(o.Next, proved.Next):
				return none, fmt.Sprintf("that rotation lists %s with a key or next keys other than the ones that identity signed for", o.AID)
			}
		}
		if !p.Carried && slices.ContainsFunc(o.Next, func(d string) bool { return committedOnce[d] }) {
			return none, fmt.Sprintf("that rotation commits %s to a next key it lists, or one the event before committed to, "+
				"and a key is committed to once", o.AID)
		}
		owners = append(owners, p)
	}
	for aid := range agreed.Added {
		if _, named := logged[aid]; named {
			return none, fmt.Sprintf("%s, whom the person agreed to add, is an owner already", aid)
		}
		if !listed[aid] {
			return none, fmt.Sprintf("that rotation does not bring in %s, whom the person agreed to add", aid)
		}
	}
	removing := map[string]bool{}
	for _, r := range agreed.Removed {
		removing[r] = true
		if listed[r] {
			return none, fmt.Sprintf("that rotation still names %s, whom the change was to remove", r)
		}
	}
	for _, o := range before {
		if !listed[o.AID] && !removing[o.AID] {
			return none, fmt.Sprintf("that rotation leaves out %s, an owner now, and removing them is not what was agreed", o.AID)
		}
	}

	// The thresholds are the owners' key state's for the threshold agreed, and
	// no fewer owners than that threshold can meet the next one.
	t := agreed.Threshold
	if t < 1 || t > n {
		return none, fmt.Sprintf("a threshold of %d cannot be met by the %d owners that rotation names", t, n)
	}
	ks := theOwnersKeyState{Owners: owners, Threshold: t}
	if machine {
		ks.MachineKey = ev.Keys[0]
	}
	_, wantKt, _, wantNt, wantAnchors, err := ks.rotation()
	if err != nil {
		return none, "that rotation is not a key state the owners may make: " + err.Error()
	}
	// It anchors exactly the seals of the owners it lists, in their order:
	// a seal left out or another added is not the change agreed.
	var gotAnchors, anchorsWanted interface{}
	wantA, _ := json.Marshal(wantAnchors)
	_ = json.Unmarshal(wantA, &anchorsWanted)
	gotAnchors = fields["a"]
	if anchorsWanted == nil {
		anchorsWanted = []interface{}{}
	}
	if !reflect.DeepEqual(gotAnchors, anchorsWanted) {
		return none, "that rotation does not anchor exactly the seals of the owners it lists"
	}
	if !aFieldHolds(fields["kt"], wantKt) {
		return none, fmt.Sprintf("its signing threshold is %v, not the owners' %s", fields["kt"], wantKt)
	}
	if !aFieldHolds(fields["nt"], wantNt) {
		return none, fmt.Sprintf("its next threshold is %v, not %s over the owners' pairs", fields["nt"], wantNt)
	}
	nt, _ := json.Marshal(fields["nt"])
	if why := fewerThanTheThresholdMeet(nt, n, t); why != "" {
		return none, why
	}

	// This device's own place: the key of the generation the log committed
	// to (or, for an owner brought in, its first), and the pair after it.
	j := slices.IndexFunc(after, func(o drivers.NamedOwner) bool { return o.AID == me })
	if j < 0 {
		return none, fmt.Sprintf("that rotation does not name %s as an owner, so this device's owner key does not sign it", me)
	}
	if owners[j].Carried {
		return none, "that rotation carries this owner forward unchanged, so this device takes no part in it and does not sign it"
	}
	g, err := ownerGenerationIn(root, me, events)
	if err != nil {
		return none, "which owner key this device signs with could not be read from the organisation's log"
	}
	key, err := ownerKeyAt(root, me, g)
	if err != nil {
		return none, "the owner key could not be derived"
	}
	pub := iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))
	zero(key)
	if after[j].Key != pub {
		return none, fmt.Sprintf("that rotation does not reveal this device's owner key (generation %d)", g)
	}
	want, err := ownerCommitmentAt(root, me, g+1)
	if err != nil {
		return none, "what this rotation should commit this device to could not be worked out, so it was not signed"
	}
	if why := aRotationCommitsTo(ev, want); why != "" {
		return none, why
	}
	if !slices.Equal(after[j].Next, []string{want.Classical, want.PostQuantum}) {
		return none, "that rotation puts this device's next keys somewhere other than its own place"
	}
	at := anOwnersSignaturePlace{Generation: g, Index: j, CurrentOnly: true}
	if machine {
		at.Index++
	}
	if _, named := logged[me]; named {
		at.CurrentOnly = false
		at.Ondex = 2 * place[me]
		// The place the signature names, read again from the event before.
		// It cannot differ once revealsItsCommittedKey held for this owner,
		// so no rotation reaches it; it is kept because the ondex is what
		// the signature carries, and a reading of the log that changed would
		// otherwise put this device's signature at another owner's place.
		if d, err := iacrypto.NextKeyDigest(pub); err != nil || newest.NextDigest[at.Ondex] != d {
			return none, "the key this device reveals is not the one the organisation's log committed to for this owner"
		}
	}
	return at, ""
}

// theNextThresholdOf is the next threshold an establishment event sets, as
// written.
func theNextThresholdOf(ev *keri.Event) (json.RawMessage, error) {
	var fields struct {
		Nt json.RawMessage `json:"nt"`
	}
	if err := json.Unmarshal(ev.Raw, &fields); err != nil || len(fields.Nt) == 0 {
		return nil, fmt.Errorf("the event sets no next threshold that can be read")
	}
	return fields.Nt, nil
}

// theOwnersThresholdInForce is how many of n owners must act to meet nt: the
// fewest owners, each revealing their pair, that meet it.
func theOwnersThresholdInForce(nt json.RawMessage, n int) (int, error) {
	if n < 1 || n > mostOwnersARotationIsCheckedFor {
		return 0, fmt.Errorf("%d owners is not a number this device checks", n)
	}
	fewest := 0
	err := eachSetOfOwners(nt, n, func(size int, meets bool) bool {
		if meets && (fewest == 0 || size < fewest) {
			fewest = size
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	if fewest == 0 {
		return 0, fmt.Errorf("no set of the owners meets the next threshold")
	}
	return fewest, nil
}

// eachSetOfOwners calls visit with every non-empty set of n owners: how many
// owners it holds, and whether they meet the next threshold nt when each
// reveals their pair (places 2j and 2j+1, as drivers.OwnersWithKeys reads
// them). It stops where visit answers false. The one search over sets of
// owners: n is at most mostOwnersARotationIsCheckedFor.
func eachSetOfOwners(nt json.RawMessage, n int, visit func(size int, meets bool) bool) error {
	for set := 1; set < 1<<n; set++ {
		var positions []int
		size := 0
		for j := 0; j < n; j++ {
			if set&(1<<j) != 0 {
				positions = append(positions, 2*j, 2*j+1)
				size++
			}
		}
		meets, err := keri.SatisfiesThreshold(nt, positions)
		if err != nil {
			return err
		}
		if !visit(size, meets) {
			return nil
		}
	}
	return nil
}

// anOwnerAloneMeetsIt reports whether the owner at place j, revealing their
// pair, meets the next threshold nt alone.
func anOwnerAloneMeetsIt(nt json.RawMessage, j int) bool {
	ok, err := keri.SatisfiesThreshold(nt, []int{2 * j, 2*j + 1})
	return err == nil && ok
}

// revealsItsCommittedKey reports whether key opens the classical digest of
// pair, the owner's commitment in the event before.
func revealsItsCommittedKey(key string, pair []string) bool {
	d, err := iacrypto.NextKeyDigest(key)
	return err == nil && len(pair) > 0 && pair[0] == d
}

// fewerThanTheThresholdMeet is why the next threshold nt over n owners' pairs
// does not hold the threshold t, or "": no set of fewer than t owners meets
// it, counting each owner once however many of their pair's places the
// clause weighs, and every owner together meets it. It reads nt as KERI does
// (keri.SatisfiesThreshold), so it holds for any shape of nt, nested weights
// included, not only the ones the owners' key state writes.
func fewerThanTheThresholdMeet(nt json.RawMessage, n, t int) string {
	why := ""
	all := false
	err := eachSetOfOwners(nt, n, func(size int, meets bool) bool {
		if meets && size < t {
			why = fmt.Sprintf("its next threshold can be met by %d owners, fewer than the %d agreed", size, t)
			return false
		}
		all = meets && size == n
		return true
	})
	switch {
	case err != nil:
		return fmt.Sprintf("its next threshold cannot be read: %v", err)
	case why != "":
		return why
	case !all:
		return "its next threshold cannot be met even by every owner together"
	}
	return ""
}

// aFieldHolds reports whether a decoded threshold field and a threshold
// written as JSON say the same, each read the way KERI writes one: a single
// clause flat rather than as a list holding one list (keri-go's render, as
// the reference serialises it).
func aFieldHolds(field interface{}, want json.RawMessage) bool {
	var w interface{}
	if json.Unmarshal(want, &w) != nil {
		return false
	}
	return reflect.DeepEqual(oneClauseFlat(field), oneClauseFlat(w))
}

// oneClauseFlat is a threshold with a list holding one list written as that
// list.
func oneClauseFlat(v interface{}) interface{} {
	if l, ok := v.([]interface{}); ok && len(l) == 1 {
		if inner, ok := l[0].([]interface{}); ok {
			return inner
		}
	}
	return v
}

// aKeyOrDigestUsedBefore is why ev lists a key or a next digest that an
// establishment event of events before newest listed and newest does not, or
// "". A key or digest used again lets whoever held it once count again where
// it was meant to count once, so an owner's device signs no such rotation.
//
// A key is compared as the key it is, not as it is spelled (theKeyItIs). A
// next digest newest does not carry must be a Blake3-256 digest, the one code
// every commitment a device makes or checks is in, so one next key is never
// committed to under two codes; in that one code, a digest has one spelling.
func aKeyOrDigestUsedBefore(events []*keri.Event, newest, ev *keri.Event) string {
	inNewest := map[string]bool{}
	for _, k := range newest.Keys {
		inNewest[theKeyItIs(k)] = true
	}
	for _, d := range newest.NextDigest {
		inNewest[d] = true
	}
	// A key an earlier establishment event listed is used, and so is its
	// digest, whether or not an event ever committed to it (an inception's
	// keys are listed with no commitment before them). The newest event's
	// keys are held by the checks of rule 6 that name them.
	usedKey, usedDigest := map[string]bool{}, map[string]bool{}
	for _, e := range events {
		if e == newest {
			break
		}
		if !e.Establishment() {
			continue
		}
		for _, k := range e.Keys {
			usedKey[theKeyItIs(k)] = true
			if d, err := iacrypto.NextKeyDigest(k); err == nil {
				usedDigest[d] = true
			}
		}
		for _, d := range e.NextDigest {
			usedDigest[d] = true
		}
	}
	for _, k := range ev.Keys {
		if usedKey[theKeyItIs(k)] && !inNewest[theKeyItIs(k)] {
			return fmt.Sprintf("that rotation lists the key %s, which an earlier establishment event of the organisation's log listed, and a key is used once", k)
		}
	}
	for _, d := range ev.NextDigest {
		if !inNewest[d] && !isABlake3Digest(d) {
			return fmt.Sprintf("that rotation commits to the next key digest %s, which is not a Blake3-256 digest: "+
				"a next key is committed to in that one code, so one key is never committed to twice under two", d)
		}
		if usedDigest[d] && !inNewest[d] {
			return fmt.Sprintf("that rotation commits to the next key digest %s, which an earlier establishment event of the organisation's log committed to or listed the key of, and a next key is committed to once", d)
		}
	}
	return ""
}

// theKeyItIs is key as the key it is rather than as it is spelled: an
// Ed25519 key in either of its codes (D, or B for a key that never rotates)
// is its 32 bytes, so the same key under the other code is the same key. Any
// other key is its qb64, which has one spelling for its code.
func theKeyItIs(key string) string {
	if raw, _, err := iacrypto.DecodeEd25519Key(key, false); err == nil {
		return "ed25519:" + string(raw)
	}
	return key
}
