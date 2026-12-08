// Package foundingproof holds the one check an identity record is first
// written behind: that the root seed stored on this device derives the key
// the identity names (ADR-029 Amendment 10).
//
// An identity is never recorded on a device whose stored seed does not derive
// that identity's key: everything the device derives, and every backup it
// writes, comes from that seed, so it must be the one the identity's own key
// belongs to.
//
// The check sits at the writer and not at each caller. The store takes a
// Proof to write a first identity record (store.RecordFirstIdentity), a Proof
// has no exported field, and Check is the one function that makes one that
// holds. So whichever route an identity arrives by (a founding the front end
// signs, a founding the core signs, a machine founded by an exchange, a
// restore from an archive, a log installed from the witnesses), and whatever
// reads or makes a seed in future, the record is written only where the seed
// makes the key.
package foundingproof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ownership"
	"identity-agent-core/ownkeys"
)

// Code is the stable code of a refusal by this check.
const Code = "seed_does_not_make_this_key"

// ErrSeedDoesNotMakeThisKey refuses an identity record: the root seed stored
// here does not derive the key the identity names, in either of the two ways
// Check accepts. Why is wrapped around it.
var ErrSeedDoesNotMakeThisKey = errors.New("the root seed stored here does not make this identity's key")

// ErrHandOverNotBorneOut is wrapped, beside ErrSeedDoesNotMakeThisKey, around
// a refusal of an identity whose log does show its keys handed to its owners
// by this seed, where the restore does not bear the hand-over out: there is
// no restore an owner approved, the log is not the witnesses' whole and
// receipted, or the approver is not an owner now.
var ErrHandOverNotBorneOut = errors.New("the hand-over the log shows is not borne out by an approved restore")

func handOverRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrSeedDoesNotMakeThisKey, ErrHandOverNotBorneOut, fmt.Sprintf(format, args...))
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSeedDoesNotMakeThisKey, fmt.Sprintf(format, args...))
}

// Inputs are what the check is given.
type Inputs struct {
	// Kind is the declared kind of device.
	Kind devicekind.Kind
	// Seed is the root seed stored on this device.
	Seed []byte
	// AID is the identity's identifier.
	AID string
	// Log is the identity's key log from its founding, each event as signed.
	Log []drivers.SignedEventBytes
	// Index is the identity's place on the derivation path (0 for an identity
	// founded on the device that holds its recovery words, a machine's
	// founding index for one founded by an exchange), and Salt its founding
	// salt where it has one.
	Index int
	Salt  []byte
	// HandOver is what the second case is accepted with: the evidence of a
	// restore an owner approved. Nil everywhere else, and then the second
	// case is refused, whatever the log shows.
	HandOver *HandOver
}

// HandOver is the evidence a restore by an owner's approval gives the check,
// for an identity whose keys its machine handed to its owners. The log alone
// shows that the stored seed made the machine's keys up to the hand-over; it
// does not show that the log is the whole of it, or that whoever approved the
// restore is an owner now. These do.
//
// No route reaches the check of this evidence today. A restore by an owner's
// approval refuses a handed-over identity before anything is written: an
// archive made after the hand-over carries no identity signature by a key the
// machine holds, so it is refused as soon as it is handed to the machine
// (archive_not_eligible), and one made before
// it is refused when the machine reads the witnessed log, whose events beyond
// the archive move the keys from the seed's to other keys
// (keys_moved_since_this_backup).
// Every other restore
// gives no evidence, so the second case is refused there. The route that
// would reach it, in which the owners sign the rotation that names the new
// machine's key, is not built. The evidence and its check are kept so that
// route has them to use.
type HandOver struct {
	// Witnessed is the identity's key log as the machine took it when it read
	// the witnesses: the archive's own events followed by the events the
	// witnesses showed beyond them, each as signed. It is not the bytes each
	// witness served. What binds it to the witnesses is Receipts and the
	// check that the log checked is this log, whole.
	//
	// Receipts are the witnesses' receipts of its events, by event digest.
	// Each proves itself, whenever it is checked, against the witness keys
	// the log designates at that event: a receipt from any other key, or a
	// second receipt from one witness, does not count towards a threshold.
	// Every establishment event must carry them to the threshold it set.
	// That the log is whole comes from the read itself: the machine asks the
	// witnesses for anything further, and refuses a restore whose witnesses
	// hold events beyond the tip the owner approved. It holds at the moment of
	// that read, and of the witnesses the machine could find in its registry.
	Witnessed []drivers.SignedEventBytes
	Receipts  map[string][]drivers.WitnessReceipt
	// Approver is the owner identity that approved the restore, and
	// ApproverLog its key log, each event as signed. The approval's own
	// signatures are checked against that log by the exchange that carried
	// it; this check asks whether the identity's log, in its newest state,
	// names the approver as an owner, and whether the approver's log anchors
	// that (ADR-087 decision 3).
	Approver    string
	ApproverLog []drivers.SignedEventBytes
}

// Proof is what Check answers: that the stored seed makes the identity's key,
// and how. Its zero value proves nothing and is refused by the store.
type Proof struct {
	holds      bool
	aid        string
	publicKey  string
	nextDigest string
	index      int
	generation int
	salt       []byte
	handedOver bool
	events     int
	log        []Checked
	// fixture marks a proof OfAFixture made, in a test binary.
	fixture bool
}

// Checked is one event of the key log a proof checked, as it was signed: its
// sequence number, its bytes and its signatures.
type Checked struct {
	SN   int
	Raw  []byte
	Sigs []string
}

// Log is the key log this proof checked, event by event, from the founding.
// A store makes the identity's stored log this log when it writes the first
// record, so that nothing the proof did not check stays in it. A proof of a
// made-up identity (OfAFixture) has none.
func (p Proof) Log() []Checked {
	out := make([]Checked, len(p.log))
	for i, e := range p.log {
		out[i] = Checked{SN: e.SN, Raw: slices.Clone(e.Raw), Sigs: slices.Clone(e.Sigs)}
	}
	return out
}

// OfAFixtureIdentity reports whether this proof is of an identity a test made
// up (OfAFixture). Never true outside a test binary.
func (p Proof) OfAFixtureIdentity() bool { return p.fixture }

// Holds reports whether this is a proof Check (or, in a test binary only,
// OfAFixture) made.
func (p Proof) Holds() bool { return p.holds }

// AID is the identity proved.
func (p Proof) AID() string { return p.aid }

// PublicKey is the first key the newest establishment event of the log names:
// what the identity's record holds as its key in force.
func (p Proof) PublicKey() string { return p.publicKey }

// NextKeyDigest is the first next-key digest of that event.
func (p Proof) NextKeyDigest() string { return p.nextDigest }

// Index and Salt are where the identity's own keys are derived.
func (p Proof) Index() int   { return p.index }
func (p Proof) Salt() []byte { return slices.Clone(p.salt) }

// Generation is the generation of the newest key of the log that the stored
// seed derives: the key in force, or, where the keys were handed to the
// owners, the last key this device held.
func (p Proof) Generation() int { return p.generation }

// HandedOver reports whether the log shows the identity's keys were handed to
// its owners' devices (the second case Check accepts), so that nothing here
// derives the key in force.
func (p Proof) HandedOver() bool { return p.handedOver }

// Events is how many events the proved log holds.
func (p Proof) Events() int { return p.events }

// Check answers a Proof in exactly two cases, and refuses with
// ErrSeedDoesNotMakeThisKey otherwise. In both the log must first verify as
// the key log of in.AID, from its founding, every event signed.
//
//  1. The seed makes the key in force. The stored seed derives, at the
//     identity's index and through its founding salt where it has one, a key
//     the log's newest establishment event names, and that event commits to
//     the key the seed derives next. Where the event names the seed's keys
//     and nothing else, its commitment is exactly that next key's digest,
//     alone or with the post-quantum commitment the seed derives beside it.
//     On a person's device it must name nothing else: a key beside the
//     seed's is taken only on a machine, whose owners are brought in
//     alongside its own key.
//
//  2. The keys were handed to the owners, and the log proves it. It is
//     accepted only on a machine that waits to be owned, inside a restore an
//     owner approved (in.HandOver), and only where all four of these hold:
//     (a) the log is the one the identity's witnesses hold, whole, and every
//     establishment event of it carries its witnesses' receipts to its
//     threshold (HandOver.holdsFor); (b) the stored seed made the machine's
//     keys the log listed: every establishment event from the founding to the
//     one immediately before the ownership-change rotation names one key, the
//     seed's, at consecutive generations, and commits to the seed's next, and
//     that rotation is the very next establishment event, reveals the key the
//     seed derives next, carries that key's signature, and commits to no key
//     of the seed's; (c) every event after it is signed by the keys the one
//     before committed to, which verifying the log established; and (d) the
//     owner who approved the restore is named an owner by the log's newest
//     establishment event, and the owner's own log anchors that
//     (HandOver.holdsFor).
//     "The log holds a rotation to keys this seed does not make" is not
//     enough: that is true of every identity that is not this device's. Nor
//     is the log alone. The hand-over rotation is signed by the key the seed
//     derives next, and whoever holds a backup holds the seed: they can make
//     a hand-over to keys of their own that passes (b) and (c). Only (a) and
//     (d) stop it: the witnesses must hold that log, and an owner named in it
//     now must approve. A person's device never holds such an identity, so
//     there this case is never accepted. No route gives the evidence today
//     (HandOver), so this case is refused on every route.
//
// A front end only, and a core told no kind, hold no identity: refused.
func Check(in Inputs) (Proof, error) {
	// An identity a test made up, in a test binary only (OfAFixture).
	if p, ok := aFixtureMadeInThisTestBinary(in); ok {
		return p, nil
	}
	switch in.Kind {
	case devicekind.PersonsDevice, devicekind.Machine:
	default:
		return Proof{}, refused("an identity is recorded only on a person's device or on a machine that "+
			"waits to be owned, and this is %s", in.Kind)
	}
	if len(in.Seed) < 32 {
		return Proof{}, refused("no root seed is stored here")
	}
	if in.AID == "" || len(in.Log) == 0 {
		return Proof{}, refused("no identifier or no key log was given to check the seed against")
	}
	messages, err := drivers.StoredLogMessages(in.Log)
	if err != nil {
		return Proof{}, refused("the key log cannot be read: %v", err)
	}
	if _, err := drivers.VerifiedLogOf(in.AID, messages); err != nil {
		return Proof{}, refused("the key log does not verify as %s's: %v", in.AID, err)
	}

	var est []establishment
	checked := make([]Checked, 0, len(in.Log))
	for i, e := range in.Log {
		raw, _ := base64.StdEncoding.Strict().DecodeString(e.RawB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return Proof{}, refused("event %d of the key log cannot be read: %v", i, err)
		}
		checked = append(checked, Checked{SN: int(ev.SN), Raw: slices.Clone(raw), Sigs: slices.Clone(e.Sigs)})
		if ev.Establishment() {
			// Keys are compared in their one canonical spelling, whatever
			// spelling the event used.
			for j, key := range ev.Keys {
				if canonical, err := iacrypto.CanonicalVerkeyQB64(key); err == nil {
					ev.Keys[j] = canonical
				}
			}
			est = append(est, establishment{ev: ev, raw: raw, sigs: e.Sigs})
		}
	}
	if len(est) == 0 {
		return Proof{}, refused("the key log names no key")
	}
	keys := &seedKeys{seed: in.Seed, path: ownkeys.Path{Index: in.Index, Salt: in.Salt}}
	// A seed's chain is no further along than the log has establishment
	// events: each of them moves it on by one at most.
	furthest := len(est)

	newest := est[len(est)-1]
	proof := Proof{holds: true, aid: in.AID, index: in.Index, salt: slices.Clone(in.Salt), events: len(in.Log),
		log: checked}
	if len(newest.ev.Keys) > 0 {
		proof.publicKey = newest.ev.Keys[0]
	}
	// As the event spells it: the record holds what the log says.
	if raw, err := keri.ParseEvent(newest.raw); err == nil && len(raw.Keys) > 0 {
		proof.publicKey = raw.Keys[0]
	}
	if len(newest.ev.NextDigest) > 0 {
		proof.nextDigest = newest.ev.NextDigest[0]
	}

	// Case 1: the seed makes the key in force.
	for g := 0; g <= furthest; g++ {
		key, err := keys.public(g)
		if err != nil {
			return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
		}
		// The post-quantum key the seed committed to, revealed alone
		// (ADR-061 section 5), is the seed's key in force as well.
		own, err := keys.namesOnlyTheSeedsKeysOf(newest.ev, g)
		if err != nil {
			return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
		}
		if !own && !slices.Contains(newest.ev.Keys, key) {
			continue
		}
		// On a person's device the key in force is the seed's alone, as it
		// is for every event added after the founding
		// (CheckAnOwnEstablishment): a key beside it, which no seed here
		// makes, could rotate the identity on its own.
		if !own && in.Kind == devicekind.PersonsDevice {
			return Proof{}, refused("the newest establishment event of %s names a key this device's root seed "+
				"does not derive beside its own", in.AID)
		}
		commits, err := keys.committedToBy(newest.ev, g)
		if err != nil {
			return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
		}
		if commits {
			proof.generation = g
			return proof, nil
		}
		// On a machine, the seed's key listed first, beside its owners' keys,
		// with the next keys all the owners' and none of the seed's: the
		// shape every establishment event of an organisation has (ADR-087
		// Amendment 6, rules 1, 4 and 9). The machine signs as the identity
		// and its owners alone change its keys.
		if in.Kind == devicekind.Machine && !own && newest.ev.Keys[0] == key && len(newest.ev.Keys) > 1 &&
			signsAloneAsTheMachine(newest.raw, len(newest.ev.Keys)) {
			committed, err := keys.anyCommittedBy(newest.ev, furthest+1)
			if err != nil {
				return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
			}
			if !committed {
				proof.generation = g
				return proof, nil
			}
		}
		break
	}

	// Case 2: the keys were handed to the owners, and the log proves it.
	if in.Kind != devicekind.Machine {
		return Proof{}, refused("it derives no key the newest establishment event of %s names and commits to "+
			"the successor of", in.AID)
	}
	for i := len(est) - 2; i >= 0; i-- {
		before, change := est[i], est[i+1]
		for g := 0; g <= furthest; g++ {
			key, err := keys.public(g)
			if err != nil {
				return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
			}
			if len(before.ev.Keys) != 1 || before.ev.Keys[0] != key {
				continue
			}
			// (b) The seed's key was the one key in force, committed to the
			// seed's next.
			if commits, err := keys.committedToBy(before.ev, g); err != nil || !commits {
				continue
			}
			// And the seed made the identity from its founding to there:
			// every establishment event before it names the seed's one key
			// of the generation before, committed to the next. A log whose
			// earlier keys were somebody else's is not this machine's
			// identity, whatever key it holds at one place in it.
			if made, err := keys.madeEveryKeyUpTo(est[:i], g); err != nil {
				return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
			} else if !made {
				continue
			}
			// (b) The very next establishment event reveals the seed's next
			// key, is signed by it, and commits to no key of the seed's. (c)
			// holds of every event after it: the log verified.
			next, err := keys.public(g + 1)
			if err != nil {
				return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
			}
			at := slices.Index(change.ev.Keys, next)
			if at < 0 || !change.signedBy(at) {
				continue
			}
			after, err := keys.digest(g + 2)
			if err != nil {
				return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
			}
			if slices.Contains(change.ev.NextDigest, after) {
				continue
			}
			// And no later establishment event names a key of the seed's
			// again: the keys went to the owners and stayed there.
			for _, later := range est[i+2:] {
				for h := 0; h <= furthest+1; h++ {
					k, err := keys.public(h)
					if err != nil {
						return Proof{}, refused("a key could not be derived from the stored seed: %v", err)
					}
					if slices.Contains(later.ev.Keys, k) {
						return Proof{}, refused("the log of %s names a key of this seed's after its keys were "+
							"handed to its owners, and does not commit to that key's successor", in.AID)
					}
				}
			}
			// (a) and (d): only inside a restore an owner approved.
			if in.HandOver == nil {
				return Proof{}, handOverRefused("the log of %s shows its keys handed to its owners, which is "+
					"accepted only inside a restore an owner of it approved", in.AID)
			}
			if err := in.HandOver.holdsFor(in.AID, in.Log); err != nil {
				return Proof{}, err
			}
			proof.generation = g + 1
			// Handed over once an event after the ownership change stands:
			// until then the rotation that began it is the newest, and names
			// the seed's key among the owners'.
			proof.handedOver = i+1 < len(est)-1
			return proof, nil
		}
	}
	return Proof{}, refused("it derives no key the newest establishment event of %s names and commits to "+
		"the successor of, and the log does not show the keys being handed to the identity's owners by a "+
		"rotation this seed's key signed", in.AID)
}

// CheckARotation refuses, with ErrSeedDoesNotMakeThisKey, a rotation whose
// keys the stored seed does not derive: every key it reveals, at the
// generation after the one the identity is at (generation), and the keys it
// commits to. It is what keeps the stored seed making the key in force after
// founding, on a person's device.
//
// A rotation reveals the classical key of the next generation, the
// post-quantum key committed beside it, or both (ADR-061 sections 5 and 6),
// and commits to the classical key after that, alone or with the next
// post-quantum commitment.
func CheckARotation(seed []byte, index int, salt []byte, generation int, raw []byte) error {
	if len(seed) < 32 {
		return refused("no root seed is stored here")
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil || (ev.Ilk != "rot" && ev.Ilk != "drt") {
		return refused("the event is not a rotation that can be read")
	}
	keys := &seedKeys{seed: seed, path: ownkeys.Path{Index: index, Salt: salt}}
	for j, key := range ev.Keys {
		if canonical, err := iacrypto.CanonicalVerkeyQB64(key); err == nil {
			ev.Keys[j] = canonical
		}
	}
	own, err := keys.namesOnlyTheSeedsKeysOf(ev, generation+1)
	if err != nil {
		return refused("a key could not be derived from the stored seed: %v", err)
	}
	if !own {
		return refused("the rotation reveals a key this device's root seed does not derive next")
	}
	commits, err := keys.commitsOnlyToTheSeedsNext(ev, generation+1)
	if err != nil {
		return refused("a key could not be derived from the stored seed: %v", err)
	}
	if !commits {
		return refused("the rotation commits to a next key this device's root seed does not derive")
	}
	return nil
}

// madeEveryKeyUpTo reports whether each of earlier, the establishment events
// before the one at generation g, names exactly the seed's key of its own
// generation (g-1 for the last of them, counting down to the founding) and
// commits to the seed's next.
func (k *seedKeys) madeEveryKeyUpTo(earlier []establishment, g int) (bool, error) {
	for j, e := range earlier {
		at := g - (len(earlier) - j)
		if at < 0 {
			return false, nil
		}
		key, err := k.public(at)
		if err != nil {
			return false, err
		}
		if len(e.ev.Keys) != 1 || e.ev.Keys[0] != key {
			return false, nil
		}
		if commits, err := k.committedToBy(e.ev, at); err != nil || !commits {
			return false, err
		}
	}
	return true, nil
}

// CheckTheKeysOfARotation refuses, with ErrSeedDoesNotMakeThisKey, a rotation
// about to be built that would reveal the key reveal and commit to the key
// next, unless they are the keys the stored seed derives after generation.
// It is asked before an engine builds a rotation by name, so that a refusal
// leaves the engine as it was.
func CheckTheKeysOfARotation(seed []byte, index int, salt []byte, generation int, reveal, next string) error {
	if len(seed) < 32 {
		return refused("no root seed is stored here")
	}
	keys := &seedKeys{seed: seed, path: ownkeys.Path{Index: index, Salt: salt}}
	for at, given := range map[int]string{generation + 1: reveal, generation + 2: next} {
		own, err := keys.public(at)
		if err != nil {
			return refused("a key could not be derived from the stored seed: %v", err)
		}
		if canonical, err := iacrypto.CanonicalVerkeyQB64(given); err == nil {
			given = canonical
		}
		if given != own {
			if at == generation+1 {
				return refused("the rotation reveals a key this device's root seed does not derive next")
			}
			return refused("the rotation commits to a next key this device's root seed does not derive")
		}
	}
	return nil
}

// CheckAnOwnEstablishment refuses, with ErrSeedDoesNotMakeThisKey, an
// establishment event of an identity whose keys the stored seed does not
// derive: every key it names is the seed's for one generation, and it commits
// to exactly the seed's next. The generation is any the identity can have
// reached, none further along than the establishment events its log holds
// (establishmentsHeld): which one it must be is the key log's own rule, since
// an event has to reveal what the one before committed to.
//
// It is what a person's device holds every event added to its identity's log
// to, wherever the event comes from. It needs no signature, so it judges an
// event that is still waiting for one.
func CheckAnOwnEstablishment(seed []byte, index int, salt []byte, raw []byte, establishmentsHeld int) error {
	if len(seed) < 32 {
		return refused("no root seed is stored here")
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil || !ev.Establishment() {
		return refused("the event is not an establishment event that can be read")
	}
	for j, key := range ev.Keys {
		if canonical, err := iacrypto.CanonicalVerkeyQB64(key); err == nil {
			ev.Keys[j] = canonical
		}
	}
	keys := &seedKeys{seed: seed, path: ownkeys.Path{Index: index, Salt: salt}}
	revealsTheSeeds := false
	for g := 0; g <= establishmentsHeld+1; g++ {
		own, err := keys.namesOnlyTheSeedsKeysOf(ev, g)
		if err != nil {
			return refused("a key could not be derived from the stored seed: %v", err)
		}
		if !own {
			continue
		}
		revealsTheSeeds = true
		commits, err := keys.commitsOnlyToTheSeedsNext(ev, g)
		if err != nil {
			return refused("a key could not be derived from the stored seed: %v", err)
		}
		if commits {
			return nil
		}
	}
	if revealsTheSeeds {
		return refused("the event commits to a next key this device's root seed does not derive")
	}
	return refused("the event names a key this device's root seed does not derive")
}

// establishment is one establishment event of a log, as signed.
type establishment struct {
	ev   *keri.Event
	raw  []byte
	sigs []string
}

// signedBy reports whether the event carries a signature that verifies under
// the key at place at of its own key list.
func (e establishment) signedBy(at int) bool {
	for _, s := range e.sigs {
		c, err := drivers.ReadControllerSignature(s)
		if err != nil || c.At.Index != at {
			continue
		}
		if c.QB64 != s && len(e.ev.Keys) != 1 {
			continue // names no key, among several
		}
		if keri.VerifyUnderKey(e.ev.Keys[at], e.raw, c.Code, c.Raw) == nil {
			return true
		}
	}
	return false
}

// seedKeys derives an identity's own keys from a root seed, each once.
type seedKeys struct {
	seed []byte
	path ownkeys.Path
	pub  map[int]string
}

// public is the public key of classical generation g.
func (k *seedKeys) public(g int) (string, error) {
	if key, ok := k.pub[g]; ok {
		return key, nil
	}
	child, err := k.path.SigningSeed(k.seed, g)
	if err != nil {
		return "", err
	}
	defer clear(child)
	key := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey))
	if k.pub == nil {
		k.pub = map[int]string{}
	}
	k.pub[g] = key
	return key, nil
}

// digest is the next-key digest that commits to classical generation g.
func (k *seedKeys) digest(g int) (string, error) {
	key, err := k.public(g)
	if err != nil {
		return "", err
	}
	return iacrypto.NextKeyDigest(key)
}

// signsAloneAsTheMachine reports whether the establishment event raw, which
// lists n keys, gives its first key the signing weight "1" and every other
// "0", written exactly as the engine writes it.
func signsAloneAsTheMachine(raw []byte, n int) bool {
	var ev struct {
		Kt json.RawMessage `json:"kt"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return false
	}
	return string(ev.Kt) == `["1"`+strings.Repeat(`,"0"`, n-1)+`]`
}

// anyCommittedBy reports whether ev commits to any key, classical or
// post-quantum, the seed derives at a generation from 0 to upTo.
func (k *seedKeys) anyCommittedBy(ev *keri.Event, upTo int) (bool, error) {
	for g := 0; g <= upTo; g++ {
		classical, err := k.digest(g)
		if err != nil {
			return false, err
		}
		_, pq, err := k.postQuantum(g)
		if err != nil {
			return false, err
		}
		if slices.Contains(ev.NextDigest, classical) || slices.Contains(ev.NextDigest, pq) {
			return true, nil
		}
	}
	return false, nil
}

// postQuantum is the post-quantum key the seed derives at generation g: its
// public key and the digest that commits to it.
func (k *seedKeys) postQuantum(g int) (verkey, digest string, err error) {
	pqSeed, err := k.path.PostQuantumSeed(k.seed, g)
	if err != nil {
		return "", "", err
	}
	defer clear(pqSeed)
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(pqSeed)
	if err != nil {
		return "", "", err
	}
	defer clear(pq.Seed)
	return pq.Verkey, pq.Digest, nil
}

// namesOnlyTheSeedsKeysOf reports whether every key ev names is one the seed
// derives for generation g: the classical key of g, or the post-quantum key
// committed beside it at g-1. One of each at most, and at least one.
func (k *seedKeys) namesOnlyTheSeedsKeysOf(ev *keri.Event, g int) (bool, error) {
	if len(ev.Keys) == 0 || len(ev.Keys) > 2 || (len(ev.Keys) == 2 && ev.Keys[0] == ev.Keys[1]) {
		return false, nil
	}
	classical, err := k.public(g)
	if err != nil {
		return false, err
	}
	for _, key := range ev.Keys {
		if key == classical {
			continue
		}
		if g == 0 {
			return false, nil
		}
		pq, _, err := k.postQuantum(g - 1)
		if err != nil {
			return false, err
		}
		if key != pq {
			return false, nil
		}
	}
	return true, nil
}

// commitsOnlyToTheSeedsNext reports whether ev, at generation g, commits to
// exactly the classical key the seed derives next, alone or with the
// post-quantum commitment the seed derives beside it (ADR-061 section 1).
func (k *seedKeys) commitsOnlyToTheSeedsNext(ev *keri.Event, g int) (bool, error) {
	classical, err := k.digest(g + 1)
	if err != nil {
		return false, err
	}
	if slices.Equal(ev.NextDigest, []string{classical}) {
		return true, nil
	}
	if len(ev.NextDigest) != 2 || ev.NextDigest[0] != classical {
		return false, nil
	}
	_, digest, err := k.postQuantum(g)
	if err != nil {
		return false, err
	}
	return ev.NextDigest[1] == digest, nil
}

// committedToBy reports whether ev, which names the seed's key of generation
// g, commits to the key the seed derives next. Where ev names only the seed's
// own keys, its commitment must be exactly the next key's digest, or that and
// the post-quantum commitment the seed derives beside it (ADR-061 section 1).
// Where it names other keys too (owners brought in alongside, on a machine),
// the next key's digest must be among its commitments. An event that names
// one key, the seed's, names only the seed's keys, so the second case always
// names more than one.
func (k *seedKeys) committedToBy(ev *keri.Event, g int) (bool, error) {
	if own, err := k.namesOnlyTheSeedsKeysOf(ev, g); err != nil {
		return false, err
	} else if own {
		return k.commitsOnlyToTheSeedsNext(ev, g)
	}
	classical, err := k.digest(g + 1)
	if err != nil {
		return false, err
	}
	return slices.Contains(ev.NextDigest, classical), nil
}

// OfAFixture is a Proof for an identity a test made up, whose key no seed
// derives and whose log does not exist. It works only in a test binary:
// anywhere else it panics, so no program can use it to record an identity.
//
// The made-up identity is remembered for the life of the test binary, so that
// a test which backs it up and restores it elsewhere, to test something other
// than this check, finds it proved there too (Check). It is found there only
// while it has no key log that verifies as its own, which is what made up
// means: an identity with a real log is checked as a real one, whatever a
// test recorded of it elsewhere in the same binary. Nothing outside a test
// binary reads what is remembered.
func OfAFixture(aid, publicKey, nextDigest string, index, generation int, salt []byte, handedOver bool) Proof {
	return aFixture(aid, publicKey, nextDigest, index, generation, salt, handedOver, false)
}

// OfAFixtureWhateverItsLog is OfAFixture for an identity whose key log is
// real and whose keys the device's seed does not make: a store no route of
// this build leaves. Check answers this proof for it, real log or
// not. For the one tool that stands such a device for a test that runs the
// real binary, which is the only caller: a test of this module that used it
// would switch the check off for every later test of the same identifier.
func OfAFixtureWhateverItsLog(aid, publicKey, nextDigest string) Proof {
	return aFixture(aid, publicKey, nextDigest, 0, 0, nil, false, true)
}

func aFixture(aid, publicKey, nextDigest string, index, generation int, salt []byte, handedOver, whateverItsLog bool) Proof {
	if !testing.Testing() {
		panic("foundingproof.OfAFixture is for tests")
	}
	p := Proof{holds: true, aid: aid, publicKey: publicKey, nextDigest: nextDigest, index: index,
		generation: generation, salt: slices.Clone(salt), handedOver: handedOver, fixture: true}
	fixtures.Lock()
	if fixtures.made == nil {
		fixtures.made, fixtures.whateverItsLog = map[string]Proof{}, map[string]bool{}
	}
	fixtures.made[aid] = p
	if whateverItsLog {
		fixtures.whateverItsLog[aid] = true
	}
	fixtures.Unlock()
	return p
}

// IsAMadeUpIdentity reports whether aid is an identity a test made up with
// OfAFixture in this test binary. Never true outside a test binary.
func IsAMadeUpIdentity(aid string) bool {
	if !testing.Testing() {
		return false
	}
	fixtures.Lock()
	defer fixtures.Unlock()
	_, made := fixtures.made[aid]
	return made
}

// fixtures are the identities tests made up in this test binary (OfAFixture).
var fixtures struct {
	sync.Mutex
	made           map[string]Proof
	whateverItsLog map[string]bool
}

// aFixtureMadeInThisTestBinary is the proof of an identity a test made up
// with OfAFixture, in a test binary, where in has no key log that verifies as
// that identity's own. Outside a test binary it is never found.
func aFixtureMadeInThisTestBinary(in Inputs) (Proof, bool) {
	if !testing.Testing() {
		return Proof{}, false
	}
	fixtures.Lock()
	p, made := fixtures.made[in.AID]
	whatever := fixtures.whateverItsLog[in.AID]
	fixtures.Unlock()
	if !made {
		return Proof{}, false
	}
	if whatever {
		return p, true
	}
	if in.AID != "" && len(in.Log) > 0 {
		if messages, err := drivers.StoredLogMessages(in.Log); err == nil {
			if _, err := drivers.VerifiedLogOf(in.AID, messages); err == nil {
				return Proof{}, false
			}
		}
	}
	return p, true
}

// holdsFor refuses, with ErrSeedDoesNotMakeThisKey, a hand-over the restore's
// evidence does not bear out: (a) the log checked is not the witnessed log,
// whole, receipted at every establishment event to its threshold; or (d) the
// approver is not an owner of the identity now, by both logs.
func (h *HandOver) holdsFor(aid string, log []drivers.SignedEventBytes) error {
	// (a) The witnessed log, whole: event for event the log checked, and no
	// event more. A log the witnesses hold further is not this one cut short.
	if len(h.Witnessed) != len(log) {
		return handOverRefused("the log of %s checked holds %d events and its witnesses hold %d: a hand-over is "+
			"accepted only on the log the witnesses hold, whole", aid, len(log), len(h.Witnessed))
	}
	raws := make([][]byte, len(log))
	for i := range log {
		mine, err1 := base64.StdEncoding.Strict().DecodeString(log[i].RawB64)
		theirs, err2 := base64.StdEncoding.Strict().DecodeString(h.Witnessed[i].RawB64)
		if err1 != nil || err2 != nil || !bytes.Equal(mine, theirs) {
			return handOverRefused("event %d of the log of %s checked is not the event its witnesses hold there", i, aid)
		}
		raws[i] = mine
	}
	rows := drivers.WitnessingByEvent(drivers.ValidateKELInput{AID: aid, RawEvents: raws, Receipts: h.Receipts})
	for i, raw := range raws {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return handOverRefused("event %d of the log of %s cannot be read: %v", i, aid, err)
		}
		if !ev.Establishment() {
			continue
		}
		row, ok := rows[ev.SAID]
		if !ok || !row.Known || !row.Met || len(row.Designated) == 0 || row.Threshold < 1 {
			return handOverRefused("the establishment event at %d of the log of %s is not receipted by its witnesses "+
				"to the threshold it set", ev.SN, aid)
		}
	}

	// (d) The approver is an owner now: the identity's log, in its newest
	// state, names it, and its own log anchors the event it entered by.
	if h.Approver == "" || len(h.ApproverLog) == 0 {
		return handOverRefused("the restore names no owner who approved it")
	}
	machine, err := drivers.StoredLogMessages(log)
	if err != nil {
		return handOverRefused("the log of %s cannot be read: %v", aid, err)
	}
	owner, err := drivers.StoredLogMessages(h.ApproverLog)
	if err != nil {
		return handOverRefused("the log of the owner who approved the restore cannot be read: %v", err)
	}
	got := ownership.Check(ownership.Log{Messages: machine, Receipts: h.Receipts}, ownership.Log{Messages: owner},
		ownership.Options{})
	if !got.Owned() || got.Owner != h.Approver || got.Machine != aid {
		return handOverRefused("%s, who approved the restore, is not an owner of %s now (%s: %s)", h.Approver, aid,
			got.Reason, got.Detail)
	}
	return nil
}
