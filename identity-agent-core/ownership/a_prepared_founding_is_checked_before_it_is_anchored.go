package ownership

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// Before an owner's device anchors a founding, it checks the exact bytes the
// machine prepared (ADR-087, decision 6, step 2).
//
// An anchor is never withdrawn, and the machine may be hostile. So the device
// signs nothing until the prepared inception is shown to be the founding it
// expects and nothing more: the keys the machine offered, the owner identity
// the device minted for it, witnesses the device accepts, and no other term a
// machine could slip in. A verifier later reads the same event the same way.
//
// What is checked is the event's bytes as the machine returned them. M is the
// digest of every one of those bytes, and the anchor names M, so a byte this
// check did not look at cannot change after it: changing it changes M, and the
// anchor then names nothing.
//
// This does not check the machine's attestation (the device did, before it
// accepted the offered keys) and does not read the owner's log (the writer of
// that log does). It fetches nothing and keeps nothing.
//
// The words another implementation must match are in
// contracts/owned/prepared-founding.md, with worked examples in
// prepared-founding-vectors.json.

// Refusal is one reason a prepared founding is refused. Each has a fixed code
// that other implementations and the vectors use. Add to them, never rename
// one. A caller tells them apart with errors.Is.
type Refusal struct {
	code string
	says string
}

func (r *Refusal) Error() string { return r.says }

// Code is the refusal's fixed code.
func (r *Refusal) Code() string { return r.code }

var (
	// ErrNotAnEvent is bytes that are not one event the engine accepts as
	// written: unreadable, a field the event's type does not define, fields out
	// of order or written twice, or a version string that misstates the size.
	ErrNotAnEvent = &Refusal{"not_an_event", "the prepared founding is not an event the engine accepts"}
	// ErrNotCanonical is an event not written the one way an inception is
	// written: compact, printable ASCII, with no escape. Readers that check an
	// event by writing it again would refuse it while others accept it.
	ErrNotCanonical = &Refusal{"not_canonical", "the prepared founding is not written in the one way an inception is written"}
	// ErrDelegated is a delegated inception, or any event naming a delegator.
	// A delegated identity is never owned in the sense of ADR-087.
	ErrDelegated = &Refusal{"delegated", "the prepared founding is a delegated identity's"}
	// ErrNotAnInception is an event of another type.
	ErrNotAnInception = &Refusal{"not_an_inception", "the prepared founding is not an inception"}
	// ErrNotFirst is an inception with a sequence number other than 0, or one
	// that names a prior event.
	ErrNotFirst = &Refusal{"not_first", "the prepared founding is not the first event of a log"}
	// ErrNotItsDigest is an identifier that is not the digest of these bytes.
	ErrNotItsDigest = &Refusal{"not_its_digest", "the prepared founding's identifier is not the digest of its bytes"}
	// ErrOtherTerms is a term the founding does not state and a machine could
	// vary: a version string other than exactly version 1 JSON, thresholds
	// other than a founding's (ADR-087 Amendment 6, rule 1), or a
	// configuration trait.
	ErrOtherTerms = &Refusal{"other_terms", "the prepared founding states terms a founding does not"}
	// ErrWrongKey is a key list other than exactly the key the machine offered,
	// then the owner key this device sent.
	ErrWrongKey = &Refusal{"wrong_key", "the prepared founding is not on the machine's key and this owner's key"}
	// ErrWrongNextKey is a next-key commitment other than exactly this owner's
	// next pair: its classical next key's digest, then its post-quantum one.
	ErrWrongNextKey = &Refusal{"wrong_next_key", "the prepared founding does not commit to exactly this owner's next keys"}
	// ErrOwnerNotExactly is an owner set other than exactly the owner identity
	// the device expects: another owner, an additional one, or none.
	ErrOwnerNotExactly = &Refusal{"owner_not_exactly", "the prepared founding does not name exactly the expected owner"}
	// ErrAnotherSeal is anything in the event's seals besides the one owner
	// seal: another seal or anchor of any kind, or something that cannot be
	// read the same way by every reader.
	ErrAnotherSeal = &Refusal{"another_seal", "the prepared founding carries a seal besides its owner seal"}
	// ErrWitnessNotAccepted is a witness outside the device's accepted set, a
	// witness named twice, or no witnesses where the device does not allow
	// that.
	ErrWitnessNotAccepted = &Refusal{"witness_not_accepted", "the prepared founding names witnesses the device does not accept"}
	// ErrThresholdNotAccepted is a witness threshold outside the device's
	// bounds: below its least, above the number of witnesses, zero with
	// witnesses named, or above zero with none.
	ErrThresholdNotAccepted = &Refusal{"threshold_not_accepted", "the prepared founding's witness threshold is not one the device accepts"}
	// ErrNotSigned is an event not signed by the offered key over exactly
	// these bytes, or followed by anything but that one signature.
	ErrNotSigned = &Refusal{"not_signed", "the prepared founding is not signed by the key the machine offered"}
)

// refusals are every refusal, in the order the check reaches them. A test
// holds each to a published case.
var refusals = []*Refusal{
	ErrNotAnEvent, ErrNotCanonical, ErrDelegated, ErrNotAnInception, ErrNotFirst, ErrNotItsDigest,
	ErrOtherTerms, ErrWrongKey, ErrWrongNextKey, ErrOwnerNotExactly, ErrAnotherSeal,
	ErrWitnessNotAccepted, ErrThresholdNotAccepted, ErrNotSigned,
}

// WitnessRule is which witnesses, and which threshold, a device accepts in a
// founding it anchors. Its zero value accepts no founding at all.
type WitnessRule struct {
	// Accepted are the non-transferable identifiers of the witnesses the
	// device accepts. Every witness the founding names must be one of them.
	Accepted []string `json:"accepted"`
	// NoneAllowed accepts a founding that names no witnesses. Such a machine
	// can be anchored and never confirmed (ADR-087, decision 4), and the device
	// says so to the person when it anchors one. Left false, a founding with
	// no witnesses is refused.
	NoneAllowed bool `json:"none_allowed,omitempty"`
	// LeastThreshold is the fewest receipts the device accepts as the
	// founding's witness threshold, when it names witnesses. Below one is read
	// as one: a threshold of zero with witnesses named requires none of them.
	LeastThreshold int `json:"least_threshold,omitempty"`
}

// Expected is what the owner's device expects a prepared founding to be.
type Expected struct {
	// Key is the key the machine offered, as the device received it (and, on
	// sealed hardware, as the attestation it checked covers it). Either CESR
	// text or plain base64 of the 32 bytes, as the engine takes either.
	Key string
	// OwnerKey is the owner key this device made for the founding and sent:
	// the founding lists it after Key (ADR-087 Amendment 6, rules 1 to 3).
	OwnerKey string
	// OwnerNextDigest and OwnerNextPostQuantumDigest are this owner's next
	// pair as the device sent it: Blake3-256 digests, CESR code E, 44
	// characters. A founding commits to them, classical first, and to nothing
	// else (ADR-061, section 6).
	OwnerNextDigest            string
	OwnerNextPostQuantumDigest string
	// Owner is the owner identity the device minted for this founding.
	Owner string
	// Witnesses is the device's rule for the witnesses.
	Witnesses WitnessRule
}

// PreparedFounding is a prepared inception that passed the check.
type PreparedFounding struct {
	// Machine is M: the identifier the founding gives, which is the digest of
	// Event and the identifier the anchor names.
	Machine string
	// Witnesses and Threshold are the witnesses the event names and how many
	// of their receipts it requires.
	Witnesses []string
	Threshold int
	// Event is the inception's exact bytes, without the signature: what the
	// anchor seals and what the machine commits.
	Event []byte
}

// CheckPreparedFounding checks a founding a machine prepared, before the
// owner's device anchors it. prepared is the signed message the machine
// returned: the inception's exact bytes followed by its attached controller
// signature, as a key log carries it. It returns the founding, or an error
// that wraps exactly one Refusal saying which check failed first. An error
// that wraps no Refusal is a mistake in what the caller passed.
func CheckPreparedFounding(prepared []byte, want Expected) (*PreparedFounding, error) {
	// What the device expects is put into the one form the engine writes, so
	// the comparisons below are of like with like.
	key, err := iacrypto.CanonicalVerkeyQB64(want.Key)
	if err != nil {
		return nil, fmt.Errorf("the offered key: %w", err)
	}
	ownerKey, err := iacrypto.CanonicalVerkeyQB64(want.OwnerKey)
	if err != nil {
		return nil, fmt.Errorf("the owner key: %w", err)
	}
	// The next-key digests the founding must commit to, in order: this
	// owner's pair and nothing else.
	nexts := []string{want.OwnerNextDigest, want.OwnerNextPostQuantumDigest}
	for _, d := range nexts {
		if _, err := keri.MatterRaw(keri.CodeBlake3_256, d, 32); err != nil || len(d) != 44 {
			return nil, fmt.Errorf("the owner's next digest %q is not a Blake3-256 digest", d)
		}
	}
	if ownerKey == key {
		return nil, errors.New("the owner key to expect is the machine's own key")
	}
	if nexts[0] == nexts[1] {
		return nil, errors.New("the owner's two next digests to expect are one digest")
	}
	if want.Owner == "" {
		return nil, errors.New("the owner identity to expect is not stated")
	}

	refuse := func(r *Refusal, detail string, args ...any) (*PreparedFounding, error) {
		return nil, fmt.Errorf("%w: %s", r, fmt.Sprintf(detail, args...))
	}

	// Nothing longer than an honest founding could ever be is read at all, so
	// a hostile machine cannot make the owner's device spend its memory.
	if len(prepared) > MaxPreparedFounding {
		return refuse(ErrNotAnEvent, "it is %d bytes, and nothing over %d is read", len(prepared), MaxPreparedFounding)
	}

	// The event is read by the engine's own reader, the one every key log in
	// the core goes through, so it is read here as a verifier will read it.
	raw, err := keri.EventOfMessage(prepared)
	if err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}
	// That reader finds the event by its braces. What it found must be JSON,
	// or two readers would disagree on what was found.
	if !json.Valid(raw) {
		return refuse(ErrNotAnEvent, "the event is not valid JSON")
	}
	// A founding nests three deep: the event, its seals, the owner seal.
	// Deeper nesting is refused here, by a rule of this check, rather than at
	// whatever depth one JSON reader or another happens to give up.
	if d := depthOf(raw); d > MaxNesting {
		return refuse(ErrNotAnEvent, "it nests %d deep, and nothing deeper than %d is read", d, MaxNesting)
	}

	// Version 1 JSON, exactly, as the engine writes a founding and as the
	// rest of this package reads a log. Another version, or a version string
	// with anything after its size, is another reading.
	if !bytes.HasPrefix(raw, []byte(`{"v":"`)) {
		return refuse(ErrNotAnEvent, "it does not begin with its version string")
	}
	version, _, _ := bytes.Cut(raw[len(`{"v":"`):], []byte(`"`))
	if !versionOne.Match(version) {
		return refuse(ErrOtherTerms, "its version string %q is not exactly version 1 JSON", version)
	}
	// The size the version string states is the size of the event, checked
	// here, before anything else is read from it.
	if size, _ := strconv.ParseUint(string(version[10:16]), 16, 64); size != uint64(len(raw)) {
		return refuse(ErrNotAnEvent, "its version string states %d bytes and the event is %d", size, len(raw))
	}
	// Written the one way: compact, printable ASCII, no escapes. A KERI reader that
	// checks an event by writing it again compactly and comparing would refuse
	// any other spelling, and an M one reader accepts and another refuses is
	// the split this check exists to rule out.
	if why := notCompact(raw); why != "" {
		return refuse(ErrNotCanonical, "%s", why)
	}

	if keysWrittenTwiceOrEscaped(raw) {
		return refuse(ErrNotAnEvent, "a field is written twice")
	}
	// A founding's thresholds are exactly these, as the engine writes them
	// (ADR-087 Amendment 6, rule 1): the machine's key alone meets the signing
	// threshold and the owner's key carries no signing weight, and either key
	// of the owner's next pair meets the next threshold. Anything else written
	// there, readable as a threshold or not, is a term a founding does not
	// state; it is answered here, before the engine's threshold grammar is
	// asked to read it.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}
	// Only an inception states thresholds to compare: anything else is
	// answered as what it is, before its missing thresholds are.
	if ilk := string(top["t"]); ilk != `"icp"` && ilk != `"dip"` {
		return refuse(ErrNotAnInception, "it is a %s", ilk)
	}
	for name, want := range map[string]string{"kt": FoundingSigningThreshold, "nt": FoundingNextThreshold} {
		if value := top[name]; string(value) != want {
			return refuse(ErrOtherTerms, "its %s is %s, not %s", name, value, want)
		}
	}

	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}
	field := map[string][]byte{}
	for _, f := range ev.Fields {
		field[f.Name] = f.Value
	}

	// It is an icp and names no delegator.
	if _, names := field["di"]; names || delegated(ev) {
		return refuse(ErrDelegated, "it is a %s, and a delegated identity is never owned", ev.Ilk)
	}
	if ev.Ilk != "icp" {
		return refuse(ErrNotAnInception, "it is a %s", ev.Ilk)
	}

	// The sequence number is 0 and there is no prior event.
	if _, prior := field["p"]; prior || ev.SN != 0 {
		return refuse(ErrNotFirst, "its sequence number is %d", ev.SN)
	}

	// The digest of the bytes gives M. The identifier is self-addressing, so
	// it is the event's digest, and that digest is recomputed here rather
	// than taken from the event.
	digest, err := keri.ComputeSAID(raw)
	if err != nil || digest != ev.SAID || ev.Identifier != ev.SAID {
		return refuse(ErrNotItsDigest, "its identifier is %s, its stated digest %s and its bytes digest to %s", ev.Identifier, ev.SAID, digest)
	}
	m := ev.Identifier

	// Exactly the offered key, then this owner's key. Any other key is another
	// party that could sign as M.
	keys, ok := stringsOf(field["k"])
	if !ok {
		return refuse(ErrNotAnEvent, "its keys are not a list of strings")
	}
	if len(keys) != 2 || keys[0] != key || keys[1] != ownerKey {
		return refuse(ErrWrongKey, "its keys are %v and the device expects %s then %s", keys, key, ownerKey)
	}

	// Exactly this owner's next pair, in order: the classical next key's
	// digest, then the post-quantum one. Any other commitment is a key this
	// owner does not hold.
	nextDigests, ok := stringsOf(field["n"])
	if !ok {
		return refuse(ErrNotAnEvent, "its next-key commitments are not a list of strings")
	}
	if !slices.Equal(nextDigests, nexts) {
		return refuse(ErrWrongNextKey, "it commits to %v and this owner's next keys are %v", nextDigests, nexts)
	}

	// No configuration trait. Each one changes what the identity may do later
	// (establishment-only, do-not-delegate, and so on), and a founding states
	// none.
	if traits, ok := stringsOf(field["c"]); !ok || len(traits) != 0 {
		return refuse(ErrOtherTerms, "it states configuration traits %s", field["c"])
	}

	// The owner set is exactly X, and the owner seal is the only seal. The
	// `a` list is read element by element, as Check reads it, so an element
	// one reader would drop and another would keep is refused, not passed
	// over. The owner set is read by the one reader of owner seals.
	elements, err := elementsOf(raw)
	if err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}
	for _, el := range elements {
		if el.unreadable {
			return refuse(ErrAnotherSeal, "it carries something in its seals that cannot be read the same way by every reader")
		}
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}
	owners, _, err := drivers.OwnerSetFromEvent(fields)
	if err != nil {
		return refuse(ErrOwnerNotExactly, "%v", err)
	}
	if len(owners) != 1 || owners[0] != want.Owner {
		return refuse(ErrOwnerNotExactly, "it names %v and the device expects %s alone", owners, want.Owner)
	}
	if len(elements) != 1 || !elements[0].eventSeal || elements[0].seal != (keri.Seal{Identifier: want.Owner, SN: 0, SAID: want.Owner}) {
		return refuse(ErrAnotherSeal, "it carries %d seals, and a founding carries its owner seal alone", len(elements))
	}

	// The witnesses are ones the device accepts, each named once.
	witnesses, ok := stringsOf(field["b"])
	if !ok {
		return refuse(ErrNotAnEvent, "its witnesses are not a list of strings")
	}
	accepted := map[string]bool{}
	for _, w := range want.Witnesses.Accepted {
		accepted[w] = true
	}
	seen := map[string]bool{}
	for _, w := range witnesses {
		if !accepted[w] {
			return refuse(ErrWitnessNotAccepted, "it names the witness %s, which the device does not accept", w)
		}
		if seen[w] {
			return refuse(ErrWitnessNotAccepted, "it names the witness %s twice", w)
		}
		seen[w] = true
	}
	if len(witnesses) == 0 && !want.Witnesses.NoneAllowed {
		return refuse(ErrWitnessNotAccepted, "it names no witnesses, so it could be anchored and never confirmed, and the device does not allow that")
	}

	// The threshold is within the device's bounds. ParseEvent read it in its
	// one spelling; TOAD is its value.
	if !ev.HasTOAD {
		return refuse(ErrNotAnEvent, "it states no witness threshold")
	}
	least := want.Witnesses.LeastThreshold
	if least < 1 {
		least = 1
	}
	threshold := ev.TOAD
	switch {
	case len(witnesses) == 0 && threshold != 0:
		return refuse(ErrThresholdNotAccepted, "it names no witnesses and a threshold of %d", threshold)
	case len(witnesses) > 0 && threshold > uint64(len(witnesses)):
		return refuse(ErrThresholdNotAccepted, "its threshold of %d is more than its %d witnesses", threshold, len(witnesses))
	case len(witnesses) > 0 && threshold < uint64(least):
		return refuse(ErrThresholdNotAccepted, "its threshold of %d is below the %d the device accepts", threshold, least)
	}

	// Everything else the engine requires of an event on its own: exactly the
	// fields an icp defines, in order, a version string that states its true
	// size, readable keys and witness identifiers. Nothing a field not checked
	// above could say survives this, because an icp has no other field.
	if err := keri.ValidateEvent(raw); err != nil {
		return refuse(ErrNotAnEvent, "%v", err)
	}

	// And signed by that key over exactly these bytes. Exactly one group of
	// indexed controller signatures follows the event, holding exactly one
	// signature, at place 0, and nothing else: a reader that takes a second
	// group, or a group of another kind, differently would read another
	// founding. The signature itself is verified by the engine's own log
	// verifier, as a one-event log, which is what it will be once committed.
	if attached := prepared[len(raw):]; !oneSignatureAtPlaceZero.Match(attached) {
		return refuse(ErrNotSigned, "what follows the event is not one indexed signature at place 0 and nothing else")
	}
	if _, err := keri.ValidateSignedKEL([][]byte{prepared}); err != nil {
		return refuse(ErrNotSigned, "%v", err)
	}

	return &PreparedFounding{Machine: m, Witnesses: witnesses, Threshold: int(threshold), Event: raw}, nil
}

// A founding's thresholds, exactly as the engine writes them (ADR-087
// Amendment 6, rule 1).
const (
	FoundingSigningThreshold = `["1","0"]`
	FoundingNextThreshold    = `["1","1"]`
)

// MaxPreparedFounding is the most bytes of a prepared founding that are read.
// An honest founding is about 560 bytes; this leaves room for any number of
// witnesses a device would accept, and is far below what would strain a phone.
const MaxPreparedFounding = 64 << 10

// MaxNesting is the deepest a prepared founding's JSON may nest. A founding
// nests three deep; this leaves room and no more.
const MaxNesting = 8

var (
	versionOne = regexp.MustCompile(`^KERI10JSON[0-9a-f]{6}_$`)
	// -AAB is one controller signature, indexed; AA is an Ed25519 signature
	// at place 0, followed by the 86 characters of its bytes.
	oneSignatureAtPlaceZero = regexp.MustCompile(`^-AABAA[A-Za-z0-9_-]{86}$`)
)

// depthOf is how deep a JSON text's objects and lists nest, counted outside
// its strings.
func depthOf(raw []byte) int {
	depth, deepest, inString, escaped := 0, 0, false, false
	for _, b := range raw {
		switch {
		case inString && escaped:
			escaped = false
		case inString && b == '\\':
			escaped = true
		case inString && b == '"':
			inString = false
		case inString:
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			depth++
			deepest = max(deepest, depth)
		case b == '}' || b == ']':
			depth--
		}
	}
	return deepest
}

// notCompact says how an event's bytes depart from the one way an inception
// is written, or "" when they do not: a backslash, a byte that is not
// printable ASCII, or a space, anywhere. An inception's values are all CESR
// text and hexadecimal counts, which hold none of these, so this is the event
// written again compactly, and one rule for strings and the space between
// them leaves no second reading of where a string ends.
func notCompact(raw []byte) string {
	for i, b := range raw {
		switch {
		case b == '\\':
			return fmt.Sprintf("it holds an escape at byte %d", i)
		case b < 0x20 || b > 0x7e:
			return fmt.Sprintf("it holds a byte that is not printable ASCII at byte %d", i)
		case b == ' ':
			return fmt.Sprintf("it holds a space at byte %d", i)
		}
	}
	return ""
}

// stringsOf reads a JSON list of strings, as written in an event.
func stringsOf(value []byte) ([]string, bool) {
	if value == nil {
		return nil, false
	}
	var out []string
	if err := json.Unmarshal(value, &out); err != nil || out == nil {
		return nil, false
	}
	return out, true
}
