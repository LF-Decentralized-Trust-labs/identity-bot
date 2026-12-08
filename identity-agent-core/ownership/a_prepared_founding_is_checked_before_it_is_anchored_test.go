package ownership

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/keriengine"
)

// The published prepared foundings, built with the real engine and signed by
// keys from seeds the file publishes. A refused case differs from the founding
// the machine should have prepared in the one thing it tests, and is digested
// and signed again after the change, so it fails for that one thing and not
// because its digest or signature broke. What each case expects is written
// here by hand and never taken from the check, which is then held to it.

const preparedVectorsPath = "prepared-founding-vectors.json"

// signedBy is raw with the signature of the key from label's seed attached
// at place 0, as a key log carries it.
func (m *maker) signedBy(label string, raw []byte) string {
	signer, err := keri.NewSoftwareSigner(seedOf(label), true)
	if err != nil {
		m.t.Fatal(err)
	}
	sig, err := signer.Sign(raw)
	if err != nil {
		m.t.Fatal(err)
	}
	// Indexed at place 0, the first key the event lists.
	qb64, err := keri.EncodeIndexedSignature(sig, keri.SamePlace(0))
	if err != nil {
		m.t.Fatal(err)
	}
	message, err := drivers.SignedMessageAsSent(raw, []string{qb64})
	if err != nil {
		m.t.Fatal(err)
	}
	return string(message)
}

var versionSize = regexp.MustCompile(`"v":"KERI10JSON[0-9a-f]{6}_`)

// reworded is raw with each old text replaced by its new one, each found
// exactly once, then made a well-formed event again: the version string
// states the new size and the digest (and, for an inception, the identifier)
// is taken again over the new bytes. What is left is an event that differs in
// the words changed and nothing else.
func reworded(t *testing.T, raw []byte, oldNew ...string) []byte {
	t.Helper()
	out := append([]byte(nil), raw...)
	for i := 0; i < len(oldNew); i += 2 {
		if n := bytes.Count(out, []byte(oldNew[i])); n != 1 {
			t.Fatalf("%q is in the event %d times", oldNew[i], n)
		}
		out = bytes.Replace(out, []byte(oldNew[i]), []byte(oldNew[i+1]), 1)
	}
	return sizedAndDigested(t, out, len(out))
}

// sizedAndDigested is raw with its version string stating size, and its
// digest (and, for an inception, its identifier) taken again over the result.
func sizedAndDigested(t *testing.T, raw []byte, size int) []byte {
	t.Helper()
	out := versionSize.ReplaceAll(raw, []byte(fmt.Sprintf(`"v":"KERI10JSON%06x_`, size)))
	// The digest is found and blanked as text, not through the engine's
	// reader, so an event that reader would refuse can still be made.
	found := firstDigest.FindSubmatch(out)
	if found == nil {
		t.Fatal("the event has no digest to take again")
	}
	old := string(found[1])
	blank := strings44('#')
	dummy := bytes.Replace(out, []byte(`"d":"`+old+`"`), []byte(`"d":"`+blank+`"`), 1)
	dummy = bytes.Replace(dummy, []byte(`"i":"`+old+`"`), []byte(`"i":"`+blank+`"`), 1)
	said, err := keri.Blake3SAID(dummy)
	if err != nil {
		t.Fatal(err)
	}
	out = bytes.Replace(out, []byte(`"d":"`+old+`"`), []byte(`"d":"`+said+`"`), 1)
	return bytes.Replace(out, []byte(`"i":"`+old+`"`), []byte(`"i":"`+said+`"`), 1)
}

var firstDigest = regexp.MustCompile(`"d":"(E[A-Za-z0-9_-]{43})"`)

func strings44(c byte) string { return string(bytes.Repeat([]byte{c}, 44)) }

func makePreparedVectors(t *testing.T) *PreparedVectorSet {
	m := newMaker(t)
	w1, w2, outside := m.witness("accepted-one"), m.witness("accepted-two"), m.witness("not-accepted")

	offered := m.keys("founding-machine", 1) // the key the machine offered
	other := m.keys("another-machine", 1)
	owner := signedlog.Incept(t, m.keys("founding-owner", 2))
	another := signedlog.Incept(t, m.keys("another-owner-identity", 2))
	// The key the owner's device made for this founding, and its next key.
	ownerKey := m.keys("founding-owner-key", 2)
	otherOwnerKey := m.keys("another-owner-key", 2)

	digestOf := func(key string) string {
		d, err := keri.NextDigest(key)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	postQuantumOf := func(label string) string {
		k, err := iacrypto.PostQuantumNextKeyFromSeed(seedOf(label))
		if err != nil {
			t.Fatal(err)
		}
		return k.Digest
	}
	// The owner's next pair: the digest of the owner's classical next key,
	// then of its post-quantum next key.
	classical, pq := digestOf(ownerKey.Pub(1)), postQuantumOf("founding-owner-key/post-quantum-next")
	one, two, zero := 1, 2, 0
	build := func(in keri.InceptionInput) []byte {
		in.Derivation = "self-addressing"
		raw, err := keri.BuildInception(in)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The founding an honest machine prepares: its offered key, then the
	// owner's key; a signing threshold the machine's key alone meets; the
	// owner's next pair as the only commitment, either of which meets the
	// next threshold; one accepted witness with a threshold of one; and the
	// owner seal naming the owner identity, alone.
	founding := func() keri.InceptionInput {
		return keri.InceptionInput{
			Keys: []string{offered.Pub(0), ownerKey.Pub(0)}, Isith: json.RawMessage(FoundingSigningThreshold),
			NextDigests: []string{classical, pq}, Nsith: json.RawMessage(FoundingNextThreshold),
			Witnesses: []string{w1.Identifier}, Toad: &one, Data: []json.RawMessage{m.names(owner)},
		}
	}
	honest := build(founding())
	honestEvent, _ := keri.ParseEvent(honest)

	rule := WitnessRule{Accepted: []string{w1.Identifier, w2.Identifier}}
	expected := func(r WitnessRule) PreparedVectorExpected {
		return PreparedVectorExpected{Key: offered.Pub(0), OwnerKey: ownerKey.Pub(0), OwnerNextDigest: classical,
			OwnerNextPostQuantumDigest: pq, Owner: owner.AID, Witnesses: r}
	}
	set := &PreparedVectorSet{
		About: "Whether an owner's device may anchor the founding a machine prepared (ADR-087, decision 6, step 2). " +
			"Each case gives the signed inception the machine returned, the keys it offered, the owner identity the device expects, " +
			"the owner key and next pair the device made for it, the witnesses and threshold the device accepts, and the refusal the check must give, or what a founding that passes names. " +
			"The rules are in contracts/owned/prepared-founding.md. Every key comes from a seed published here.",
	}
	accept := func(label, why, prepared string, r WitnessRule, machine string, witnesses []string, threshold int) {
		th := threshold
		set.Cases = append(set.Cases, PreparedVectorCase{Label: label, Why: why, Prepared: prepared, Expected: expected(r),
			Expect: PreparedVectorResult{Machine: machine, Witnesses: witnesses, Threshold: &th}})
	}
	refuse := func(label, why, prepared string, r WitnessRule, refusal *Refusal) {
		set.Cases = append(set.Cases, PreparedVectorCase{Label: label, Why: why, Prepared: prepared, Expected: expected(r),
			Expect: PreparedVectorResult{Refusal: refusal.Code()}})
	}
	byTheMachine := func(raw []byte) string { return m.signedBy("founding-machine/0", raw) }
	// changed is the honest founding with words changed, digested and signed
	// again by the offered key.
	changed := func(oldNew ...string) string { return byTheMachine(reworded(t, honest, oldNew...)) }

	// ── foundings the device anchors ──

	accept("prepared-as-an-honest-machine-prepares-it",
		"The offered key then the owner's key, a signing threshold of [\"1\",\"0\"] so the offered key alone signs, the owner's next pair under a next threshold of [\"1\",\"1\"], one accepted witness with a threshold of one, and the owner seal naming the owner identity alone, signed by the offered key.",
		byTheMachine(honest), rule, honestEvent.Identifier, []string{w1.Identifier}, 1)

	inTwo := founding()
	inTwo.Witnesses, inTwo.Toad = []string{w1.Identifier, w2.Identifier}, &two
	twoWitnesses := build(inTwo)
	twoEvent, _ := keri.ParseEvent(twoWitnesses)
	accept("two-witnesses-and-a-threshold-of-two",
		"Both accepted witnesses, with a threshold of two, where the device requires at least two receipts.",
		byTheMachine(twoWitnesses), WitnessRule{Accepted: rule.Accepted, LeastThreshold: 2}, twoEvent.Identifier, []string{w1.Identifier, w2.Identifier}, 2)

	inNone := founding()
	inNone.Witnesses, inNone.Toad = nil, &zero
	noWitnesses := build(inNone)
	noneEvent, _ := keri.ParseEvent(noWitnesses)
	accept("no-witnesses-where-the-device-allows-it",
		"No witnesses and a threshold of zero, where the device allows a founding that can be anchored and never confirmed.",
		byTheMachine(noWitnesses), WitnessRule{Accepted: rule.Accepted, NoneAllowed: true}, noneEvent.Identifier, nil, 0)

	// ── the one way an inception is written ──

	version := string(honest[:bytes.Index(honest, []byte(`,"t":"icp",`))]) // {"v":"KERI10JSON…_"

	refuse("not-beginning-with-its-version-string",
		"The honest founding with its type written before its version string, sized, digested and signed again.",
		changed(version+`,"t":"icp",`, `{"t":"icp",`+version[1:]+`,`), rule, ErrNotAnEvent)

	// ── what is read at all ──

	bareType := bytes.Replace(honest, []byte(`"t":"icp"`), []byte(`"t":icp `), 1)
	refuse("a-type-that-is-not-a-string",
		"The honest founding with its type written icp, unquoted, then a space. Its braces balance, and it is not JSON.",
		byTheMachine(bareType), rule, ErrNotAnEvent)
	refuse("a-nul-between-fields",
		"The honest founding with a NUL byte before its type. Its braces balance, and it is not JSON.",
		byTheMachine(bytes.Replace(honest, []byte(`,"t"`), []byte(",\x00\"t\""), 1)), rule, ErrNotAnEvent)
	refuse("a-del-between-fields",
		"The honest founding with a DEL byte before its type. Its braces balance, and it is not JSON.",
		byTheMachine(bytes.Replace(honest, []byte(`,"t"`), []byte(",\x7f\"t\""), 1)), rule, ErrNotAnEvent)
	refuse("not-json-and-a-version-string-with-text-after-its-size",
		"The honest founding with its type unquoted and two characters after the size in its version string. That it is not JSON is found first.",
		byTheMachine(bytes.Replace(bytes.Replace(honest, []byte(`"t":"icp"`), []byte(`"t":icp`), 1), []byte(`_","t"`), []byte(`_xx","t"`), 1)), rule, ErrNotAnEvent)
	padding := bytes.Repeat([]byte("A"), MaxPreparedFounding)
	refuse("a-message-longer-than-is-read",
		"The honest founding with a configuration trait of 64 KiB, so the message is longer than any founding and is not read.",
		changed(`"c":[]`, `"c":["`+string(padding)+`"]`), rule, ErrNotAnEvent)
	refuse("nesting-nine-deep",
		"The honest founding with its configuration traits nested so the event is nine deep, one more than is read.",
		changed(`"c":[]`, `"c":`+string(bytes.Repeat([]byte("["), MaxNesting))+string(bytes.Repeat([]byte("]"), MaxNesting))), rule, ErrNotAnEvent)
	depth := (MaxPreparedFounding - len(byTheMachine(honest)) - 8) / 2
	refuse("nesting-as-deep-as-fits",
		"The honest founding with its configuration traits nested as deep as fits in what is read. It is refused without reading past the depth a JSON reader allows.",
		changed(`"c":[]`, `"c":`+string(bytes.Repeat([]byte("["), depth))+string(bytes.Repeat([]byte("]"), depth))), rule, ErrNotAnEvent)
	if got := len(set.Cases[len(set.Cases)-1].Prepared); got > MaxPreparedFounding {
		t.Fatalf("the nesting case is %d bytes, more than is read", got)
	}
	refuse("a-space-after-a-comma",
		"The honest founding with a space after the comma before its type. A reader that checks an event by writing it again compactly would refuse it.",
		changed(`,"t":"icp"`, `, "t":"icp"`), rule, ErrNotCanonical)
	refuse("a-newline-before-the-closing-brace",
		"The honest founding with a newline before its closing brace.",
		changed(`}]}`, "}]\n}"), rule, ErrNotCanonical)
	refuse("a-space-inside-the-seals",
		"The honest founding with a space between the opening of its seals and the owner seal.",
		changed(`"a":[{`, `"a":[ {`), rule, ErrNotCanonical)
	refuse("a-tab-between-fields",
		"The honest founding with a tab before its type.",
		changed(`,"t":"icp"`, ",\t\"t\":\"icp\""), rule, ErrNotCanonical)
	refuse("an-escape-in-the-key",
		"The honest founding with the first character of its key written as a JSON escape. Decoded, the key is the offered one.",
		changed(`"k":["D`, `"k":["\u0044`), rule, ErrNotCanonical)
	refuse("an-escape-in-the-type",
		"The honest founding with its type written \"\\u0069cp\". Decoded, it is icp.",
		changed(`"t":"icp"`, `"t":"\u0069cp"`), rule, ErrNotCanonical)
	refuse("an-escape-in-a-witness",
		"The honest founding with the first character of its witness written as a JSON escape.",
		changed(`"b":["B`, `"b":["\u0042`), rule, ErrNotCanonical)
	refuse("an-escape-in-the-owner-seals-identifier",
		"The honest founding with the first character of its owner seal's \"i\" written as a JSON escape. Decoded, it names the expected owner.",
		changed(`{"i":"E`, `{"i":"\u0045`), rule, ErrNotCanonical)
	refuse("an-escape-in-the-owner-seals-digest",
		"The same, in the owner seal's \"d\".",
		changed(`"s":"0","d":"E`, `"s":"0","d":"\u0045`), rule, ErrNotCanonical)
	refuse("a-key-written-with-an-escape",
		"The honest founding with the key of its configuration traits written \"\\u0063\".",
		changed(`"c":[]`, `"\u0063":[]`), rule, ErrNotCanonical)
	refuse("a-byte-that-is-not-ascii",
		"The honest founding with a configuration trait holding a letter outside ASCII.",
		changed(`"c":[]`, `"c":["é"]`), rule, ErrNotCanonical)
	refuse("a-size-misstated-and-a-sequence-number-of-1",
		"The honest founding with sequence number 1 and a version string that states one byte more than the event has. The size is checked first, so the answer is that it is not an event.",
		byTheMachine(sizedAndDigested(t, reworded(t, honest, `"s":"0","kt"`, `"s":"1","kt"`), len(honest)+1)), rule, ErrNotAnEvent)
	refuse("a-field-written-twice",
		"The honest founding with its configuration traits written twice.",
		changed(`"c":[],`, `"c":[],"c":[],`), rule, ErrNotAnEvent)
	refuse("no-witness-threshold",
		"The honest founding with no \"bt\" field.",
		changed(`"bt":"1",`, ``), rule, ErrNotAnEvent)
	refuse("a-witness-that-is-not-non-transferable",
		"A witness written as a transferable key, which the device's rule happens to accept. A witness is a non-transferable identifier, whose receipts can be checked without a key log.",
		changed(`"b":["`+w1.Identifier+`"]`, `"b":["`+other.Pub(0)+`"]`), WitnessRule{Accepted: []string{other.Pub(0)}}, ErrNotAnEvent)

	// ── what the event is ──

	refuse("a-field-an-inception-does-not-define",
		"The honest founding with one more field after its seals. An inception has exactly its thirteen fields; a field outside them means whatever its reader decides.",
		changed(`}]}`, `}],"x":"y"}`), rule, ErrNotAnEvent)

	refuse("a-delegated-inception",
		"The honest founding as a dip naming a delegator. A delegated identity is never owned.",
		changed(`"t":"icp"`, `"t":"dip"`, `}]}`, `}],"di":"`+another.AID+`"}`), rule, ErrDelegated)

	refuse("an-inception-naming-a-delegator",
		"The honest founding, still an icp, with a delegator field added after its seals.",
		changed(`}]}`, `}],"di":"`+another.AID+`"}`), rule, ErrDelegated)
	refuse("an-inception-with-an-empty-delegator-field",
		"The same with the delegator field empty. A founding has no delegator field at all, whatever it holds.",
		changed(`}]}`, `}],"di":""}`), rule, ErrDelegated)

	interacting := signedlog.InceptWith(t, offered, witnessedBy(w1, m.names(owner))).Seal(m.names(owner))
	refuse("an-interaction",
		"An interaction event of a log founded on the offered key, carrying the same owner seal. It founds nothing.",
		string(interacting.Messages()[1]), rule, ErrNotAnInception)

	refuse("a-prior-event-named",
		"The honest founding naming a prior event in a \"p\" field. A founding is the first event of its log.",
		changed(`"s":"0","kt"`, `"s":"0","p":"`+owner.AID+`","kt"`), rule, ErrNotFirst)
	refuse("a-sequence-number-that-is-not-0",
		"The honest founding with sequence number 1. A founding is the first event of its log.",
		changed(`"s":"0","kt"`, `"s":"1","kt"`), rule, ErrNotFirst)

	m1 := honestEvent.Identifier
	refuse("an-identifier-that-is-not-the-digest",
		"The honest founding with its identifier replaced by another, its digest left true. A self-addressing identifier is the digest of its inception.",
		byTheMachine(bytes.Replace(honest, []byte(`"i":"`+m1+`"`), []byte(`"i":"`+owner.AID+`"`), 1)), rule, ErrNotItsDigest)
	refuse("a-digest-that-is-not-of-these-bytes",
		"The honest founding naming, as both its digest and its identifier, the identifier of another founding. The bytes do not digest to it.",
		byTheMachine(bytes.Replace(bytes.Replace(honest, []byte(`"d":"`+m1+`"`), []byte(`"d":"`+twoEvent.Identifier+`"`), 1),
			[]byte(`"i":"`+m1+`"`), []byte(`"i":"`+twoEvent.Identifier+`"`), 1)), rule, ErrNotItsDigest)

	// ── terms a machine could vary ──

	refuse("establishment-only",
		"The honest founding with the configuration trait EO. A trait changes what the identity may do later, and a founding states none.",
		changed(`"c":[]`, `"c":["EO"]`), rule, ErrOtherTerms)
	refuse("do-not-delegate",
		"The honest founding with the configuration trait DND.",
		changed(`"c":[]`, `"c":["DND"]`), rule, ErrOtherTerms)
	refuse("a-signing-threshold-of-zero",
		"The honest founding with a signing threshold of 0, under which no signature would be needed to act as the identity.",
		changed(`"kt":`+FoundingSigningThreshold, `"kt":"0"`), rule, ErrOtherTerms)
	refuse("a-next-threshold-of-zero",
		"The honest founding with a next-key threshold of 0, which abandons the identity: it could never rotate.",
		changed(`"nt":`+FoundingNextThreshold, `"nt":"0"`), rule, ErrOtherTerms)
	inV2 := founding()
	inV2.Version = keri.V2
	refuse("a-version-string-with-text-after-its-size",
		"The honest founding whose version string carries two characters after its size. A version string is exactly the protocol, its version, its kind, its size and the terminator.",
		changed(`_","t"`, `_xx","t"`), rule, ErrOtherTerms)
	refuse("a-signing-threshold-of-1",
		"The honest founding with its signing threshold written \"1\", under which either key alone, the owner's included, signs as the identity.",
		changed(`"kt":`+FoundingSigningThreshold, `"kt":"1"`), rule, ErrOtherTerms)
	refuse("a-signing-weight-for-the-owners-key",
		"The honest founding with its signing threshold [\"1\",\"1\"], under which the owner's key alone signs as the identity.",
		changed(`"kt":`+FoundingSigningThreshold, `"kt":["1","1"]`), rule, ErrOtherTerms)
	refuse("both-keys-needed-to-sign",
		"The honest founding with its signing threshold [\"1/2\",\"1/2\"], under which the machine cannot sign without the owner's key.",
		changed(`"kt":`+FoundingSigningThreshold, `"kt":["1/2","1/2"]`), rule, ErrOtherTerms)
	refuse("a-next-threshold-of-1",
		"The honest founding with its next-key threshold written \"1\". It means the same as [\"1\",\"1\"] and is written another way, and a founding's thresholds are written one way.",
		changed(`"nt":`+FoundingNextThreshold, `"nt":"1"`), rule, ErrOtherTerms)
	refuse("both-next-keys-needed",
		"The honest founding with its next-key threshold [\"1/2\",\"1/2\"], under which the owner needs both next keys to change the identity's keys.",
		changed(`"nt":`+FoundingNextThreshold, `"nt":["1/2","1/2"]`), rule, ErrOtherTerms)
	refuse("no-weight-for-the-post-quantum-next-key",
		"The honest founding with its next-key threshold [\"1\",\"0\"], under which the post-quantum next key alone cannot change the identity's keys.",
		changed(`"nt":`+FoundingNextThreshold, `"nt":["1","0"]`), rule, ErrOtherTerms)
	refuse("a-next-threshold-nested",
		"The honest founding with its next-key threshold written as one clause inside a list, [[\"1\",\"1\"]]. The engine writes a single clause flat.",
		changed(`"nt":`+FoundingNextThreshold, `"nt":[`+FoundingNextThreshold+`]`), rule, ErrOtherTerms)
	for _, threshold := range []struct{ label, field, value string }{
		{"an-empty-signing-threshold", "kt", `[]`},
		{"an-empty-next-threshold", "nt", `[]`},
		{"a-signing-threshold-of-a-number-and-null", "kt", `[1,null]`},
		{"a-signing-threshold-of-numbers", "kt", `[1,0]`},
		{"a-signing-threshold-dividing-by-zero", "kt", `["1/0"]`},
		{"a-signing-threshold-of-a-word", "kt", `["x"]`},
	} {
		refuse(threshold.label,
			"The honest founding with "+threshold.field+" written "+threshold.value+". A founding's thresholds are written exactly as the contract states, and anything else written there is refused the same way.",
			changed(`"`+threshold.field+`":`+map[string]string{"kt": FoundingSigningThreshold, "nt": FoundingNextThreshold}[threshold.field], `"`+threshold.field+`":`+threshold.value), rule, ErrOtherTerms)
	}
	refuse("configuration-traits-that-are-not-a-list",
		"The honest founding with \"c\" a string rather than a list.",
		changed(`"c":[]`, `"c":"EO"`), rule, ErrOtherTerms)
	refuse("written-in-version-2",
		"The honest founding written with a version 2 version string. A founding is version 1 JSON, the serialisation every other check of it reads.",
		byTheMachine(build(inV2)), rule, ErrOtherTerms)

	// ── the keys ──

	withKeys := func(keys ...string) keri.InceptionInput {
		in := founding()
		in.Keys = keys
		return in
	}
	refuse("a-founding-for-another-offered-key",
		"A valid founding naming the owner identity, the owner's key and an accepted witness, on another machine's key and signed by it.",
		m.signedBy("another-machine/0", build(withKeys(other.Pub(0), ownerKey.Pub(0)))), rule, ErrWrongKey)
	refuse("the-owners-key-first",
		"The offered key and the owner's key in the other order, so the owner's key would sign as the identity and the offered key would not.",
		m.signedBy("founding-owner-key/0", build(withKeys(ownerKey.Pub(0), offered.Pub(0)))), rule, ErrWrongKey)
	refuse("another-owners-key",
		"The offered key, then a key other than the one the owner's device made for this founding.",
		byTheMachine(build(withKeys(offered.Pub(0), otherOwnerKey.Pub(0)))), rule, ErrWrongKey)
	refuse("the-offered-key-and-another",
		"The offered key, then another machine's key where the owner's belongs.",
		byTheMachine(build(withKeys(offered.Pub(0), other.Pub(0)))), rule, ErrWrongKey)
	refuse("the-offered-key-twice",
		"The offered key in both places, so the founding lists no key of the owner's.",
		changed(`"`+ownerKey.Pub(0)+`"]`, `"`+offered.Pub(0)+`"]`), rule, ErrWrongKey)
	inAlone := founding()
	inAlone.Keys, inAlone.Isith = []string{offered.Pub(0)}, json.RawMessage(`["1"]`)
	refuse("the-offered-key-alone",
		"The offered key alone, with a signing threshold of [\"1\"]. The founding lists no key of the owner's.",
		byTheMachine(build(inAlone)), rule, ErrOtherTerms)

	// ── the owner's next pair ──

	withNexts := func(digests ...string) []byte {
		in := founding()
		in.NextDigests = digests
		return build(in)
	}
	refuse("another-owners-next-key",
		"The owner's post-quantum digest, after the digest of a next key other than the owner's.",
		byTheMachine(withNexts(digestOf(otherOwnerKey.Pub(1)), pq)), rule, ErrWrongNextKey)
	refuse("another-post-quantum-next-key",
		"The owner's classical digest, then a post-quantum digest other than the owner's.",
		byTheMachine(withNexts(classical, postQuantumOf("another-owner-key/post-quantum-next"))), rule, ErrWrongNextKey)
	refuse("the-next-pair-in-the-other-order",
		"The owner's two digests, post-quantum first.",
		byTheMachine(withNexts(pq, classical)), rule, ErrWrongNextKey)
	refuse("the-classical-next-key-twice",
		"The owner's classical digest in both places.",
		changed(`"`+pq+`"]`, `"`+classical+`"]`), rule, ErrWrongNextKey)
	refuse("the-post-quantum-next-key-twice",
		"The owner's post-quantum digest in both places.",
		changed(`"n":["`+classical+`"`, `"n":["`+pq+`"`), rule, ErrWrongNextKey)
	refuse("the-owners-key-as-its-own-next-key",
		"The digest of the owner's current key where its next key's belongs, so the key the founding lists is the one that would change it.",
		byTheMachine(withNexts(digestOf(ownerKey.Pub(0)), pq)), rule, ErrWrongNextKey)
	refuse("the-machines-key-as-a-next-key",
		"The digest of the offered key where the owner's classical next key's belongs, so the machine could change the identity's keys.",
		byTheMachine(withNexts(digestOf(offered.Pub(0)), pq)), rule, ErrWrongNextKey)
	refuse("a-third-next-key",
		"The owner's pair, and the digest of the offered key as a third commitment, with the next threshold unchanged.",
		changed(`"`+pq+`"]`, `"`+pq+`","`+digestOf(offered.Pub(0))+`"]`), rule, ErrWrongNextKey)
	refuse("the-classical-next-key-alone",
		"The owner's classical digest alone, with the next threshold unchanged.",
		changed(`,"`+pq+`"]`, `]`), rule, ErrWrongNextKey)

	// ── the owner and the seals ──

	inTwoOwners := founding()
	inTwoOwners.Data = []json.RawMessage{m.names(owner), m.names(another)}
	refuse("an-additional-owner",
		"The owner seal naming the owner identity, and a second owner seal naming another.",
		byTheMachine(build(inTwoOwners)), rule, ErrOwnerNotExactly)
	inOtherOwner := founding()
	inOtherOwner.Data = []json.RawMessage{m.names(another)}
	refuse("another-owner",
		"One owner seal, naming an owner identity other than the one the device expects.",
		byTheMachine(build(inOtherOwner)), rule, ErrOwnerNotExactly)
	inNoOwner := founding()
	inNoOwner.Data = nil
	refuse("no-owner",
		"No owner seal at all.",
		byTheMachine(build(inNoOwner)), rule, ErrOwnerNotExactly)

	inEventSeal := founding()
	inEventSeal.Data = []json.RawMessage{m.names(owner), m.seal(another.AID, 3, twoEvent.Identifier)}
	refuse("the-owner-and-an-event-seal",
		"The owner seal, and an event seal of some other event, which names no owner. A founding carries its owner seal alone.",
		byTheMachine(build(inEventSeal)), rule, ErrAnotherSeal)
	inDigestSeal := founding()
	inDigestSeal.Data = []json.RawMessage{m.names(owner), json.RawMessage(`{"d":"` + twoEvent.Identifier + `"}`)}
	refuse("the-owner-and-a-digest-seal",
		"The owner seal, and a digest seal: not an owner seal and not an event seal.",
		byTheMachine(build(inDigestSeal)), rule, ErrAnotherSeal)
	inTwice := founding()
	inTwice.Data = []json.RawMessage{m.names(owner), m.names(owner)}
	refuse("seals-that-are-not-a-list",
		"The honest founding with its owner seal as the value of \"a\" rather than inside a list.",
		changed(`"a":[{`, `"a":{`, `}]}`, `}}`), rule, ErrAnotherSeal)
	refuse("the-owner-seal-twice",
		"The same owner seal twice. The owner set is still the owner identity alone, and a founding carries its owner seal once.",
		byTheMachine(build(inTwice)), rule, ErrAnotherSeal)
	inDoubled := founding()
	inDoubled.Data = []json.RawMessage{json.RawMessage(`{"i":"` + owner.AID + `","i":"` + another.AID + `","s":"0","d":"` + owner.AID + `"}`)}
	refuse("an-owner-seal-with-its-identifier-written-twice",
		"One seal whose \"i\" is written twice: the expected owner identity, then another. A reader that keeps the first sees the expected owner seal, and one that keeps the last sees no owner seal at all. An object with a key written twice is read by nobody.",
		byTheMachine(build(inDoubled)), rule, ErrAnotherSeal)

	// ── the witnesses ──

	inOutside := founding()
	inOutside.Witnesses = []string{outside.Identifier}
	refuse("a-witness-the-device-does-not-accept",
		"One witness, outside the set the device accepts.",
		byTheMachine(build(inOutside)), rule, ErrWitnessNotAccepted)
	refuse("no-witnesses-where-the-device-does-not-allow-it",
		"No witnesses and a threshold of zero, where the device has not allowed a founding that could never be confirmed.",
		byTheMachine(noWitnesses), rule, ErrWitnessNotAccepted)
	refuse("one-witness-named-twice",
		"The accepted witness named twice, which would count one witness's receipt twice.",
		changed(`"b":["`+w1.Identifier+`"]`, `"b":["`+w1.Identifier+`","`+w1.Identifier+`"]`), rule, ErrWitnessNotAccepted)

	refuse("a-threshold-above-the-number-of-witnesses",
		"One witness and a threshold of 2, which no receipts could ever meet.",
		changed(`"bt":"1"`, `"bt":"2"`), rule, ErrThresholdNotAccepted)
	refuse("a-threshold-of-zero-with-witnesses-named",
		"One witness and a threshold of 0, which requires none of its receipts.",
		changed(`"bt":"1"`, `"bt":"0"`), rule, ErrThresholdNotAccepted)
	inLow := founding()
	inLow.Witnesses = []string{w1.Identifier, w2.Identifier}
	refuse("a-threshold-below-the-devices-least",
		"Both accepted witnesses and a threshold of 1, where the device requires at least two receipts.",
		byTheMachine(build(inLow)), WitnessRule{Accepted: rule.Accepted, LeastThreshold: 2}, ErrThresholdNotAccepted)
	refuse("a-threshold-with-no-witnesses",
		"No witnesses and a threshold of 1, where the device allows no witnesses.",
		byTheMachine(reworded(t, noWitnesses, `"bt":"0"`, `"bt":"1"`)), WitnessRule{Accepted: rule.Accepted, NoneAllowed: true}, ErrThresholdNotAccepted)

	// ── the signature ──

	signedOnce := byTheMachine(honest)
	group := signedOnce[len(honest):]
	stranger, err := keri.NewSoftwareSigner(seedOf("another-machine/0"), true)
	if err != nil {
		t.Fatal(err)
	}
	strangerSig, err := stranger.Sign(honest)
	if err != nil {
		t.Fatal(err)
	}
	atPlaceOne, err := keri.EncodeIndexedSignature(strangerSig, keri.SamePlace(1))
	if err != nil {
		t.Fatal(err)
	}
	refuse("a-second-signature-at-place-1",
		"The offered key's signature at place 0, and another key's signature at place 1, where the owner's key is listed. A founding carries the offered key's signature alone.",
		string(honest)+"-AAC"+group[len("-AAB"):]+atPlaceOne, rule, ErrNotSigned)
	ownerSigner, err := keri.NewSoftwareSigner(seedOf("founding-owner-key/0"), true)
	if err != nil {
		t.Fatal(err)
	}
	ownerSig, err := ownerSigner.Sign(honest)
	if err != nil {
		t.Fatal(err)
	}
	ownersAtPlaceOne, err := keri.EncodeIndexedSignature(ownerSig, keri.SamePlace(1))
	if err != nil {
		t.Fatal(err)
	}
	refuse("the-owners-signature-beside-the-offered-keys",
		"The offered key's signature at place 0, and the owner key's own signature at place 1. A founding carries the offered key's signature alone.",
		string(honest)+"-AAC"+group[len("-AAB"):]+ownersAtPlaceOne, rule, ErrNotSigned)
	refuse("signed-by-the-owners-key-alone",
		"The honest founding with the owner key's signature at place 1 and nothing else. The owner's key carries no signing weight in a founding.",
		string(honest)+"-AAB"+ownersAtPlaceOne, rule, ErrNotSigned)
	refuse("the-signature-group-attached-twice",
		"The offered key's signature group, attached twice.",
		signedOnce+group, rule, ErrNotSigned)
	refuse("the-signature-group-wrapped",
		"The offered key's signature group inside an attachment-group counter of its 23 quadlets.",
		string(honest)+"-VAX"+group, rule, ErrNotSigned)

	refuse("signed-by-another-key",
		"The honest founding, signed by a key other than the offered one.",
		m.signedBy("another-machine/0", honest), rule, ErrNotSigned)
	refuse("not-signed",
		"The honest founding with no signature attached.",
		string(honest), rule, ErrNotSigned)
	signature := byTheMachine(honest)[len(honest):]
	refuse("a-signature-over-other-bytes",
		"A founding the device would accept, carrying the offered key's signature of another founding.",
		string(twoWitnesses)+signature, WitnessRule{Accepted: rule.Accepted, LeastThreshold: 2}, ErrNotSigned)

	set.Seeds, set.Witnesses = m.seeds, m.witnesses
	return set
}

func TestThePublishedPreparedFoundingVectorsAreWhatTheCodeMakes(t *testing.T) {
	made, err := json.MarshalIndent(makePreparedVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	made = append(made, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(preparedVectorsPath, made, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("prepared-founding-vectors.json written; run again without IA_WRITE_CONTRACTS to check it")
	}
	onDisk, err := os.ReadFile(preparedVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(made, onDisk) {
		t.Fatal("prepared-founding-vectors.json is not what the code makes; if the format changed on purpose, run with IA_WRITE_CONTRACTS=1 and review the diff")
	}
	if !bytes.Equal(preparedVectors, onDisk) {
		t.Fatal("the embedded vectors are not the file's")
	}

	set, err := PreparedVectors()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range set.Cases {
		got, _ := json.Marshal(c.Check())
		want, _ := json.Marshal(c.Expect)
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n  got  %s\n  want %s", c.Label, got, want)
		}
	}
}

// Each refusal is told apart from every other by errors.Is, which is how a
// caller branches on it, and every refusal has a published case.
func TestEveryRefusalIsShownByAPublishedCaseAndToldApartByErrorsIs(t *testing.T) {
	set, err := PreparedVectors()
	if err != nil {
		t.Fatal(err)
	}
	shown := map[*Refusal]bool{}
	for _, c := range set.Cases {
		_, err := CheckPreparedFounding([]byte(c.Prepared), Expected{
			Key: c.Expected.Key, OwnerKey: c.Expected.OwnerKey, OwnerNextDigest: c.Expected.OwnerNextDigest,
			OwnerNextPostQuantumDigest: c.Expected.OwnerNextPostQuantumDigest, Owner: c.Expected.Owner, Witnesses: c.Expected.Witnesses,
		})
		for _, r := range refusals {
			is := errors.Is(err, r)
			if is != (c.Expect.Refusal == r.Code()) {
				t.Errorf("%s: errors.Is(err, %s) is %v; err: %v", c.Label, r.Code(), is, err)
			}
			if is {
				shown[r] = true
			}
		}
	}
	for _, r := range refusals {
		if !shown[r] {
			t.Errorf("no published case shows the refusal %q", r.Code())
		}
	}
}

// The refusal codes in the contract document's table are exactly the codes
// this package defines, so the document cannot drift from the code.
func TestTheContractListsExactlyTheRefusalCodes(t *testing.T) {
	doc, err := os.ReadFile("../contracts/owned/prepared-founding.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := bytes.Cut(doc, []byte("## The refusal codes"))
	if !found {
		t.Fatal("the contract has no table of refusal codes")
	}
	if end := bytes.Index(table, []byte("\n## ")); end >= 0 {
		table = table[:end]
	}
	var listed []string
	for _, row := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllSubmatch(table, -1) {
		listed = append(listed, string(row[1]))
	}
	var inOrder []string
	for _, r := range refusals {
		inOrder = append(inOrder, r.Code())
	}
	if !slices.Equal(listed, inOrder) {
		t.Fatalf("the contract lists %v\nthe check reaches %v", listed, inOrder)
	}
	// And every refusal the package's source defines is in that order, so one
	// defined and left out of it is found here.
	defined := refusalCodesInSource(t)
	slices.Sort(defined)
	sorted := slices.Clone(inOrder)
	slices.Sort(sorted)
	if !slices.Equal(defined, sorted) {
		t.Fatalf("the source defines the refusals %v\nthe check reaches %v", defined, sorted)
	}
}

// refusalCodesInSource is the code of every &Refusal{...} the package's
// non-test source writes.
func refusalCodesInSource(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, name := range files {
		if bytes.HasSuffix([]byte(name), []byte("_test.go")) {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if typ, ok := lit.Type.(*ast.Ident); !ok || typ.Name != "Refusal" || len(lit.Elts) == 0 {
				return true
			}
			code, ok := lit.Elts[0].(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s: a Refusal whose code is not written as a literal", name)
			}
			unquoted, err := strconv.Unquote(code.Value)
			if err != nil {
				t.Fatal(err)
			}
			codes = append(codes, unquoted)
			return true
		})
	}
	if len(codes) < 10 {
		t.Fatalf("only %d refusals were found in the source; the search is broken", len(codes))
	}
	return codes
}

// A founding that passes gives back the exact bytes checked, which are the
// bytes whose digest the anchor names: the event of the message, unchanged.
func TestTheBytesCheckedAreTheBytesTheAnchorNames(t *testing.T) {
	set, err := PreparedVectors()
	if err != nil {
		t.Fatal(err)
	}
	c := set.Cases[0]
	got, err := CheckPreparedFounding([]byte(c.Prepared), Expected{
		Key: c.Expected.Key, OwnerKey: c.Expected.OwnerKey, OwnerNextDigest: c.Expected.OwnerNextDigest,
		OwnerNextPostQuantumDigest: c.Expected.OwnerNextPostQuantumDigest, Owner: c.Expected.Owner, Witnesses: c.Expected.Witnesses,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix([]byte(c.Prepared), got.Event) {
		t.Fatal("the event returned is not the bytes the machine sent")
	}
	seal, err := AnchorSeal(got.Event)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"i":"` + got.Machine + `","s":"0","d":"` + got.Machine + `"}`; string(seal) != want {
		t.Fatalf("the anchor of the checked bytes is %s, want %s", seal, want)
	}
}

// What the caller passes is its own mistake, not a refusal of the machine.
func TestWhatTheCallerGetsWrongIsNotARefusal(t *testing.T) {
	set, err := PreparedVectors()
	if err != nil {
		t.Fatal(err)
	}
	c := set.Cases[0]
	whole := func(change func(*Expected)) Expected {
		e := Expected{Key: c.Expected.Key, OwnerKey: c.Expected.OwnerKey, OwnerNextDigest: c.Expected.OwnerNextDigest,
			OwnerNextPostQuantumDigest: c.Expected.OwnerNextPostQuantumDigest, Owner: c.Expected.Owner, Witnesses: c.Expected.Witnesses}
		change(&e)
		return e
	}
	for name, want := range map[string]Expected{
		"no owner":                         whole(func(e *Expected) { e.Owner = "" }),
		"an unreadable key":                whole(func(e *Expected) { e.Key = "not a key" }),
		"no owner key":                     whole(func(e *Expected) { e.OwnerKey = "" }),
		"an unreadable owner key":          whole(func(e *Expected) { e.OwnerKey = "not a key" }),
		"no owner next digest":             whole(func(e *Expected) { e.OwnerNextDigest = "" }),
		"no post-quantum digest":           whole(func(e *Expected) { e.OwnerNextPostQuantumDigest = "" }),
		"a digest that is not one":         whole(func(e *Expected) { e.OwnerNextPostQuantumDigest = "Dnot-a-digest" }),
		"a digest one character short":     whole(func(e *Expected) { e.OwnerNextDigest = c.Expected.Owner[:43] }),
		"the machine's key as the owner's": whole(func(e *Expected) { e.OwnerKey = c.Expected.Key }),
		"one digest twice":                 whole(func(e *Expected) { e.OwnerNextPostQuantumDigest = c.Expected.OwnerNextDigest }),
	} {
		_, err := CheckPreparedFounding([]byte(c.Prepared), want)
		var r *Refusal
		if err == nil || errors.As(err, &r) {
			t.Errorf("%s: got %v, want an error that is not a refusal", name, err)
		}
	}
}

// An implementation written from contracts/owned/prepared-founding.md, in
// another language, agrees with the vector file.
func TestAnIndependentImplementationAgreesWithThePreparedFoundingVectors(t *testing.T) {
	contractcheck.IndependentlyWith(t, "../contracts/check_prepared_founding_vectors.py", preparedVectorsPath, "blake3")
}

// A founding the engine prepares, the way a machine prepares one (its offered
// key and the owner's, the owner's next pair, the owner seal and its
// witnesses), passes. The vectors are built with keri-go directly; this holds
// the check to the engine a machine runs, with the keys in either spelling the
// engine takes.
func TestAFoundingTheEngineMakesPasses(t *testing.T) {
	m := newMaker(t)
	w := m.witness("accepted-one")
	keys := m.keys("founding-machine", 1)
	ownerKey := m.keys("founding-owner-key", 2)
	owner := signedlog.Incept(t, m.keys("founding-owner", 2))
	signer, err := keri.NewSoftwareSigner(seedOf("founding-machine/0"), true)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := keri.NextDigest(ownerKey.Pub(1))
	if err != nil {
		t.Fatal(err)
	}
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(seedOf("founding-owner-key/post-quantum-next"))
	if err != nil {
		t.Fatal(err)
	}
	seal, err := drivers.EventSeal(owner.AID, "0", owner.AID)
	if err != nil {
		t.Fatal(err)
	}
	toad := 1
	p, err := keriengine.New().Prepare(keriengine.PrepareRequest{
		Ilk: "icp", Keys: []string{keys.Pub(0), ownerKey.Pub(0)}, Kt: json.RawMessage(FoundingSigningThreshold),
		Next: []string{classical, pq.Digest}, Nt: json.RawMessage(FoundingNextThreshold),
		Anchors: []json.RawMessage{seal}, Witnesses: []string{w.Identifier}, Toad: &toad,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(p.Raw)
	if err != nil {
		t.Fatal(err)
	}
	indexed, err := keri.EncodeIndexedSignature(sig, keri.SamePlace(0))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := drivers.SignedMessageAsSent(p.Raw, []string{indexed})
	if err != nil {
		t.Fatal(err)
	}
	plain := func(key string) string {
		b, _, err := iacrypto.DecodeEd25519Key(key, false)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	for spelling, offered := range map[string][2]string{
		"CESR text":    {keys.Pub(0), ownerKey.Pub(0)},
		"plain base64": {plain(keys.Pub(0)), plain(ownerKey.Pub(0))},
	} {
		got, err := CheckPreparedFounding(prepared, Expected{
			Key: offered[0], OwnerKey: offered[1], OwnerNextDigest: classical, OwnerNextPostQuantumDigest: pq.Digest,
			Owner: owner.AID, Witnesses: WitnessRule{Accepted: []string{w.Identifier}},
		})
		if err != nil {
			t.Fatalf("%s: the engine's founding is refused: %v", spelling, err)
		}
		if got.Machine != p.Hint.I || len(got.Witnesses) != 1 || got.Threshold != 1 {
			t.Fatalf("%s: got %+v, want %s with one witness and a threshold of one", spelling, got, p.Hint.I)
		}
	}
}
