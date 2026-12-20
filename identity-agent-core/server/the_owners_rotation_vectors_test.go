package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/contractcheck"
)

// owners-rotation-vectors.json is how an organisation's owners change its
// keys, as whole signed logs (contracts/owned/owners-rotation.md): an owner
// brought in, an owner carried forward while another acts alone, the carried
// owner rotating later with the pair it kept, an earlier owner removed so a
// later owner's key moves to a new place, and a hand-over, each with the place
// every signature names. Beside them, logs the rules say nobody can make.
//
// Each event's keys, thresholds, next digests and owner seals are the owners'
// key state (theOwnersKeyState.rotation), the one builder every ceremony uses.
// The keys come from published seeds, so the file is rebuilt byte for byte.

const ownersRotationVectorsPath = "owners-rotation-vectors.json"

type ownersRotationVectors struct {
	About string `json:"about"`
	// Seeds are the 32-byte Ed25519 seeds (RFC 8032), lowercase hex, by label:
	// "machine", and "F/g" or "C/g" for generation g of an owner's key.
	Seeds map[string]string `json:"seeds"`
	// Owners are the owner identities the logs name, by label.
	Owners map[string]string `json:"owners"`
	// PostQuantum is each owner's post-quantum digest of generation g, by
	// "F/g": a digest standing in for one, which no key in these logs opens.
	PostQuantum map[string]string    `json:"post_quantum"`
	Cases       []ownersRotationCase `json:"cases"`
}

type ownersRotationCase struct {
	Label string `json:"label"`
	Why   string `json:"why"`
	// Messages are the events in order, each the event's JSON followed by its
	// controller signatures, as text.
	Messages []string `json:"messages"`
	// Signatures are, event by event, who signed and at which place.
	Signatures [][]ownersRotationSignature `json:"signatures"`
	// Refused says a verifier must not accept the last event.
	Refused bool `json:"refused"`
}

type ownersRotationSignature struct {
	// Key is the seed's label.
	Key string `json:"key"`
	// Index is the place of the key in the event's own keys.
	Index int `json:"index"`
	// Ondex is the place, in the next digests of the establishment event
	// before, of the digest the key opens; absent for a key that opens none.
	Ondex *int `json:"ondex,omitempty"`
}

// ownersRotationBuilder makes one log of the vectors.
type ownersRotationBuilder struct {
	t      *testing.T
	v      *ownersRotationVectors
	aid    string
	log    []anEvent
	places [][]ownersRotationSignature
	prior  *keri.Event
}

func (v *ownersRotationVectors) key(label string) (ed25519.PrivateKey, string) {
	seed := vectorSeed(strings.ReplaceAll(label, "/", ""))
	v.Seeds[label] = hex.EncodeToString(seed)
	return ed25519.NewKeyFromSeed(seed), vectorKey(seed)
}

// owner is owner o's place in a key state: revealing generation g with the
// pair of g+1 after it, or carried with generation g in force and g+1 unrevealed.
func (v *ownersRotationVectors) owner(t *testing.T, o string, g int, carried bool) anOwnersPlace {
	t.Helper()
	_, key := v.key(o + "/" + itoa(g))
	_, next := v.key(o + "/" + itoa(g+1))
	d, err := keri.NextDigest(next)
	if err != nil {
		t.Fatal(err)
	}
	pqLabel := o + "/" + itoa(g+1)
	pq := digestOfSeed(t, vectorSeed("pq"+strings.ReplaceAll(pqLabel, "/", "")))
	v.PostQuantum[pqLabel] = pq
	return anOwnersPlace{AID: v.Owners[o], Key: key, Next: []string{d, pq}, Carried: carried}
}

// signer is who signs an event, and where.
type signer struct {
	label string
	at    keri.SignaturePlace
}

func (b *ownersRotationBuilder) signed(raw []byte, signers ...signer) anEvent {
	b.t.Helper()
	e := anEvent{RawB64: base64.StdEncoding.EncodeToString(raw)}
	var places []ownersRotationSignature
	for _, s := range signers {
		priv, _ := b.v.key(s.label)
		e.Sigs = append(e.Sigs, signedAtPlace(b.t, priv, raw, s.at))
		p := ownersRotationSignature{Key: s.label, Index: s.at.Index}
		if !s.at.CurrentOnly {
			ondex := s.at.Ondex
			p.Ondex = &ondex
		}
		places = append(places, p)
	}
	b.places = append(b.places, places)
	return e
}

// incept founds the organisation: the machine's key and the founding
// owner's, the machine signing.
func (b *ownersRotationBuilder) incept(ks theOwnersKeyState) {
	b.t.Helper()
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		b.t.Fatal(err)
	}
	zero := 0
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: keys, NextDigests: next, Isith: kt, Nsith: nt,
		Toad: &zero, Data: anchors, Derivation: "self-addressing"})
	if err != nil {
		b.t.Fatal(err)
	}
	b.prior, _ = keri.ParseEvent(raw)
	b.aid = b.prior.Identifier
	b.log = append(b.log, b.signed(raw, signer{"machine", keri.SignaturePlace{Index: 0, Ondex: 0}}))
	// An inception opens no digest: its signature's one place is the index.
	b.places[len(b.places)-1][0].Ondex = nil
}

// rotate makes the owners' key state ks the next event, signed by signers.
func (b *ownersRotationBuilder) rotate(ks theOwnersKeyState, signers ...signer) []byte {
	b.t.Helper()
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		b.t.Fatal(err)
	}
	zero := 0
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: b.aid, Keys: keys, PriorSAID: b.prior.SAID,
		SN: int(b.prior.SN) + 1, NextDigests: next, Isith: kt, Nsith: nt, Toad: &zero, Data: anchors})
	if err != nil {
		b.t.Fatal(err)
	}
	b.prior, _ = keri.ParseEvent(raw)
	b.log = append(b.log, b.signed(raw, signers...))
	return raw
}

// rotateWithAWeightTooMany is rotate with one more weight in the signing
// threshold than the event lists keys. keri-go builds no such event, so the
// threshold is written into one it built and the event's size and digest made
// again.
func (b *ownersRotationBuilder) rotateWithAWeightTooMany(ks theOwnersKeyState, signers ...signer) {
	b.t.Helper()
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		b.t.Fatal(err)
	}
	var weights []string
	if err := json.Unmarshal(kt, &weights); err != nil || len(weights) != len(keys) {
		b.t.Fatalf("the signing threshold %s is not one weight per key", kt)
	}
	zero := 0
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: b.aid, Keys: keys, PriorSAID: b.prior.SAID,
		SN: int(b.prior.SN) + 1, NextDigests: next, Isith: kt, Nsith: nt, Toad: &zero, Data: anchors})
	if err != nil {
		b.t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	long, _ := json.Marshal(append(weights, "1"))
	was := []byte(`"kt":` + string(kt))
	if bytes.Count(raw, was) != 1 {
		b.t.Fatalf("the signing threshold is not written once as %s", was)
	}
	raw = bytes.Replace(raw, was, []byte(`"kt":`+string(long)), 1)
	raw = bytes.Replace(raw, []byte(fmt.Sprintf("KERI10JSON%06x_", len(raw)-len(long)+len(kt))), []byte(fmt.Sprintf("KERI10JSON%06x_", len(raw))), 1)
	said, err := keri.ComputeSAID(raw)
	if err != nil {
		b.t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"d":"`+ev.SAID+`"`), []byte(`"d":"`+said+`"`), 1)
	b.prior, _ = keri.ParseEvent(raw)
	b.log = append(b.log, b.signed(raw, signers...))
}

// rotateWithAKeyTwice is rotate with the key at place j of the event's keys
// written again in place of the key at place k. keri-go builds no such event
// (noRepeatedKeysOrDigests), so the key is written into one it built and the
// event's digest made again; the size does not change.
func (b *ownersRotationBuilder) rotateWithAKeyTwice(ks theOwnersKeyState, j, k int, signers ...signer) {
	b.t.Helper()
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		b.t.Fatal(err)
	}
	zero := 0
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: b.aid, Keys: keys, PriorSAID: b.prior.SAID,
		SN: int(b.prior.SN) + 1, NextDigests: next, Isith: kt, Nsith: nt, Toad: &zero, Data: anchors})
	if err != nil {
		b.t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	if bytes.Count(raw, []byte(`"`+keys[k]+`"`)) != 1 {
		b.t.Fatalf("the key at place %d is not written once", k)
	}
	raw = bytes.Replace(raw, []byte(`"`+keys[k]+`"`), []byte(`"`+keys[j]+`"`), 1)
	said, err := keri.ComputeSAID(raw)
	if err != nil {
		b.t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"d":"`+ev.SAID+`"`), []byte(`"d":"`+said+`"`), 1)
	b.prior, _ = keri.ParseEvent(raw)
	b.log = append(b.log, b.signed(raw, signers...))
}

// asCase is the log so far, with the places of its signatures.
func (b *ownersRotationBuilder) asCase(label, why string, log []anEvent, places [][]ownersRotationSignature, refused bool) ownersRotationCase {
	b.t.Helper()
	messages, err := drivers.LogMessages(log)
	if err != nil {
		b.t.Fatal(err)
	}
	c := ownersRotationCase{Label: label, Why: why, Refused: refused,
		Signatures: append([][]ownersRotationSignature(nil), places...)}
	for _, m := range messages {
		c.Messages = append(c.Messages, string(m))
	}
	return c
}

func revealing(label string, index, ondex int) signer {
	return signer{label, keri.SignaturePlace{Index: index, Ondex: ondex}}
}

func currentOnly(label string, index int) signer {
	return signer{label, keri.SignaturePlace{Index: index, CurrentOnly: true}}
}

func computeOwnersRotationVectors(t *testing.T) ownersRotationVectors {
	t.Helper()
	v := ownersRotationVectors{
		About: "How an organisation's owners change its keys (contracts/owned/owners-rotation.md). Each case is a whole " +
			"signed log; refused cases must not be accepted at their last event.",
		Seeds: map[string]string{},
		Owners: map[string]string{"F": deviceA, "C": deviceC, "D": "EDeviceDPairwiseAID0000000000000000000000000",
			"E": "EDeviceEPairwiseAID0000000000000000000000000"},
		PostQuantum: map[string]string{},
	}
	_, machine := v.key("machine")
	F := func(g int, carried bool) anOwnersPlace { return v.owner(t, "F", g, carried) }
	C := func(g int, carried bool) anOwnersPlace { return v.owner(t, "C", g, carried) }
	D := func(g int, carried bool) anOwnersPlace { return v.owner(t, "D", g, carried) }
	E := func(g int, carried bool) anOwnersPlace { return v.owner(t, "E", g, carried) }

	// One log: founded by F; C brought in at one of two; F alone with C
	// carried; C alone later with the pair it kept, F carried; F removed, so
	// C's key moves from place 2 to place 1 while its digest stays at place 2.
	a := &ownersRotationBuilder{t: t, v: &v}
	a.incept(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(0, false)}, Threshold: 1})
	a.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1, false), C(0, false)}, Threshold: 1},
		currentOnly("C/0", 2), currentOnly("machine", 0), revealing("F/1", 1, 0))
	a.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(2, false), C(0, true)}, Threshold: 1},
		currentOnly("machine", 0), revealing("F/2", 1, 0))
	a.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(2, true), C(1, false)}, Threshold: 1},
		currentOnly("machine", 0), revealing("C/1", 2, 2))
	removal := theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{C(2, false)}, Threshold: 1}
	a.rotate(removal, currentOnly("machine", 0), revealing("C/2", 1, 2))

	// The same changes with the wrong signatures, each one event after a
	// log above.
	wrong := func(after int, ks theOwnersKeyState, signers ...signer) ([]anEvent, [][]ownersRotationSignature) {
		w := &ownersRotationBuilder{t: t, v: &v, aid: a.aid}
		w.prior = parsedEvent(t, a.log[after-1].RawB64)
		w.rotate(ks, signers...)
		return append(append([]anEvent(nil), a.log[:after]...), w.log...),
			append(append([][]ownersRotationSignature(nil), a.places[:after]...), w.places...)
	}
	carriedSigns, carriedSignsAt := wrong(2, theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(2, false), C(0, true)}, Threshold: 1},
		currentOnly("machine", 0), revealing("C/0", 2, 2))
	newPlace, newPlaceAt := wrong(4, removal, currentOnly("machine", 0), revealing("C/2", 1, 0))
	unweighed := &ownersRotationBuilder{t: t, v: &v, aid: a.aid, prior: parsedEvent(t, a.log[1].RawB64)}
	unweighed.rotateWithAWeightTooMany(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(2, false), C(0, true)}, Threshold: 1},
		currentOnly("machine", 0), revealing("F/2", 1, 0))
	unweighedLog := append(append([]anEvent(nil), a.log[:2]...), unweighed.log...)
	unweighedAt := append(append([][]ownersRotationSignature(nil), a.places[:2]...), unweighed.places...)

	// Another log: C brought in, then the identity handed to both at two of
	// two, the machine listed no more.
	h := &ownersRotationBuilder{t: t, v: &v}
	h.incept(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(0, false)}, Threshold: 1})
	h.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1, false), C(0, false)}, Threshold: 1},
		currentOnly("C/0", 2), currentOnly("machine", 0), revealing("F/1", 1, 0))
	both := theOwnersKeyState{Owners: []anOwnersPlace{F(2, false), C(1, false)}, Threshold: 2}
	handedRaw := h.rotate(both, revealing("F/2", 0, 0), revealing("C/1", 1, 2))
	oneOfTwo := &ownersRotationBuilder{t: t, v: &v}
	oneOfTwo.log = append(oneOfTwo.log, oneOfTwo.signed(handedRaw, revealing("F/2", 0, 0)))

	// And one handed to both at one of two, C carried.
	c := &ownersRotationBuilder{t: t, v: &v}
	c.incept(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(0, false)}, Threshold: 1})
	c.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1, false), C(0, false)}, Threshold: 1},
		currentOnly("C/0", 2), currentOnly("machine", 0), revealing("F/1", 1, 0))
	c.rotate(theOwnersKeyState{Owners: []anOwnersPlace{F(2, false), C(0, true)}, Threshold: 1}, revealing("F/2", 0, 0))

	// And a second rotation at a place another already holds: the same
	// change as an-owner-brought-in, from the founding, made again at a
	// threshold of two, after the first. The first at a place stands.
	second := &ownersRotationBuilder{t: t, v: &v, aid: a.aid, prior: parsedEvent(t, a.log[0].RawB64)}
	second.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1, false), C(0, false)}, Threshold: 2},
		currentOnly("C/0", 2), currentOnly("machine", 0), revealing("F/1", 1, 0))
	secondLog := append(append([]anEvent(nil), a.log[:2]...), second.log...)
	secondAt := append(append([][]ownersRotationSignature(nil), a.places[:2]...), second.places...)

	// And one of four owners at two of four, handed over with three taking
	// part and E carried: each who takes part weighs 1/2, so the weights add
	// up to 3/2, past 1. Two of the three sign, which meets it.
	f := &ownersRotationBuilder{t: t, v: &v}
	f.incept(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(0, false)}, Threshold: 1})
	f.rotate(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1, false), C(0, false), D(0, false), E(0, false)}, Threshold: 2},
		currentOnly("C/0", 2), currentOnly("D/0", 3), currentOnly("E/0", 4), currentOnly("machine", 0), revealing("F/1", 1, 0))
	f.rotate(theOwnersKeyState{Owners: []anOwnersPlace{F(2, false), C(1, false), D(1, false), E(0, true)}, Threshold: 2},
		revealing("F/2", 0, 0), revealing("C/1", 1, 2))

	v.Cases = []ownersRotationCase{
		a.asCase("founding", "The machine's key and the founding owner's; the machine signs, and only the owner's pair is committed to.",
			a.log[:1], a.places[:1], false),
		a.asCase("an-owner-brought-in", "F reveals the key its pair committed to, which meets the next threshold; C, brought in, signs as a key in force.",
			a.log[:2], a.places[:2], false),
		a.asCase("an-owner-carried-forward", "F alone at one of two. C is carried: its key in force at weight 0, its pair unrevealed and unchanged.",
			a.log[:3], a.places[:3], false),
		a.asCase("the-carried-owner-rotates-later", "C alone, revealing the key its carried pair committed to at places 2 and 3; F carried.",
			a.log[:4], a.places[:4], false),
		a.asCase("an-earlier-owner-removed", "F is removed. C's key is now at place 1 of the keys, and the digest it opens is at place 2 of the event before: index 1, ondex 2.",
			a.log, a.places, false),
		a.asCase("a-carried-key-does-not-count", "The change of an-owner-carried-forward signed by the machine and by C's carried key in force at ondex 2 in place of F. The key in force does not open C's pair, so the next threshold is not met.",
			carriedSigns, carriedSignsAt, true),
		a.asCase("an-earlier-owner-removed-signed-at-the-new-place", "The change of an-earlier-owner-removed with C's ondex its new place, 0, not its place in the event before, 2. Place 0 is F's digest, which C's key does not open.",
			newPlace, newPlaceAt, true),
		a.asCase("a-weight-with-no-key", "The change of an-owner-carried-forward with a fourth weight, 1, in the signing threshold of its three keys. A threshold weighs the keys the event lists and no place beyond them, so it is refused.",
			unweighedLog, unweighedAt, true),
		a.asCase("a-second-rotation-at-a-taken-place", "After an-owner-brought-in, a different rotation from the founding at the same place, "+
			"signed in full at a threshold of two. The first rotation at a place stands, and the second is refused there.",
			secondLog, secondAt, true),
		h.asCase("handed-over-both-sign", "The identity handed to F and C at two of two: no machine key, a signing threshold of 2 over the owners' keys, both reveal. F's key is at index 0 opening ondex 0, C's at index 1 opening ondex 2.",
			h.log, h.places, false),
		h.asCase("handed-over-one-signature", "The same hand-over signed by F alone, one of the two signatures its signing threshold needs.",
			append(append([]anEvent(nil), h.log[:2]...), oneOfTwo.log...), append(append([][]ownersRotationSignature(nil), h.places[:2]...), oneOfTwo.places...), true),
		c.asCase("handed-over-an-owner-carried", "The identity handed to F and C at one of two, C carried: F weighted 1, C 0.",
			c.log, c.places, false),
		f.asCase("handed-over-three-of-four-weights-past-one", "Four owners at two of four, handed over with F, C and D taking part and E carried: "+
			"F, C and D each weighted 1/2, E 0, so the weights add up to 3/2, past 1. F and C sign, revealing their pairs: "+
			"1/2 and 1/2 meet the signing threshold, and two of the four pairs meet the next threshold of the event before.",
			f.log, f.places, false),
	}
	return v
}

func TestTheOwnersRotationVectorsHold(t *testing.T) {
	got := computeOwnersRotationVectors(t)
	made, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	made = append(made, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(ownersRotationVectorsPath, made, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("owners-rotation-vectors.json written; run again without IA_WRITE_CONTRACTS to check it")
	}
	onDisk, err := os.ReadFile(ownersRotationVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(made, onDisk) {
		t.Fatal("owners-rotation-vectors.json is not what the code makes; if the format changed on purpose, run with IA_WRITE_CONTRACTS=1 and review the diff")
	}

	// Each is judged by this core's validator as it says, and by keripy.
	var cases []aJudgedCase
	for _, c := range got.Cases {
		var messages [][]byte
		for _, m := range c.Messages {
			messages = append(messages, []byte(m))
		}
		_, err := keri.ValidateSignedKEL(messages)
		switch {
		case c.Refused && err == nil:
			t.Errorf("%s: accepted, and nobody can make it", c.Label)
		case !c.Refused && err != nil:
			t.Errorf("%s: refused: %v", c.Label, err)
		case c.Refused:
			if _, err := keri.ValidateSignedKEL(messages[:len(messages)-1]); err != nil {
				t.Errorf("%s: refused before its last event: %v", c.Label, err)
			}
		}
		last, _ := splitEvent(t, messages[len(messages)-1])
		cases = append(cases, aJudgedCase{keripyCase: keripyCase{Label: "owners-rotation/" + c.Label, Why: c.Why,
			Event: b64s(last), Stream: b64s(joined(messages))}, Refused: c.Refused})
	}
	keripyAlsoJudges(t, "owners-rotation", cases)
}

// splitEvent is a message's event bytes, read by the size its version
// string gives, and what is attached after them.
func splitEvent(t *testing.T, message []byte) ([]byte, []byte) {
	t.Helper()
	const prefix = `{"v":"KERI10JSON`
	if !bytes.HasPrefix(message, []byte(prefix)) || len(message) < len(prefix)+6 {
		t.Fatalf("a message does not begin with a version 1 JSON event")
	}
	size, err := strconv.ParseUint(string(message[len(prefix):len(prefix)+6]), 16, 32)
	if err != nil || int(size) > len(message) {
		t.Fatalf("a message's event size cannot be read")
	}
	return message[:size], message[size:]
}

// An implementation written from contracts/owned/owners-rotation.md, in
// another language, agrees with the vector file.
func TestAnIndependentImplementationAgreesWithTheOwnersRotationVectors(t *testing.T) {
	contractcheck.IndependentlyWith(t, "../contracts/check_owners_rotation_vectors.py", ownersRotationVectorsPath, "blake3")
}

// A key listed twice in one event is refused by keri-go, which builds and
// verifies none (noRepeatedKeysOrDigests), and accepted by keripy 1.3.6. The
// change of an-owner-brought-in, with F's revealed key written again at place
// 2 in C's place, signed by the machine and by F: keri-go's validator refuses
// it, and keripy ends the log at it. So an owner's device refusing a repeated
// key (rule 6) is what keeps one out where a reader runs keripy.
func TestAKeyListedTwiceIsRefusedByKeriGoAndAcceptedByKeripy(t *testing.T) {
	v := ownersRotationVectors{Seeds: map[string]string{}, Owners: map[string]string{"F": deviceA, "C": deviceC},
		PostQuantum: map[string]string{}}
	_, machine := v.key("machine")
	F := func(g int) anOwnersPlace { return v.owner(t, "F", g, false) }
	C := func(g int) anOwnersPlace { return v.owner(t, "C", g, false) }
	b := &ownersRotationBuilder{t: t, v: &v}
	b.incept(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(0)}, Threshold: 1})
	b.rotateWithAKeyTwice(theOwnersKeyState{MachineKey: machine, Owners: []anOwnersPlace{F(1), C(0)}, Threshold: 1},
		1, 2, currentOnly("machine", 0), revealing("F/1", 1, 0))
	c := b.asCase("a-key-listed-twice", "", b.log, b.places, false)
	var messages [][]byte
	for _, m := range c.Messages {
		messages = append(messages, []byte(m))
	}
	if _, err := keri.ValidateSignedKEL(messages[:1]); err != nil {
		t.Fatalf("the founding is refused: %v", err)
	}
	if _, err := keri.ValidateSignedKEL(messages); err == nil {
		t.Fatal("keri-go accepts a rotation that lists one key twice")
	}
	last, _ := splitEvent(t, messages[len(messages)-1])
	keripyAlsoJudges(t, keriGoAloneRefuses, []aJudgedCase{{keripyCase: keripyCase{Label: "keri-go-alone-refuses/a-key-listed-twice",
		Why: "keripy 1.3.6 does not refuse a key listed twice in one event", Event: b64s(last),
		Stream: b64s(joined(messages))}}})
}
