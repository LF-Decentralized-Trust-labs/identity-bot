package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"

	keri "github.com/grapeid/keri-go"
)

// An owner's phone commits to a post-quantum key beside each classical key it
// will rotate into (ADR-061 section 6), and the ownership change that carries
// those commitments is applied.

// aRealPhone is a phone's Identity Agent that agreed to own an organisation: what
// it sent, and the keys it holds for the organisation.
type aRealPhone struct {
	s    *CoreServer
	body map[string]string
	// owner is the owner identity the phone agreed as, which its owner keys
	// are made for (ADR-030 Amendment 5).
	owner string
	root  []byte
	token string
}

func aRealPhoneAccepting(t *testing.T) *aRealPhone {
	t.Helper()
	got := map[string]string{}
	org := captureRedeem(t, &got)
	t.Cleanup(org.Close)
	s := adoptingOwner(t) // can mint the identity it would own a machine with
	if err := s.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	if err := signOrgRedeemFor(t, s, org.URL); err != nil {
		t.Fatalf("the phone could not accept: %v", err)
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return &aRealPhone{s: s, body: got, owner: got["pairwise_aid"], root: root, token: "tok"}
}

// key is the phone's owner key of [gen] for the organisation.
func (p *aRealPhone) key(t *testing.T, gen int) aSigner {
	t.Helper()
	k, err := ownerKeyAt(p.root, p.owner, uint32(gen))
	if err != nil {
		t.Fatal(err)
	}
	return aSigner{k.Seed()}
}

// What the phone sends: a post-quantum digest for the key it rotates into,
// a digest of the key the documented path gives, not the classical digest
// again. An ownership change is one rotation, so nothing for the key after.
func TestAnOwnersPhoneSendsAPostQuantumDigestBesideEachClassicalOne(t *testing.T) {
	p := aRealPhoneAccepting(t)
	if p.body["owner_after_next_post_quantum_digest"] != "" {
		t.Error("a post-quantum digest for the key after the next was sent, and no ownership change uses one")
	}
	for _, c := range []struct {
		gen  int
		sent string
		name string
	}{{1, p.body["owner_next_post_quantum_digest"], "next"}} {
		if !isABlake3Digest(c.sent) {
			t.Fatalf("the %s post-quantum digest sent is %q, not a digest", c.name, c.sent)
		}
		// Recomputed here through the key derivation contract's own package
		// (held to its published vectors), not through the code under test.
		pq, err := keyderivation.DerivePostQuantumKey(p.root, keyderivation.OrganisationOwner, 0, []byte(p.owner), uint32(c.gen))
		if err != nil {
			t.Fatal(err)
		}
		if pq.Digest != c.sent {
			t.Errorf("the %s post-quantum digest is not the one of the owner key of generation %d", c.name, c.gen)
		}
		if classical := digestOfSeed(t, p.key(t, c.gen).seed); classical == c.sent {
			t.Errorf("the %s post-quantum digest is the classical one again", c.name)
		}
	}
	// The classical digest this phone will insist on is that of the key it sent.
	if want := digestOfSeed(t, p.key(t, 1).seed); verkeyOf(p.key(t, 1).seed) != p.body["owner_next_key"] || want == "" {
		t.Error("the classical next key sent is not the owner key of generation 1")
	}
	if verkeyOf(p.key(t, 0).seed) != p.body["owner_key"] || p.body["owner_key"] == p.body["public_key"] {
		t.Error("the owner key sent is not the owner key of generation 0, or is the identifier's own key")
	}
}

// A secret is never behind two keys: the owner keys of each generation, their
// post-quantum partners, the identifier's own keys and the identity's own
// post-quantum keys are all different keys.
func TestAPhonesOwnerKeysAreNotAnyOtherKey(t *testing.T) {
	p := aRealPhoneAccepting(t)
	seen := map[string]string{}
	add := func(name, key string) {
		t.Helper()
		if other, dup := seen[key]; dup {
			t.Errorf("%s and %s are the same key", name, other)
		}
		seen[key] = name
	}
	add("the owner identity's own key", p.body["public_key"])
	for g := 0; g <= 3; g++ {
		add(fmt.Sprintf("owner key %d", g), verkeyOf(p.key(t, g).seed))
		c, err := ownerCommitmentAt(p.root, p.owner, uint32(g))
		if err != nil {
			t.Fatal(err)
		}
		add(fmt.Sprintf("owner post-quantum %d", g), c.PostQuantum)
		sd, err := backup.DerivePairwiseSeed(p.root, backup.PostQuantumBranch, g)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := iacrypto.PostQuantumNextKeyFromSeed(sd)
		if err != nil {
			t.Fatal(err)
		}
		add(fmt.Sprintf("identity post-quantum %d", g), pq.Digest)
	}
}

// What the organisation refuses of what an owner's device sent.
func TestTheOrganisationRefusesAPostQuantumDigestThatIsNotOne(t *testing.T) {
	good := aRealPhoneAccepting(t).body
	next := good["owner_next_key"]
	classical, _ := keri.NextDigest(next)
	ok := func(more CeremonyExtras) string { return checkTheDigestsSent(next, more) }
	full := CeremonyExtras{NextPostQuantumDigest: good["owner_next_post_quantum_digest"]}
	if why := ok(full); why != "" {
		t.Fatalf("what a real phone sent was refused: %s", why)
	}
	for name, more := range map[string]CeremonyExtras{
		"no post-quantum commitment":       {},
		"text that is not a digest":        {NextPostQuantumDigest: "not-a-digest"},
		"the classical digest again":       {NextPostQuantumDigest: classical},
		"a digest with a character no one": {NextPostQuantumDigest: "E" + strings.Repeat("!", 43)},
	} {
		if ok(more) == "" {
			t.Errorf("%s was taken", name)
		}
	}
	// The same through the route: a refused acceptance records nothing and the
	// person who sent it can send it again.
	o := aFoundedOrganisation(t)
	_, c, body := o.start(t, `{"invite":["A"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	if _, _, err := o.m.recordAcceptance(tokenOf(t, c, "A"), deviceA, good["owner_key"], next, CeremonyExtras{NextPostQuantumDigest: "junk"}); err == nil {
		t.Fatal("a junk digest was recorded")
	}
	if o.ceremony(t).Invited[1].Accepted() {
		t.Fatal("the refused acceptance was recorded anyway")
	}
}

// A next key that cannot be committed to is refused when the owner accepts,
// while they are there to be told, not when the rotation is made later: a
// non-transferable key, a post-quantum key in the classical key's place, and
// text that is no key. Nothing is recorded, so they can accept again.
func TestANextKeyThatCannotBeCommittedToIsRefusedAtAcceptance(t *testing.T) {
	good := aRealPhoneAccepting(t).body
	raw, err := base64.RawURLEncoding.DecodeString(good["owner_next_key"][1:])
	if err != nil {
		t.Fatal(err)
	}
	nonTransferable := "B" + base64.RawURLEncoding.EncodeToString(raw)
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	o := aFoundedOrganisation(t)
	_, c, body := o.start(t, `{"invite":["A"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	more := CeremonyExtras{NextPostQuantumDigest: good["owner_next_post_quantum_digest"]}
	for name, next := range map[string]string{
		"a non-transferable key": nonTransferable,
		"a post-quantum key":     pq.Verkey,
		"text that is no key":    "DADA-NEXT",
		"no key":                 "",
	} {
		if _, _, err := o.m.recordAcceptance(tokenOf(t, c, "A"), deviceA, good["owner_key"], next, more); err == nil {
			t.Errorf("%s was accepted as a next key", name)
		}
	}
	if o.ceremony(t).Invited[1].Accepted() {
		t.Fatal("a refused acceptance was recorded")
	}
}

// A phone signs only a rotation that commits it to the keys it derived: its
// classical next key AND its post-quantum partner, at its own place. Each of
// these is an organisation wanting the owner's signature on something else.
func TestAPhoneWillNotSignARotationThatDropsItsCommitments(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 87, 20)
	r := o.theFoundersDevice(t, "tok")
	honest := o.bringingIn(t, c)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	mine, theirs := honest.next[:2], honest.next[2:]
	other, _ := keri.NextDigest(verkeyOf(signerSeeds(1, 70)[0].seed))
	wrongGeneration := o.founderPair(t, 1)

	for name, pair := range map[string][]string{
		"the post-quantum commitment replaced by another": {mine[0], p2(t)},
		"the classical commitment replaced by another":    {other, mine[1]},
		"the two the wrong way round":                     {mine[1], mine[0]},
		"commitments for the key it reveals":              wrongGeneration,
	} {
		change := honest
		change.next = append(append([]string{}, pair...), theirs...)
		raw := o.aRotation(t, change)
		if a := askTheDeviceToAdd(t, r, "tok", raw, 1, cs); a.code != http.StatusConflict || len(a.sig) != 0 {
			t.Errorf("%s: answered %d (%s), want a refusal and no signature", name, a.code, a.body)
		}
	}
	// Its commitments at the other owner's place, and the other's at its own.
	swapped := honest
	swapped.next = append(append([]string{}, theirs...), mine...)
	if a := askTheDeviceToAdd(t, r, "tok", o.aRotation(t, swapped), 1, cs); a.code != http.StatusConflict {
		t.Errorf("its commitments at another owner's place: answered %d (%s)", a.code, a.body)
	}
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	raw := o.aRotation(t, honest)
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, cs); !a.signedWith(founder1, raw) {
		t.Fatalf("a rotation that commits as it should was not signed: %d %s", a.code, a.body)
	}
}

// p2 is a well-formed post-quantum digest that belongs to nobody here.
func p2(t *testing.T) string {
	t.Helper()
	pq, err := iacrypto.PostQuantumNextKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return pq.Digest
}
