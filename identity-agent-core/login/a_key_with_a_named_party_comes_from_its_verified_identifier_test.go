package login

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/internal/keyevent"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave/seedwraptest"

	keri "github.com/grapeid/keri-go"
)

// aHandlerWithRoot is a person's sign-in engine with root as its root seed and
// a store of its own.
func aHandlerWithRoot(t *testing.T, root []byte) *Handler {
	t.Helper()
	store, err := NewRelationshipStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Store: store, dataDir: t.TempDir(), HTTPClient: &http.Client{Timeout: 5 * time.Second}}
	if err := seedwraptest.ThisMachinesOwnSeedIs(h.dataDir, root); err != nil {
		t.Fatal(err)
	}
	return h
}

func aTestRoot(b byte) []byte {
	root := make([]byte, 64)
	for i := range root {
		root[i] = b + byte(i)
	}
	return root
}

// The words alone find a relationship with a named party again, given the
// party's identifier: two devices that hold the same root and nothing else
// make the same identifier, and it is the one the key derivation contract's
// founding event gives, committing to a post-quantum key. Nothing is counted.
func TestARelationshipIsFoundAgainFromTheRootAndThePartyAlone(t *testing.T) {
	root := aTestRoot(3)
	party := partyForATest("a website")
	a, err := aHandlerWithRoot(t, root).getOrCreateRelationship(party, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := aHandlerWithRoot(t, root).getOrCreateRelationship(party, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.PairwiseAID != b.PairwiseAID || a.Scheme != 1 || a.Instance != 0 {
		t.Fatalf("two devices with one root made %s and %s (scheme %d, instance %d)", a.PairwiseAID, b.PairwiseAID, a.Scheme, a.Instance)
	}
	want, err := keyderivation.NamedPartyFounding(root, party.Identifier(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.PairwiseAID != want.Identifier {
		t.Fatalf("the identifier is %s, not the contract's %s", a.PairwiseAID, want.Identifier)
	}
	raw, _ := base64.StdEncoding.DecodeString(a.InceptionB64)
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.NextDigest) != 2 {
		t.Fatalf("the founding event commits to %d next keys, want the classical and the post-quantum", len(ev.NextDigest))
	}
	other, err := aHandlerWithRoot(t, root).getOrCreateRelationship(partyForATest("another website"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if other.PairwiseAID == a.PairwiseAID {
		t.Fatal("two parties were given one identifier")
	}
}

// Forgetting a party means the next relationship with it is a new person to
// it: the next instance. The record survives a restart, and a relationship
// that was made and never used is discarded without one.
func TestAForgottenPartySeesANewPersonAndTheRecordIsKept(t *testing.T) {
	h := aHandlerWithRoot(t, aTestRoot(5))
	party := partyForATest("a website")
	first, err := h.getOrCreateRelationship(party, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Store.Forget(party.Identifier()); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewRelationshipStore(dirOf(t, h))
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.NextInstance(party.Identifier()); got != 1 {
		t.Fatalf("after a restart the next instance is %d, want 1", got)
	}
	second, err := h.getOrCreateRelationship(party, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.PairwiseAID == first.PairwiseAID || second.Instance != 1 {
		t.Fatalf("a forgotten party was given the same identifier again (instance %d)", second.Instance)
	}

	// A discarded relationship leaves no record: made again, it is the same.
	other := partyForATest("another website")
	made, err := h.getOrCreateRelationship(other, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Store.Discard(other.Identifier()); err != nil {
		t.Fatal(err)
	}
	again, err := h.getOrCreateRelationship(other, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.PairwiseAID != made.PairwiseAID {
		t.Fatal("a relationship nobody used was given a new identifier when made again")
	}
}

func dirOf(t *testing.T, h *Handler) string {
	t.Helper()
	return filepath.Dir(h.Store.path)
}

// A relationship whose identifier an organisation's owner key is made from is
// not forgotten while that organisation lists the person as an owner.
func TestARelationshipThatHoldsAnOwnerKeyIsNotForgotten(t *testing.T) {
	h := aHandlerWithRoot(t, aTestRoot(7))
	party := partyForATest("an organisation")
	rel, err := h.getOrCreateRelationship(party, nil)
	if err != nil {
		t.Fatal(err)
	}
	rel.Owner = true
	if err := h.Store.Put(*rel); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.Forget(party.Identifier()); err == nil {
		t.Fatal("a relationship that holds an owner key was forgotten")
	}
	if _, ok := h.Store.Get(party.Identifier()); !ok {
		t.Fatal("the refused forgetting removed the relationship anyway")
	}
}

// A site delegated by an organisation is a party through its delegator: the
// person's key is made from the delegator's identifier, so every site one
// organisation delegates sees the same identifier. The delegator's approval
// is checked first, and a delegated site whose delegator cannot be checked is
// refused.
func TestADelegatedSitesKeyIsMadeFromItsDelegatorsIdentifier(t *testing.T) {
	site, delegator := aDelegatedSite(t, true)
	h := aHandlerWithRoot(t, aTestRoot(9))
	siteSrv, delSrv := site.serve(t), delegator.serve(t)
	party, err := h.VerifyParty(site.aid, siteSrv.URL+"/oobi/"+site.aid, delSrv.URL+"/oobi/"+delegator.aid)
	if err != nil {
		t.Fatal(err)
	}
	if party.Identifier() != delegator.aid {
		t.Fatalf("the key with a delegated site is made from %s, not its delegator %s", party.Identifier(), delegator.aid)
	}
	if _, err := h.VerifyParty(site.aid, siteSrv.URL+"/oobi/"+site.aid, ""); err == nil {
		t.Fatal("a delegated site was taken without its delegator being checked")
	}
	unapproved, del2 := aDelegatedSite(t, false)
	uSrv, d2Srv := unapproved.serve(t), del2.serve(t)
	if _, err := h.VerifyParty(unapproved.aid, uSrv.URL+"/oobi/"+unapproved.aid, d2Srv.URL+"/oobi/"+del2.aid); err == nil {
		t.Fatal("a site that only claims a delegator was taken as that delegator's")
	}
}

// A party whose key log does not establish it is not a party: nothing is made.
func TestAPartyWithNoKeyLogIsRefused(t *testing.T) {
	h := aHandlerWithRoot(t, aTestRoot(11))
	plain := anInception(t, newSigner(t), newSigner(t), nil)
	srv := plain.serve(t)
	if _, err := h.VerifyParty("E"+strings.Repeat("A", 43), srv.URL+"/oobi/x", ""); err == nil {
		t.Fatal("a party whose introduction serves another identity's log was taken")
	}
	if _, err := h.VerifyParty(plain.aid, "http://127.0.0.1:1/oobi/"+plain.aid, ""); err == nil {
		t.Fatal("a party whose key log could not be read was taken")
	}
	party, err := h.VerifyParty(plain.aid, srv.URL+"/oobi/"+plain.aid, "")
	if err != nil || party.Identifier() != plain.aid {
		t.Fatalf("a party whose own log establishes it was refused: %v", err)
	}
	if len(h.Store.All()) != 0 {
		t.Fatal("verifying a party made a relationship")
	}
	// The zero party, which nothing but a verification makes, makes nothing.
	if _, err := h.getOrCreateRelationship(VerifiedParty{}, nil); err == nil {
		t.Fatal("a relationship was made with no verified party")
	}
}

// A person's key with a named party signs one key event, its own founding
// event, and nothing else it signs reads as one: no KERI parser takes the
// sign-in's signed body or the score attestation for an event.
func TestNothingARelationshipKeySignsBesidesItsFoundingIsAKeyEvent(t *testing.T) {
	h := aHandlerWithRoot(t, aTestRoot(13))
	bundle := &ChallengeBundle{V: "ASK1", T: 1, SiteAID: "Esite", Audience: "https://a.example", Nonce: "n",
		RequestedDisclosures: []string{"display_name"}}
	rel, err := h.getOrCreateRelationship(partyForATest("a website"), bundle)
	if err != nil {
		t.Fatal(err)
	}
	founding, _ := base64.StdEncoding.DecodeString(rel.InceptionB64)
	if !keyevent.ReadsAsOne(founding) {
		t.Fatal("the founding event does not read as one, so this test cannot tell")
	}
	a, _, err := h.buildAssertionWithCredentials(rel, bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	score, _ := json.Marshal(ScoreAttestation{RelationshipAID: rel.PairwiseAID, Band: "green", Score: 75,
		ScoreAsOf: "2026-12-03T00:00:00Z", FreshnessWindowSeconds: 60})
	for name, b := range map[string][]byte{
		"the sign-in's signed body": []byte(canonicalAssertionBody(*a)),
		"the score attestation":     score,
	} {
		if keyevent.ReadsAsOne(b) {
			t.Errorf("%s reads as a key event", name)
		}
	}
}
