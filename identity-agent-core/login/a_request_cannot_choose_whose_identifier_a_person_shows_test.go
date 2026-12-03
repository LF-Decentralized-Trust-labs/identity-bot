package login

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"
)

// The identifier a person shows a site is fixed by the site's own key log,
// never by the request. These drive a whole sign-in through Preview: a site
// that names another organisation as its anchor is refused, and nothing is
// made for anybody.

// aSignerFrom is a key whose seed the test holds, so it can sign a challenge.
func aSignerFrom(t *testing.T, b byte) (aSigner, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{b}, 32)
	s, err := keri.NewSoftwareSigner(seed, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return aSigner{s: s, pub: p}, seed
}

// aSiteAsking serves the site's log and, at /i/{token}, a challenge the site
// signed that names anchorAID and anchorOOBI.
func aSiteAsking(t *testing.T, site signedLog, siteSeed []byte, anchorAID, anchorOOBI string) string {
	t.Helper()
	var srv *httptest.Server
	siteServed := site.serve(t)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/i/tok" {
			http.NotFound(w, r)
			return
		}
		b := ChallengeBundle{V: "ASK1", T: 1, SiteAID: site.aid, SiteOOBI: siteServed.URL + "/oobi/" + site.aid,
			Audience: "https://site.example", Nonce: "n", Dt: time.Now().UTC().Format(time.RFC3339),
			Expiry:               time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			RequestedDisclosures: []string{}, RequestedCredentials: []RequestedCredential{},
			CallbackURL: srv.URL + "/callback", SessionToken: "tok",
			RelationshipAnchorAID: anchorAID, RelationshipAnchorOOBI: anchorOOBI}
		if err := SignChallengeForAsset(&b, siteSeed); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// aSiteDelegatedByWith is a site delegated by delegator, which approved it,
// signed with a key whose seed is returned.
func aSiteDelegatedByWith(t *testing.T, delegator *signedLog, dk aSigner, b byte) (signedLog, []byte) {
	t.Helper()
	sk, seed := aSignerFrom(t, b)
	sn := newSigner(t)
	dip, err := keri.BuildDelegatedInception(keri.DelegationInput{
		Delegator: delegator.aid, Keys: []string{sk.pub}, NextDigests: []string{sn.digest(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	dipEv, _ := keri.ParseEvent(dip)
	prior, _ := keri.ParseEvent(delegator.raws[len(delegator.raws)-1])
	seal, _ := json.Marshal(struct {
		I string `json:"i"`
		S string `json:"s"`
		D string `json:"d"`
	}{dipEv.Identifier, "0", dipEv.SAID})
	ixn, err := keri.BuildInteraction(keri.InteractionInput{
		Prefix: delegator.aid, PriorSAID: prior.SAID, SN: len(delegator.raws), Data: []json.RawMessage{seal},
	})
	if err != nil {
		t.Fatal(err)
	}
	delegator.raws = append(delegator.raws, ixn)
	delegator.sigs = append(delegator.sigs, dk.sign(t, ixn))
	return signedLog{aid: dipEv.Identifier, raws: [][]byte{dip}, sigs: []string{sk.sign(t, dip)}}, seed
}

func TestARequestCannotChooseWhoseIdentifierAPersonShows(t *testing.T) {
	ak, bk := newSigner(t), newSigner(t)
	orgA := anInception(t, ak, newSigner(t), nil)
	orgB := anInception(t, bk, newSigner(t), nil)
	delegated, delegatedSeed := aSiteDelegatedByWith(t, &orgA, ak, 0x31)
	aSrv, bSrv := orgA.serve(t), orgB.serve(t)
	aOOBI, bOOBI := aSrv.URL+"/oobi/"+orgA.aid, bSrv.URL+"/oobi/"+orgB.aid

	plainKey, plainSeed := aSignerFrom(t, 0x32)
	plain := anInception(t, plainKey, newSigner(t), nil)

	for name, c := range map[string]struct {
		site            signedLog
		seed            []byte
		anchor, anchorO string
		refused         bool
	}{
		"a site of its own naming another organisation":                 {plain, plainSeed, orgB.aid, bOOBI, true},
		"a site delegated by one organisation naming another":           {delegated, delegatedSeed, orgB.aid, aOOBI, true},
		"a site delegated by one organisation naming another's address": {delegated, delegatedSeed, orgB.aid, bOOBI, true},
		"a site delegated by one organisation naming it":                {delegated, delegatedSeed, orgA.aid, aOOBI, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := aHandlerWithRoot(t, aTestRoot(21))
			rp := aSiteAsking(t, c.site, c.seed, c.anchor, c.anchorO)
			preview, err := h.Preview(StartLoginRequest{SessionToken: "tok", RPSessionURL: rp})
			if c.refused {
				if err == nil || !strings.Contains(err.Error(), "relationship anchor rejected") {
					t.Fatalf("the sign-in was not refused for its anchor: %v", err)
				}
				if n := len(h.Store.All()); n != 0 {
					t.Fatalf("%d relationships were made for a refused sign-in", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("an honest delegated sign-in was refused: %v", err)
			}
			if rel, ok := h.Store.Get(orgA.aid); !ok || preview.RelationshipAnchorAID != orgA.aid || rel.PairwiseAID != preview.PairwiseAID {
				t.Fatalf("the relationship is not the one with the delegator: %+v", preview)
			}
		})
	}
}
