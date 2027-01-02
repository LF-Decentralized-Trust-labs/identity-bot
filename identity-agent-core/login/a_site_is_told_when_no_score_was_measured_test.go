package login

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// approveASignInAskingFor approves a sign-in to a site that asks for a score,
// and returns what the site's callback was sent.
func approveASignInAskingFor(t *testing.T, score *RequestedScore) (posted []byte, err error) {
	t.Helper()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted, _ = io.ReadAll(r.Body)
	}))
	t.Cleanup(site.Close)
	h, rel := aRelationshipFor(t, site.URL+"/oobi/ESite")
	bundle := &ChallengeBundle{SiteAID: testSite, Audience: "https://site.example", Nonce: "n",
		Expiry:         time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		RequestedScore: score,
		CallbackURL:    site.URL + "/callback", SessionToken: "a-session"}
	_, err = h.completeLogin(&pendingLogin{Bundle: bundle, Relationship: rel})
	return posted, err
}

// aSignInThatAsksForAScore is the assertion such a site reads when it does not
// require the score.
func aSignInThatAsksForAScore(t *testing.T) Assertion {
	t.Helper()
	posted, err := approveASignInAskingFor(t, &RequestedScore{MinScore: 50})
	if err != nil {
		t.Fatal(err)
	}
	_, a, _, err := ReadSignInPost(posted)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A site that asks for a score is told, in fields it already reads, that none
// was measured: the lowest band, no number, and the reason.
func TestASiteThatAsksForAScoreIsToldNoneWasMeasured(t *testing.T) {
	said, _ := aSignInThatAsksForAScore(t).CustomData["score_attestation"].(map[string]interface{})
	if n, there := said["score"]; there {
		t.Errorf("the site was sent the number %v, which nobody measured", n)
	}
	if said["band"] != "red" || said["method"] != "not_measured" {
		t.Errorf("band %v, method %v; want red, not_measured", said["band"], said["method"])
	}
	if at, _ := said["score_as_of"].(string); at == "" {
		t.Error("the statement carries no time")
	}
}

// The site checks the assertion as it arrived, so what is signed has to be
// what a reader of the JSON writes back, the statement inside it included.
func TestASignInThatAsksForAScoreIsAccepted(t *testing.T) {
	a := aSignInThatAsksForAScore(t)
	if got := VerifyAssertion(a, "n", "https://site.example", testSite, 0); !got.Valid {
		t.Fatalf("the sign-in was refused: %s", got.Reason)
	}
	key, err := KeyFromKeyLog(a.I, a.PKEL)
	if err != nil {
		t.Fatal(err)
	}
	said := a.CustomData["score_attestation"].(map[string]interface{})
	sig, _ := said["sig"].(string)
	delete(said, "sig")
	body, _ := json.Marshal(said)
	if ok, err := verifyUTF8(string(body), sig, key); err != nil || !ok {
		t.Fatalf("the statement's own signature does not hold over what arrived: %v", err)
	}
}

// A site that requires an identity level is sent no answer while none is confirmed,
// and the person who approved is told why.
func TestASiteThatRequiresAScoreIsSentNoAnswer(t *testing.T) {
	for _, score := range []*RequestedScore{{MinScore: 50, Required: true}, {MinBand: "red", Required: true}, {Required: true}} {
		posted, err := approveASignInAskingFor(t, score)
		if posted != nil {
			t.Errorf("%+v: the site was sent %s", *score, posted)
		}
		if err == nil || !strings.Contains(err.Error(), "no sign-in was sent: this site requires an identity level") {
			t.Errorf("%+v: the person was told %v", *score, err)
		}
	}
}

// The same holds for an answer built outside this package, as the OIDC adapter does.
func TestNoAnswerIsBuiltForASiteThatRequiresAScore(t *testing.T) {
	h, rel := aRelationshipFor(t, "https://site.example/oobi/ESite")
	a, _, err := h.BuildAssertionWithCredentials(rel, &ChallengeBundle{RequestedScore: &RequestedScore{Required: true}}, nil)
	if a != nil || err == nil {
		t.Fatalf("an answer was signed: %+v, %v", a, err)
	}
}
