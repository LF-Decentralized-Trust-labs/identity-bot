package oidc

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/login"
)

func assertionWithLevel() *login.Assertion {
	return &login.Assertion{
		I:        "EHOLDER",
		Audience: "https://rp.example",
		Nonce:    "n1",
		Dt:       "2026-07-26T00:00:00Z",
		Sig:      "0Bxxx",
		CustomData: map[string]interface{}{
			"score_attestation": map[string]interface{}{
				"band":   "green",
				"score":  float64(75),
				"issuer": "example-level-provider",
				"method": "document_check",
			},
		},
	}
}

// No identity level service provider is connected, so no token says a level, whatever the assertion it wraps carries, and discovery offers none.
func TestNoTokenSaysALevel(t *testing.T) {
	a := assertionWithLevel()
	idToken, err := BuildIDToken("https://agent.example", a, make([]byte, 32), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	said := map[string]string{"the ID token": string(payload)}
	for _, format := range []string{VPFormatACDC, VPFormatSDJWT} {
		vp, err := BuildVPToken(format, a, nil)
		if err != nil {
			t.Fatal(err)
		}
		text, isText := vp.Token.(string)
		if isText {
			body, err := base64.RawURLEncoding.DecodeString(strings.Split(strings.Split(text, "~")[0], ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			text = string(body)
		} else {
			b, err := json.Marshal(vp.Token)
			if err != nil {
				t.Fatal(err)
			}
			text = string(b)
		}
		said["the "+format+" token"] = text
	}
	doc, err := json.Marshal(BuildDiscovery("https://agent.example"))
	if err != nil {
		t.Fatal(err)
	}
	said["discovery"] = string(doc)
	for what, text := range said {
		if !strings.HasPrefix(text, "{") || strings.Contains(text, "identity_level") {
			t.Errorf("%s: %s", what, text)
		}
	}
}

// A relying party that asks for the level, by its claims, by scope or by the
// parameter, is served without one. The claims are never answered as
// disclosures, which would put the word "granted" where a level is looked for.
func TestALevelAskedForIsNeitherGrantedNorAsked(t *testing.T) {
	ask := url.Values{"client_id": {"EClient"}, "redirect_uri": {"https://rp.example/cb"}, "nonce": {"n"}}
	with := func(key, value string) url.Values {
		q := maps.Clone(ask)
		q[key] = []string{value}
		return q
	}
	requests := []url.Values{with("request_score", "true"), with("scope", "openid profile email identity_level")}
	for _, claim := range []string{ClaimIdentityLevel, ClaimIdentityLevelScore, ClaimIdentityLevelIssuer} {
		for _, how := range []string{`null`, `{"essential":true}`} {
			requests = append(requests, with("claims", `{"id_token":{"`+claim+`":`+how+`,"email":null}}`))
		}
	}
	for _, q := range requests {
		auth, err := ParseAuthRequest(httptest.NewRequest("GET", "/oidc/authorize?"+q.Encode(), nil))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(auth.RequestedDisclosures, []string{"display_name", "email"}) {
			t.Errorf("%v: the disclosures are %q", q, auth.RequestedDisclosures)
		}
		if asked := auth.ToChallengeBundle("o", "a", "c", "s").RequestedScore; asked != nil {
			t.Errorf("%v: the person is asked for a score: %+v", q, asked)
		}
	}
}
