package login

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTheAddressASignInCameFromHasOneSpelling(t *testing.T) {
	for in, want := range map[string]string{
		"https://shop.example":                  "https://shop.example",
		"https://SHOP.example/":                 "https://shop.example",
		"https://shop.example:443":              "https://shop.example",
		"http://shop.example:80":                "http://shop.example",
		"http://shop.example:443":               "http://shop.example:443",
		"https://shop.example:8443":             "https://shop.example:8443",
		"http://localhost:5000":                 "http://localhost:5000",
		"http://127.0.0.1:5050":                 "http://127.0.0.1:5050",
		"http://[::1]:5050":                     "http://[::1]:5050",
		"https://[2001:DB8::1]":                 "https://[2001:db8::1]",
		"https://relay.example/green-oak-87":    "https://relay.example/green-oak-87",
		"https://relay.example/Green/":          "https://relay.example/Green",
		"https://my_box.relay.example":          "https://my_box.relay.example",
		"https://bücher.example":                "https://xn--bcher-kva.example",
		"https://xn--bcher-kva.example":         "https://xn--bcher-kva.example",
		"https://аccounts.example":              "https://xn--ccounts-1fg.example", // a Cyrillic letter
		"https://shop.example/a%20b":            "https://shop.example/a%20b",
		"https://shop.example/bücher":           "https://shop.example/b%C3%BCcher",
		"":                                      "",
		"Portal":                                "",
		"ftp://shop.example":                    "",
		"https://":                              "",
		"https://bank.example@other.example":    "",
		"https://shop.example/?a=b":             "",
		"https://shop.example/#a":               "",
		"https://bank.example,other":            "",
		"https://relay.example/a/../b":          "",
		"https://relay.example/a/%2E%2e/b":      "",
		"https://relay.example/a%2fb":           "",
		"https://relay.example/a%5C..%5Cb":      "",
		"https://BÜCHER.example":                "https://xn--bcher-kva.example",
		"https://ｂücher.example":                "https://xn--bcher-kva.example",
		"https://bank.example。other.test":       "https://bank.example.other.test", // another full stop
		"https://shop.example\u202e.other.test": "",                                // a hidden character
	} {
		got, err := AskedFrom(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("AskedFrom(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// The name a person is shown is the one the request connects to, however the
// code spells it.
func TestTheNameShownIsTheNameConnectedTo(t *testing.T) {
	for _, base := range []string{
		"http://shop.example",
		"http://SHOP.example:8080",
		"http://bücher.example",
		"http://BÜCHER.example",
		"http://ｂücher.example",
		"http://bank.example。other.test",
		"http://аccounts.example", // a Cyrillic letter
		"http://straße.example",
		"http://１２７.0.0.1",
	} {
		shown, err := AskedFrom(base)
		if err != nil {
			t.Errorf("%s has no address to show: %v", base, err)
			continue
		}
		var asked string
		client := &http.Client{Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				asked = addr
				return nil, errors.New("not connected in a test")
			}}}
		_, _ = client.Get(base + "/i/tok")
		if got, err := AskedFrom("http://" + asked); err != nil || got != shown {
			t.Errorf("%s is shown as %q and connects to %q", base, shown, asked)
		}
	}
}

func TestASignInIsAnsweredOnlyWhereItWasServed(t *testing.T) {
	for _, c := range []struct {
		name, from, callback string
		ok                   bool
	}{
		{"an Identity Agent", "https://ia.example", "https://ia.example/api/login/callback", true},
		{"behind a path at a relay", "https://relay.example/green", "https://relay.example/green/api/login/callback", true},
		{"a website that answers for itself", "http://localhost:5000", "http://localhost:5000/auth/ia/callback", true},
		{"a callback with a query", "https://ia.example", "https://ia.example/cb?x=1", true},
		{"the scheme's own port written out", "https://ia.example:443", "https://ia.example/cb", true},
		{"a name with letters outside ASCII", "https://bücher.example", "https://xn--bcher-kva.example/cb", true},
		{"another host", "https://other.example", "https://ia.example/api/login/callback", false},
		{"a host that begins the same", "https://ia.example", "https://ia.example.other.test/cb", false},
		{"another port", "https://ia.example:8443", "https://ia.example/cb", false},
		{"another scheme", "http://ia.example", "https://ia.example/cb", false},
		{"another path at the same relay", "https://relay.example/red", "https://relay.example/green/cb", false},
		{"a path that begins the same", "https://relay.example/green", "https://relay.example/green-oak/cb", false},
		{"a path that climbs out", "https://relay.example/red", "https://relay.example/red/../green/cb", false},
		{"no callback", "https://ia.example", "", false},
	} {
		got, err := whereItCameFrom(c.from, &ChallengeBundle{CallbackURL: c.callback})
		if (err == nil) != c.ok || (got != "") != c.ok {
			t.Errorf("%s: served from %s, answered at %q: %q, %v", c.name, c.from, c.callback, got, err)
		}
	}
}

func TestOnlyANameThatIsNotTheAddressIsShownAsUnchecked(t *testing.T) {
	for _, c := range []struct{ from, audience, want string }{
		{"https://shop.example", "https://shop.example", ""},
		{"https://shop.example", "https://Shop.example:443/", ""},
		{"https://shop.example", "", ""},
		{"https://ia.example", "https://shop.example", "https://shop.example"},
		{"https://ia.example", "Portal", "Portal"},
		{"https://relay.example/red", "https://relay.example", "https://relay.example"},
	} {
		if got := SiteNameUnchecked(c.from, c.audience); got != c.want {
			t.Errorf("SiteNameUnchecked(%q, %q) = %q, want %q", c.from, c.audience, got, c.want)
		}
	}
}

// A website whose own server signs and answers its sign-ins, as
// packages/login-verify does: the code points at the website, which is also the
// audience, so the address is all there is to say.
func TestAWebsiteThatAnswersForItselfIsNamedByItsAddress(t *testing.T) {
	siteAID, siteSeed, siteLog := aRealIdentity(t)
	kl, err := DecodeKeyLog(siteLog)
	if err != nil {
		t.Fatal(err)
	}
	published := make(chan struct{}, 1)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/ia/site/_dev/register" {
			published <- struct{}{}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/auth/ia/site/oobi/") {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"aid": siteAID, "raw_events_b64": kl.RawEventsB64, "cesr_signatures": kl.CesrSignatures})
			return
		}
		if r.URL.Path != "/i/tok" {
			http.NotFound(w, r)
			return
		}
		b := ChallengeBundle{V: "ASK1", T: 1, SiteAID: siteAID, SiteOOBI: srv.URL + "/auth/ia/site/oobi/" + siteAID,
			Audience: srv.URL, Nonce: "n", Dt: time.Now().UTC().Format(time.RFC3339),
			Expiry:               time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			RequestedDisclosures: []string{}, RequestedCredentials: []RequestedCredential{},
			CallbackURL: srv.URL + "/auth/ia/callback", SessionToken: "tok"}
		if err := SignChallengeForAsset(&b, siteSeed); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(b)
	}))
	t.Cleanup(srv.Close)
	h := aHandlerWithRoot(t, aTestRoot(22))
	pv, err := h.Preview(StartLoginRequest{SessionToken: "tok", RPSessionURL: srv.URL})
	if err != nil {
		t.Fatalf("an honest website's sign-in was refused: %v", err)
	}
	if pv.AskedFrom != srv.URL || SiteNameUnchecked(pv.AskedFrom, pv.Audience) != "" {
		t.Fatalf("the website at %s is named %q, and beside it %q", srv.URL, pv.AskedFrom, pv.Audience)
	}
	// The key is published beside the sign-in, so the test ends after that has.
	select {
	case <-published:
	case <-time.After(10 * time.Second):
		t.Fatal("the pairwise key was never published")
	}
}
