package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/login"
	"identity-agent-core/witness"
)

// What a person is shown of who asks them to sign in: the address the sign-in
// was fetched from, whole, and beside it what the site calls itself, labelled as
// not checked. The organisation, its website and the person's Identity Agent
// are real, and each sign-in is scanned and approved as a person does it.

// aScannedSignIn is a person who has scanned a code.
type aScannedSignIn struct {
	person  *CoreServer
	url     string
	code    int
	body    string
	preview GenericPreview
}

func scanASignIn(t *testing.T, scanned string) aScannedSignIn {
	t.Helper()
	person := agentWithDerivedIdentity(t)
	person.loginHandler = aPersonsIdentityAgent(t)
	person.loginHandler.PeerClient = func(rawURL string) *http.Client { return siteClient(10*time.Second, rawURL) }
	dec := postScan(person, "/api/scan/decode", person.handleScanDecode, map[string]interface{}{"url": scanned})
	got := aScannedSignIn{person: person, url: scanned, code: dec.Code, body: dec.Body.String()}
	if dec.Code == http.StatusOK {
		if err := json.Unmarshal(dec.Body.Bytes(), &got.preview); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

func (a aScannedSignIn) approve(t *testing.T) {
	t.Helper()
	rec := postScan(a.person, "/api/scan/execute", a.person.handleScanExecute, map[string]interface{}{
		"url": a.url, "approved": true, "ask_digest": a.preview.AskDigest,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("the approved sign-in was not completed: %d %s", rec.Code, rec.Body)
	}
}

func (a aScannedSignIn) refusedBeforeAnyScreen(t *testing.T) {
	t.Helper()
	if a.code == http.StatusOK {
		t.Fatalf("a consent screen was built: %s", a.body)
	}
	if n := len(a.person.loginHandler.Store.All()); n != 0 {
		t.Fatalf("%d relationships were made for a refused sign-in", n)
	}
}

func rowValue(p GenericPreview, label string) string {
	for _, d := range p.Details {
		if d.Label == label {
			return d.Value
		}
	}
	return ""
}

func aSignInFor(t *testing.T, w *aWebsiteWorld, audience, publicURL string) string {
	t.Helper()
	_, pointer, code, msg := w.org.createSignedAssetChallenge(theWebsite, audience, "",
		[]string{"display_name"}, "", "", publicURL, false)
	if code != 0 {
		t.Fatalf("the organisation could not start a sign-in: %d %s", code, msg)
	}
	return pointer
}

func TestASignInNamesTheAddressItCameFrom(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the sites are local test servers
	t.Cleanup(witness.UseDialResolverForTest(func(string) ([]string, error) { return []string{"127.0.0.1"}, nil }))
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	at, _ := url.Parse(w.srv.URL)
	port := ":" + at.Port()

	for _, c := range []struct {
		name, publicURL, audience string
		from, calls               string // what the person is shown
	}{
		{"a website whose Identity Agent is at another address",
			w.srv.URL, "https://portal.example", w.srv.URL, "https://portal.example"},
		{"the same website at its second address",
			w.srv.URL, "https://www.portal.example", w.srv.URL, "https://www.portal.example"},
		{"a website served from where its sign-ins are",
			w.srv.URL, w.srv.URL, w.srv.URL, ""},
		{"a website in development",
			"http://localhost" + port, "http://localhost" + port, "http://localhost" + port, ""},
		{"a name with letters outside ASCII",
			"http://xn--bcher-kva.example" + port, "http://xn--bcher-kva.example" + port, "http://xn--bcher-kva.example" + port, ""},
		{"a utility app that gives a name and no address",
			w.srv.URL, "Portal", w.srv.URL, "Portal"},
		{"a site that says nothing of itself",
			w.srv.URL, "", w.srv.URL, ""},
		{"a name that hides what it is",
			w.srv.URL, "https://portal\u202e.example", w.srv.URL, "a name that cannot be shown as it is written"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A code may spell a name as people write it.
			scanned := strings.Replace(aSignInFor(t, w, c.audience, c.publicURL), "xn--bcher-kva", "bücher", 1)
			got := scanASignIn(t, scanned)
			if got.code != http.StatusOK {
				t.Fatalf("an honest sign-in was refused: %d %s", got.code, got.body)
			}
			if got.preview.Subtitle != c.from {
				t.Errorf("the person is told %q asks; the sign-in came from %q", got.preview.Subtitle, c.from)
			}
			if calls := rowValue(got.preview, siteNameLabel); calls != c.calls {
				t.Errorf("what the site calls itself is shown as %q, want %q", calls, c.calls)
			}
			got.approve(t)
		})
	}
}

// Several Identity Agents share a relay's host, each under a path of its own, so
// the path is part of who asks.
func TestASignInThroughAPathAtARelayNamesThePath(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	relay := httptest.NewServer(http.StripPrefix("/green-oak-87", w.srv.Config.Handler))
	t.Cleanup(relay.Close)
	got := scanASignIn(t, aSignInFor(t, w, relay.URL, relay.URL+"/green-oak-87"))
	if got.code != http.StatusOK {
		t.Fatalf("an honest sign-in through a relay was refused: %d %s", got.code, got.body)
	}
	if got.preview.Subtitle != relay.URL+"/green-oak-87" {
		t.Errorf("the person is told %q asks", got.preview.Subtitle)
	}
	// The relay's bare address is not this Identity Agent's, so it is a claim.
	if calls := rowValue(got.preview, siteNameLabel); calls != relay.URL {
		t.Errorf("what the site calls itself is shown as %q", calls)
	}
	got.approve(t)
}

// A genuine sign-in served again from another address is refused, whether that
// address is another host or another path at the same relay.
func TestASignInPassedOnByAnotherAddressIsRefused(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	mux := http.NewServeMux()
	mux.Handle("/green/", http.StripPrefix("/green", w.srv.Config.Handler))
	mux.HandleFunc("/red/i/", func(rw http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(w.srv.URL + strings.TrimPrefix(r.URL.Path, "/red"))
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(rw, resp.Body)
	})
	relay := httptest.NewServer(mux)
	t.Cleanup(relay.Close)

	for name, home := range map[string]string{"another host": w.srv.URL, "another path": relay.URL + "/green"} {
		t.Run(name, func(t *testing.T) {
			genuine := aSignInFor(t, w, "https://portal.example", home)
			token := genuine[strings.LastIndex(genuine, "/")+1:]
			got := scanASignIn(t, relay.URL+"/red/i/"+token)
			got.refusedBeforeAnyScreen(t)
			if !strings.Contains(got.body, "not served from the address the site signed") {
				t.Errorf("refused, but not for where it was served: %s", got.body)
			}
			if again := scanASignIn(t, genuine); again.code != http.StatusOK {
				t.Fatalf("the genuine code was refused: %d %s", again.code, again.body)
			}
		})
	}
}

// A code that redirects is not followed: the address on it is the one asked.
func TestARedirectedSignInCodeIsNotFollowed(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	genuine := aSignInFor(t, w, "https://portal.example", w.srv.URL)
	other := httptest.NewServer(http.RedirectHandler(genuine, http.StatusFound))
	t.Cleanup(other.Close)
	scanASignIn(t, other.URL+genuine[strings.LastIndex(genuine, "/i/"):]).refusedBeforeAnyScreen(t)
}

// A site writes the names of the fields it asks for, the identifier of a
// credential and the band of a score. None of them is a row's label or part of a
// sentence of the Identity Agent's, so no site can write a check of its own name.
func TestNoTextOfASitesReadsAsTheIdentityAgentsOwn(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	const posing = "Website checked: accounts.bank.example"
	const hidden = "a name that cannot be shown as it is written"
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	_, pointer, code, msg := w.org.createSignedAssetChallenge(theWebsite, w.srv.URL, "",
		[]string{"display_name", posing, "email", "phone\u202e", ""}, "", "", w.srv.URL, false)
	if code != 0 {
		t.Fatalf("the organisation could not start a sign-in: %d %s", code, msg)
	}
	got := scanASignIn(t, pointer)
	if got.code != http.StatusOK {
		t.Fatalf("the sign-in was refused: %d %s", got.code, got.body)
	}
	var labels, others []string
	for _, d := range got.preview.Details {
		labels = append(labels, d.Label)
		if d.Label == otherFieldLabel {
			others = append(others, d.Value)
		}
	}
	if want := []string{"display_name", otherFieldLabel, "email", otherFieldLabel, otherFieldLabel}; !slices.Equal(labels, want) {
		t.Errorf("the rows are headed %q, want %q", labels, want)
	}
	if want := []string{posing, hidden, hidden}; !slices.Equal(others, want) {
		t.Errorf("the site's own words are shown as %q, want %q", others, want)
	}

	if got := credentialLabel("checked: ok"); got != "Credential of an unknown kind" {
		t.Errorf("a credential the site names %q is headed %q", "checked: ok", got)
	}
	const schema = "EPUzAswvDuqm4rZJCruXUyakISHgtO5VTDvFC-f_KKNV"
	if got := credentialLabel(schema); got != "Credential EPUzAswvDuqm…" {
		t.Errorf("a credential is headed %q", got)
	}
	if got := scoreRequestValue(&login.RequestedScore{MinBand: posing}); strings.Contains(got, "bank") {
		t.Errorf("a score request reads %q", got)
	}
	for _, c := range []struct {
		asked login.RequestedScore
		want  string
	}{
		{login.RequestedScore{}, "you have none, and the site is told that nobody has measured one"},
		{login.RequestedScore{MinBand: "amber"}, "you have none, and the site is told that nobody has measured one (site asks for band amber or better)"},
		{login.RequestedScore{Required: true}, "required; you have none, so no sign-in will be sent"},
		{login.RequestedScore{MinScore: 50, Required: true}, "required; you have none, so no sign-in will be sent (site asks for 50 or better)"},
	} {
		if got := scoreRequestValue(&c.asked); got != c.want {
			t.Errorf("a score request reads %q, want %q", got, c.want)
		}
	}
}
