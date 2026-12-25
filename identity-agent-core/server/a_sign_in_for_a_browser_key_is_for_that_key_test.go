package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/login"
)

const aBrowserKey = "vuOv03KUq8o-Rp-QnU3J1Wqz6-gi2PhHdaCvNLP7bJk"
const anotherBrowserKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func aBrowserKeyChallenge(t *testing.T, w *aWebsiteWorld, key string) login.StartLoginRequest {
	t.Helper()
	token, _, code, msg := w.org.createSignedAssetChallenge(theWebsite, "https://portal.example", "", []string{"display_name"}, key, "", w.srv.URL, false)
	if code != 0 {
		t.Fatalf("no challenge for browser key %q: %d %s", key, code, msg)
	}
	return login.StartLoginRequest{SessionToken: token, RPSessionURL: w.srv.URL}
}

func theStatus(w *aWebsiteWorld, token string) interface{} {
	w.org.challengeMu.Lock()
	defer w.org.challengeMu.Unlock()
	return w.org.challengeStatus[token]["status"]
}

// The person's Identity Agent approves a challenge that names a browser key,
// repeats the thumbprint in its signed assertion, and the callback admits it.
func TestASignInForABrowserKeyIsAdmittedWhenTheAssertionRepeatsIt(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	h := aPersonsIdentityAgent(t)
	req := aBrowserKeyChallenge(t, w, aBrowserKey)
	if _, err := h.Approve(req); err != nil {
		t.Fatalf("an approved sign-in for a browser key was refused: %v", err)
	}
	if got := theStatus(w, req.SessionToken); got != "complete" {
		t.Fatalf("the session is %v, not complete", got)
	}
	if got := w.org.challenges[req.SessionToken].BrowserKey; got != aBrowserKey {
		t.Fatalf("the challenge names %q", got)
	}
	// The result says which browser key the verified assertion repeated.
	w.org.challengeMu.Lock()
	got := w.org.challengeStatus[req.SessionToken]["browser_key"]
	w.org.challengeMu.Unlock()
	if got != aBrowserKey {
		t.Fatalf("the result carries browser key %v", got)
	}
}

// An assertion approved for another key, or for none, is refused by the
// callback, and the session stays open with the refusal recorded.
func TestAnAssertionForAnotherBrowserKeyIsRefusedAtTheCallback(t *testing.T) {
	for name, wrong := range map[string]string{"another key": anotherBrowserKey, "no key": ""} {
		t.Run(name, func(t *testing.T) {
			w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
			h := aPersonsIdentityAgent(t)
			req := aBrowserKeyChallenge(t, w, aBrowserKey)
			bundle := w.org.challenges[req.SessionToken]

			// The person's agent signs a sign-in for the wrong key.
			forged := bundle
			forged.BrowserKey = wrong
			rel, err := h.GetOrCreateRelationship(login.PartyForATest(bundle.SiteAID), &bundle)
			if err != nil {
				t.Fatal(err)
			}
			a, err := h.BuildAssertion(rel, &forged, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(a)
			resp, err := http.Post(w.srv.URL+"/api/login/callback?session="+req.SessionToken, "application/json", bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("the callback answered %d, not 401", resp.StatusCode)
			}
			// The poster is told why; the person's page is given fixed wording.
			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), "browser key mismatch") {
				t.Fatalf("the poster was not told why: %s", body)
			}
			w.org.challengeMu.Lock()
			reason := w.org.challengeStatus[req.SessionToken]["last_refusal"]
			w.org.challengeMu.Unlock()
			if reason != refusalAnswerNotVerified || theStatus(w, req.SessionToken) != "pending" {
				t.Fatalf("session %v, reason %v", theStatus(w, req.SessionToken), reason)
			}
		})
	}
}

// A site does not sign a challenge naming something that is not a thumbprint.
func TestAChallengeNamingAMalformedBrowserKeyIsNotIssued(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	_, _, code, _ := w.org.createSignedAssetChallenge(theWebsite, "https://portal.example", "", nil, "not-a-thumbprint", "", w.srv.URL, false)
	if code != http.StatusBadRequest {
		t.Fatalf("code %d, want 400", code)
	}
}

// An add-on starts a sign-in for an asset's browser key and reads its result
// with the secret it was given, and with nothing else.
func TestAnAddOnStartsASignInForABrowserKeyAndReadsItsResultWithTheSecret(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	h := aPersonsIdentityAgent(t)
	in, err := w.org.startBrowserKeySignIn(theWebsite, "https://portal.example", aBrowserKey, w.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var c login.ChallengeBundle
	if err := json.Unmarshal([]byte(in.CanonicalBody), &c); err != nil || c.BrowserKey != aBrowserKey || in.Sig == "" || in.Collector == "" {
		t.Fatalf("the challenge handed over does not name the key, or is unsigned: %+v %v", in, err)
	}
	if in.Pointer != w.srv.URL+"/i/"+in.Session {
		t.Fatalf("the pointer is %q", in.Pointer)
	}
	if res, err := w.org.browserKeySignInResult(siteOf(w.org, in.Session), in.Session, in.Collector); err != nil || res.State != "pending" {
		t.Fatalf("before the person answers: %+v %v", res, err)
	} else if res.SiteAID != c.SiteAID || res.SiteAID == "" || res.FrontEnd != c.FrontEnd {
		// Whoever asks can tell which asset the sign-in was started for, and its kind.
		t.Fatalf("the result names asset %q and kind %q, want the challenge's %q and %q", res.SiteAID, res.FrontEnd, c.SiteAID, c.FrontEnd)
	}
	for _, wrong := range []string{"", "not-the-secret"} {
		if _, err := w.org.browserKeySignInResult(siteOf(w.org, in.Session), in.Session, wrong); err == nil {
			t.Fatalf("the result was given for the secret %q", wrong)
		}
	}
	if _, err := h.Approve(login.StartLoginRequest{SessionToken: in.Session, RPSessionURL: w.srv.URL}); err != nil {
		t.Fatal(err)
	}
	res, err := w.org.browserKeySignInResult(siteOf(w.org, in.Session), in.Session, in.Collector)
	if err != nil || res.State != "verified" || res.BrowserKey != aBrowserKey || res.Pairwise == "" {
		t.Fatalf("after the person approved: %+v %v", res, err)
	}
	// A sign-in that was not for a browser's key is not read this way, even with its secret.
	token, _, code, msg := w.org.createSignedAssetChallenge(theWebsite, "https://portal.example", "", nil, "", "", w.srv.URL, false)
	if code != 0 {
		t.Fatal(msg)
	}
	secret, _ := w.org.mintCollectorSecret(token)
	if _, err := w.org.browserKeySignInResult(siteOf(w.org, token), token, secret); err == nil {
		t.Fatal("a sign-in with no browser key was read as one")
	}
	// An unknown asset and a malformed key are refused as the core's route refuses them.
	var refused *SignInRefused
	if _, err := w.org.startBrowserKeySignIn("no-such-asset", "x", aBrowserKey, w.srv.URL); !errors.As(err, &refused) || refused.Code != http.StatusNotFound {
		t.Fatalf("an unknown asset: %v", err)
	}
	if _, err := w.org.startBrowserKeySignIn(theWebsite, "x", "bad", w.srv.URL); !errors.As(err, &refused) || refused.Code != http.StatusBadRequest {
		t.Fatalf("a malformed key: %v", err)
	}
}

// A person who was let in and is removed from the roster is no longer admitted
// when asked again.
func TestAPersonRemovedFromTheRosterIsNoLongerAdmitted(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	if ok, err := w.org.assetStillAdmits(theWebsite, "Epat"); err != nil || !ok {
		t.Fatalf("an open asset: %v %v", ok, err)
	}
	a, _, _ := w.org.assetHandler.Store.GetAsset(theWebsite)
	a.Policy.Mode = asset.EnrollmentInvite
	if err := w.org.assetHandler.Store.UpsertAsset(a); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.org.assetStillAdmits(theWebsite, "Epat"); err != nil || ok {
		t.Fatalf("a person on no roster of a closed asset: %v %v", ok, err)
	}
	if ok, _ := w.org.assetStillAdmits("no-such-asset", "Epat"); ok {
		t.Fatal("an unknown asset admitted someone")
	}
}

// browserKeyHost is the methods of addon.Host an add-on calls (that
// package imports this one, so the interface is restated here: the test fails
// to compile if hostWrapper stops satisfying it, as it would for addon.Host).
type browserKeyHost interface {
	StartBrowserKeySignIn(assetID, audience, browserKey, publicURL string) (BrowserKeySignIn, error)
	AssetStillAdmits(assetID, pairwiseAID string) (bool, error)
	BrowserKeySignInResult(siteAID, session, collector string) (BrowserKeySignInResult, error)
	BrowserKeySpeaksUntil(assetID, pairwiseAID, thumbprint string) (time.Time, bool, error)
}

// The three methods an add-on calls, reached through the host wrapper
// as an add-on reaches them, carrying a disclosure the person chose to show.
func TestAnAddOnReachesTheBrowserKeySignInThroughTheHost(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	var host browserKeyHost = hostWrapper{s: w.org}
	h := aPersonsIdentityAgent(t)

	// A challenge that asks for a disclosure, started and read through the host.
	req := aBrowserKeyChallenge(t, w, aBrowserKey)
	secret, err := w.org.mintCollectorSecret(req.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.BrowserKeySignInResult(siteOf(w.org, req.SessionToken), req.SessionToken, "wrong"); err == nil {
		t.Fatal("the host gave a result for a wrong secret")
	}
	if _, err := h.Approve(req); err != nil {
		t.Fatal(err)
	}
	res, err := host.BrowserKeySignInResult(siteOf(w.org, req.SessionToken), req.SessionToken, secret)
	if err != nil || res.State != "verified" || res.BrowserKey != aBrowserKey {
		t.Fatalf("through the host: %+v %v", res, err)
	}
	if res.Disclosures["display_name"] == "" {
		t.Fatalf("the disclosure the person showed was dropped: %+v", res.Disclosures)
	}
	if ok, err := host.AssetStillAdmits(theWebsite, res.Pairwise); err != nil || !ok {
		t.Fatalf("an open asset through the host: %v %v", ok, err)
	}

	// StartBrowserKeySignIn through the host refuses as the route does.
	in, err := host.StartBrowserKeySignIn(theWebsite, "https://portal.example", aBrowserKey, w.srv.URL)
	if err != nil || in.Session == "" || in.Collector == "" {
		t.Fatalf("start through the host: %+v %v", in, err)
	}
	var refused *SignInRefused
	if _, err := host.StartBrowserKeySignIn("no-such-asset", "x", aBrowserKey, w.srv.URL); !errors.As(err, &refused) || refused.Code != http.StatusNotFound {
		t.Fatalf("an unknown asset through the host: %v", err)
	}
}

// A verified result whose stored disclosures are not the map the callback
// stores is an error, not a verified sign-in that shows nothing.
func TestAVerifiedResultWithDisclosuresOfTheWrongTypeIsAnError(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	in, err := w.org.startBrowserKeySignIn(theWebsite, "https://portal.example", aBrowserKey, w.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]interface{}{
		"right type": map[string]string{"email": "a@example.com"},
		"nil":        nil,
		"wrong type": map[string]interface{}{"email": "a@example.com"},
	} {
		w.org.setChallengeStatus(in.Session, map[string]interface{}{
			"status": "complete", "pairwise_aid": "Epat", "browser_key": aBrowserKey, "disclosures": d,
		})
		res, err := w.org.browserKeySignInResult(siteOf(w.org, in.Session), in.Session, in.Collector)
		switch name {
		case "right type":
			if err != nil || res.Disclosures["email"] != "a@example.com" {
				t.Fatalf("%s: %+v %v", name, res, err)
			}
		case "nil":
			if err != nil || res.State != "verified" {
				t.Fatalf("%s: %+v %v", name, res, err)
			}
		default:
			if err == nil {
				t.Fatalf("%s: read as %+v", name, res)
			}
		}
	}
	w.org.setChallengeStatus(in.Session, map[string]interface{}{"status": "complete", "browser_key": aBrowserKey})
	if _, err := w.org.browserKeySignInResult(siteOf(w.org, in.Session), in.Session, in.Collector); err == nil {
		t.Fatal("a verified sign-in with no identifier for the person was read")
	}
}

// The sign-in is what the core keeps as "this key speaks for this person at
// this asset": made by the callback from the person's own signed assertion,
// and by nothing the app says.
func TestAVerifiedSignInForABrowserKeyIsKeptAsWhoseTheKeyIs(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	h := aPersonsIdentityAgent(t)
	if _, ok := w.org.browserKeys().Whose(theWebsite, aBrowserKey, time.Now()); ok {
		t.Fatal("a key spoke for someone before any sign-in")
	}
	req := aBrowserKeyChallenge(t, w, aBrowserKey)
	if _, err := h.Approve(req); err != nil {
		t.Fatal(err)
	}
	w.org.challengeMu.Lock()
	pairwise, _ := w.org.challengeStatus[req.SessionToken]["pairwise_aid"].(string)
	w.org.challengeMu.Unlock()
	if who, ok := w.org.browserKeys().Whose(theWebsite, aBrowserKey, time.Now()); !ok || who != pairwise || pairwise == "" {
		t.Fatalf("the key speaks for %q (%v), the person who signed in is %q", who, ok, pairwise)
	}
	if _, ok := w.org.browserKeys().Whose("another-asset", aBrowserKey, time.Now()); ok {
		t.Fatal("the key speaks at an asset the person did not sign in to")
	}
	if _, ok := w.org.browserKeys().Whose(theWebsite, aBrowserKey, time.Now().Add(asset.DefaultSignInLifetime+time.Second)); ok {
		t.Fatal("the key still speaks after the sign-in's time")
	}
}

// A utility app's back end asks, through the host, whether the key its session is
// bound to still speaks, and until when: the record's own time, the same answer
// a statement the key signs is judged by. A session that outlives the key is
// one that says it is signed in while everything it sends is refused.
func TestAnAddOnAsksUntilWhenABrowserKeySpeaks(t *testing.T) {
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	var host browserKeyHost = hostWrapper{s: w.org}
	h := aPersonsIdentityAgent(t)
	req := aBrowserKeyChallenge(t, w, aBrowserKey)
	before := time.Now()
	if _, err := h.Approve(req); err != nil {
		t.Fatal(err)
	}
	w.org.challengeMu.Lock()
	person, _ := w.org.challengeStatus[req.SessionToken]["pairwise_aid"].(string)
	w.org.challengeMu.Unlock()

	until, speaks, err := host.BrowserKeySpeaksUntil(theWebsite, person, aBrowserKey)
	if err != nil || !speaks {
		t.Fatalf("the key the person approved does not speak: %v %v", speaks, err)
	}
	if until.Before(before.Add(asset.DefaultSignInLifetime)) || until.After(time.Now().Add(asset.DefaultSignInLifetime)) {
		t.Fatalf("the key speaks until %v, not the sign-in's %v on", until, asset.DefaultSignInLifetime)
	}
	for name, q := range map[string][3]string{
		"another person": {theWebsite, "Esomebody-else", aBrowserKey},
		"another key":    {theWebsite, person, anotherBrowserKey},
		"another asset":  {"another-asset", person, aBrowserKey},
	} {
		if _, speaks, err := host.BrowserKeySpeaksUntil(q[0], q[1], q[2]); err != nil || speaks {
			t.Fatalf("%s: speaks %v (%v)", name, speaks, err)
		}
	}
	if _, _, err := host.BrowserKeySpeaksUntil(theWebsite, person, "not-a-thumbprint"); err == nil {
		t.Fatal("a malformed thumbprint was answered as a no")
	}

	// Lapsed: the record's time has passed, so the key speaks no more, and the
	// answer is the one a statement it signs would get.
	now := time.Now()
	if err := w.org.browserKeys().Record(theWebsite, person, aBrowserKey, now.Add(-time.Second), now.Add(-asset.DefaultSignInLifetime), nil); err != nil {
		t.Fatal(err)
	}
	if _, speaks, _ := host.BrowserKeySpeaksUntil(theWebsite, person, aBrowserKey); speaks {
		t.Fatal("a lapsed key still speaks to the utility app's back end")
	}
}

// Fails without the lifetime being the asset's: a sign-in at a utility app
// whose owner set a time lets the key speak for that long, from the shortest to
// the longest there is, and one that says nothing, or is not a utility app, for
// the default.
func TestASignInLastsAsLongAsTheUtilityAppsOwnerSet(t *testing.T) {
	for name, c := range map[string]struct {
		kind    string
		seconds int64
		want    time.Duration
	}{
		"the shortest": {"app", asset.MinSignInLifetimeSeconds, asset.MinSignInLifetime},
		"two minutes":  {"app", 120, 2 * time.Minute},
		"thirty days":  {"app", 720 * 3600, 30 * 24 * time.Hour},
		"ninety days":  {"app", 90 * 24 * 3600, 90 * 24 * time.Hour},
		"the longest":  {"app", asset.MaxSignInLifetimeSeconds, asset.MaxSignInLifetime},
		"not said":     {"app", 0, asset.DefaultSignInLifetime},
		// Only a utility app has the setting: a website's record that holds
		// one is given the default.
		"a website": {"website", 0, asset.DefaultSignInLifetime},
	} {
		t.Run(name, func(t *testing.T) {
			w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
			a, _, err := w.org.assetHandler.Store.GetAsset(theWebsite)
			if err != nil {
				t.Fatal(err)
			}
			a.AssetType = c.kind
			if c.kind == "app" {
				a.DeviceFrontEnds = []string{asset.FrontEndBrowser}
			} else {
				a.SignInLifetimeHours = 720
			}
			if err := w.org.assetHandler.Store.UpsertAsset(a); err != nil {
				t.Fatal(err)
			}
			if c.kind == "app" {
				if _, err := w.org.assetHandler.SetSignInLifetimeSeconds(theWebsite, c.seconds); err != nil {
					t.Fatal(err)
				}
			}
			h := aPersonsIdentityAgent(t)
			req := aBrowserKeyChallenge(t, w, aBrowserKey)
			before := time.Now()
			if _, err := h.Approve(req); err != nil {
				t.Fatal(err)
			}
			after := time.Now()
			rec, ok := w.org.browserKeys().Get(theWebsite, aBrowserKey, after)
			if !ok {
				t.Fatal("the approved key does not speak")
			}
			if rec.Until.Before(before.Add(c.want).Add(-time.Second)) || rec.Until.After(after.Add(c.want)) {
				t.Fatalf("the key speaks until %v, %v after the approval", rec.Until, rec.Until.Sub(before).Round(time.Minute))
			}
		})
	}
}
