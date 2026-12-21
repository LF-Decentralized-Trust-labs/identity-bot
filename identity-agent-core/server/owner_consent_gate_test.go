package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/authorisation"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
)

// What a handler saw of a request run on the owner's consent.
type whatTheHandlerSaw struct {
	ran, admittedAsOwner, aController, ownerOrController, owner, callerIsOwner bool
	body                                                                       string
}

// aWorldThatRunsConsents is an organisation that holds its own key, whose
// owner is itself (so the owner's key is this machine's to sign with in a
// test), with an add-on that mounts test routes: an owner route that records
// what it saw, the same on a scoped route, one closed to a controller at any
// score, and one that changes an app's grant under the authority of whoever
// asked, as the add-on that serves it does.
func aWorldThatRunsConsents(t *testing.T) (*CoreServer, *whatTheHandlerSaw, []byte, string) {
	t.Helper()
	saw := &whatTheHandlerSaw{}
	var s *CoreServer
	look := func(w http.ResponseWriter, r *http.Request) {
		body, _ := readSignedBody(r)
		_, controller := TheControllerThatAsked(r)
		*saw = whatTheHandlerSaw{
			ran: true, admittedAsOwner: theGateAdmittedTheOwner(r), aController: controller,
			ownerOrController: s.isOwnerOrItsController(r), owner: s.isOwner(r),
			callerIsOwner: s.resolveCaller(r).Owner, body: string(body),
		}
		writeJSON(w, map[string]bool{"ok": true})
	}
	changeAnAppsGrant := func(w http.ResponseWriter, r *http.Request) {
		by, release, err := s.authorityOf(r)
		defer release()
		if err != nil {
			writeError(w, http.StatusBadRequest, "authority", err.Error())
			return
		}
		var asked struct {
			Capabilities []string `json:"capabilities"`
		}
		if err := json.Unmarshal([]byte(by.Request.Body), &asked); err != nil {
			writeError(w, http.StatusBadRequest, "body", err.Error())
			return
		}
		app, found, err := s.assetHandler.Store.GetAsset(chi.URLParam(r, "id"))
		if err != nil || !found {
			writeError(w, http.StatusNotFound, "app", "no such app")
			return
		}
		widened := app
		widened.Capabilities = asked.Capabilities
		by.About = app.ID
		said, err := s.issueCapabilityGrant(&widened, by)
		if err != nil {
			writeError(w, http.StatusConflict, "grant", err.Error())
			return
		}
		writeJSON(w, map[string]string{"said": said})
	}
	onlyAddons(t, Addon{
		Name: "consent test routes",
		Routes: func(_ *CoreServer, r chi.Router) {
			r.Post("/consent-probe", look)
			r.Post("/consent-probe-scoped", look)
			r.Post("/consent-probe-owner-only", look)
			r.Post("/consent-probe-not-an-act", look)
			r.Put("/hosted-apps/{id}/capabilities", changeAnAppsGrant)
		},
		ScopedRoutes:        map[string]string{"POST /api/consent-probe-scoped": "a test route open to scoped callers"},
		ControllerOwnerOnly: map[string]string{"POST /api/consent-probe-owner-only": "a test act only the owner's own keys may do"},
		GrantKinds: map[*schemas.AssetGrant]GrantKind{
			schemas.AppGrant: {StillWhatItGrants: func(*CoreServer, *authorisation.ToSign) error { return nil }},
		},
	})
	s = appWorld(t)
	s.router = s.buildRouter()
	for _, act := range []string{"POST /api/consent-probe", "POST /api/consent-probe-scoped", "PUT /api/hosted-apps/{id}/capabilities"} {
		if err := s.RegisterOwnerConsentAct(act, OwnerConsentAct{
			Wording: func(FrozenRequest) ([]string, error) { return []string{"Do the test act."}, nil },
			StateOf: func(FrozenRequest) (string, string, error) { return "", "a test act", nil },
		}); err != nil {
			t.Fatal(err)
		}
	}
	resetSeenSignatures(t)
	seed, err := s.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := s.ownerAuthority()
	if err != nil || owner == nil || owner.AID == "" {
		t.Fatalf("the organisation's owner: %+v %v", owner, err)
	}
	return s, saw, seed, owner.AID
}

// aConsent is the owner's consent, signed with seed now, to method path body
// on s, as the callback would hold it once checked, and the record of the Ask
// it answers.
func aConsent(t *testing.T, s *CoreServer, seed []byte, owner, method, path string, body []byte) (*ownerConsentRecord, ownerConsentProof) {
	t.Helper()
	me, err := s.whoThisIdentityAgentIs()
	if err != nil || me == "" {
		t.Fatalf("this Identity Agent's identifier: %q %v", me, err)
	}
	ask := []byte(`{"v":"ASK1","t":10,"path":"` + path + `"}`)
	rec := &ownerConsentRecord{
		ID: askDigest(ask), Ask: ask, Method: method, Path: path, Body: body,
		BodyDigest: iacrypto.Blake3QB64Must(body), Owner: owner, State: ownerConsentExecuting,
	}
	signed := canonicalOwnerConsentOver(me, method, path, time.Now().UTC().Format(time.RFC3339), rec.BodyDigest, rec.ID)
	sig, err := login.SignString(signed, seed)
	if err != nil {
		t.Fatal(err)
	}
	return rec, ownerConsentProof{Owner: owner, Signed: signed, Signature: sig, AskDigest: rec.ID}
}

func TestARequestRunOnTheOwnersConsentReachesTheHandlerAsTheOwners(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	body := []byte(`{"say":"hello"}`)
	rec, proof := aConsent(t, s, seed, owner, "POST", "/api/consent-probe", body)
	status, out, err := s.runConsentedRequest(rec, proof)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the consented request was answered %d %s %v", status, out, err)
	}
	if !saw.ran || !saw.admittedAsOwner || !saw.ownerOrController || !saw.owner {
		t.Fatalf("the handler did not see the owner: %+v", saw)
	}
	if saw.aController {
		t.Fatal("a request run on the owner's consent was named as a controller's")
	}
	if saw.body != string(body) {
		t.Fatalf("the handler read %q, not the body the owner consented to", saw.body)
	}
}

func TestOnAScopedRouteTheConsentIsTheOwnerAsTheCaller(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	rec, proof := aConsent(t, s, seed, owner, "POST", "/api/consent-probe-scoped", []byte(`{}`))
	if status, out, err := s.runConsentedRequest(rec, proof); err != nil || status != http.StatusOK {
		t.Fatalf("the consented request was answered %d %s %v", status, out, err)
	}
	if !saw.admittedAsOwner || !saw.callerIsOwner || saw.aController {
		t.Fatalf("on a scoped route the handler saw %+v", saw)
	}
}

// Registering an act refuses a route closed to a controller at any score; the
// gate refuses it too, so a registration that went wrong runs nothing.
func TestAnActOnlyTheOwnersOwnKeysMayDoIsNeverRunOnAConsent(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	rec, proof := aConsent(t, s, seed, owner, "POST", "/api/consent-probe-owner-only", []byte(`{}`))
	status, out, err := s.runConsentedRequest(rec, proof)
	if err != nil || status != http.StatusForbidden || !strings.Contains(string(out), reasonOwnerOnly) ||
		!strings.Contains(string(out), "a test act only the owner's own keys may do") {
		t.Fatalf("an owner-only act run on a consent was answered %d %s %v", status, out, err)
	}
	if saw.ran {
		t.Fatal("the handler of an owner-only act ran on a consent")
	}
}

// Only a registered act runs on a consent: a route the owner could never have
// been asked for is refused by the gate itself, whatever the consent names.
func TestOnlyARegisteredActIsEverRunOnAConsent(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	rec, proof := aConsent(t, s, seed, owner, "POST", "/api/consent-probe-not-an-act", []byte(`{}`))
	status, out, err := s.runConsentedRequest(rec, proof)
	if err != nil || status != http.StatusForbidden || !strings.Contains(string(out), "only a request registered for the owner's approval") {
		t.Fatalf("a route no act is registered for, run on a consent, was answered %d %s %v", status, out, err)
	}
	if saw.ran {
		t.Fatal("the handler of a route no act is registered for ran on a consent")
	}
}

// The mark is the context value and the in-process address together. From
// the network there is no context value, whatever address a request has.
func TestTheSameRequestFromTheNetworkIsRefused(t *testing.T) {
	s, saw, _, _ := aWorldThatRunsConsents(t)
	for _, addr := range []string{"203.0.113.9:51000", consentRemoteAddr} {
		r := httptest.NewRequest("POST", "/api/consent-probe", strings.NewReader(`{}`))
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || saw.ran {
			t.Fatalf("from %s with no consent the request was answered %d %s", addr, w.Code, w.Body.String())
		}
	}
}

// The consent must name the request run: another path, another body, another
// Ask, another signer, and the gate runs nothing.
func TestAConsentThatDoesNotNameThisRequestRunsNothing(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	for name, change := range map[string]func(*ownerConsentRecord, *ownerConsentProof){
		"another path": func(r *ownerConsentRecord, _ *ownerConsentProof) { r.Path = "/api/consent-probe-scoped" },
		"another body": func(r *ownerConsentRecord, _ *ownerConsentProof) { r.Body = []byte(`{"say":"goodbye"}`) },
		"another Ask": func(r *ownerConsentRecord, p *ownerConsentProof) {
			r.ID = askDigest([]byte("another Ask"))
			p.AskDigest = r.ID
		},
		"another key": func(r *ownerConsentRecord, p *ownerConsentProof) {
			other := make([]byte, 32)
			other[0] = 7
			p.Signature, _ = login.SignString(p.Signed, other)
		},
		"another owner": func(_ *ownerConsentRecord, p *ownerConsentProof) {
			p.Owner = "EAnotherOwner0123456789ABCDEFGHIJKLMNOPQRSTU"
		},
		"an owner's request, not a consent": func(r *ownerConsentRecord, p *ownerConsentProof) {
			me, _ := s.whoThisIdentityAgentIs()
			p.Signed = canonicalOwnerRequestOver(me, r.Method, r.Path, time.Now().UTC().Format(time.RFC3339), r.BodyDigest)
			p.Signature, _ = login.SignString(p.Signed, seed)
		},
	} {
		*saw = whatTheHandlerSaw{}
		rec, proof := aConsent(t, s, seed, owner, "POST", "/api/consent-probe", []byte(`{"say":"hello"}`))
		change(rec, &proof)
		status, out, _ := s.runConsentedRequest(rec, proof)
		if status == http.StatusOK || saw.ran {
			t.Errorf("%s: the request ran (%d %s)", name, status, out)
		}
	}
}

// R7: a consent is not an owner's request. The owner's IA-CONSENT-V1 signature
// sent to the gate as an owner's signature is refused, where the same request
// signed as an owner's request is admitted.
func TestAConsentSentAsAnOwnersSignatureIsRefused(t *testing.T) {
	s, saw, seed, owner := aWorldThatRunsConsents(t)
	me, _ := s.whoThisIdentityAgentIs()
	body := []byte(`{"say":"hello"}`)
	send := func(signed string) int {
		stamp := strings.Split(signed, "\n")[4]
		sig, err := login.SignString(signed, seed)
		if err != nil {
			t.Fatal(err)
		}
		r := remote("POST", "/api/consent-probe", string(body))
		r.Header.Set(headerOwnerSig, sig)
		r.Header.Set(headerOwnerTimestamp, stamp)
		r.Header.Set(headerOwnerAID, owner)
		r.Header.Set(headerOwnerFor, me)
		r.Header.Set(headerBodyDigest, iacrypto.Blake3QB64Must(body))
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, r)
		return w.Code
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	digest := iacrypto.Blake3QB64Must(body)
	consent := canonicalOwnerConsentOver(me, "POST", "/api/consent-probe", stamp, digest, askDigest([]byte("an Ask")))
	if code := send(consent); code != http.StatusForbidden || saw.ran {
		t.Fatalf("a consent sent as the owner's signature was answered %d", code)
	}
	if code := send(canonicalOwnerRequestOver(me, "POST", "/api/consent-probe", stamp, digest)); code != http.StatusOK || !saw.ran {
		t.Fatalf("the same request signed as the owner's request was answered %d", code)
	}
}

// R20: a credential issued under the authority of a request run on the
// owner's consent keeps the consent as signed, and authorisation.Check, the
// rule anybody applies to it later, passes it under the owner's key.
func TestACredentialIssuedOnAConsentKeepsItAndChecks(t *testing.T) {
	s, _, seed, owner := aWorldThatRunsConsents(t)
	app, err := s.assetHandler.ProvisionAppAsset("Task console", []string{"app.network.request"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.issueCapabilityGrant(app, coretypes.Authority{}); err != nil {
		t.Fatalf("the app's first grant: %v", err)
	}
	body := []byte(`{"capabilities":["app.network.request","ai_agent.watch_feed"]}`)
	rec, proof := aConsent(t, s, seed, owner, "PUT", "/api/hosted-apps/"+app.ID+"/capabilities", body)
	status, out, err := s.runConsentedRequest(rec, proof)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the consented change was answered %d %s %v", status, out, err)
	}
	var issued struct {
		SAID string `json:"said"`
	}
	if err := json.Unmarshal(out, &issued); err != nil || issued.SAID == "" {
		t.Fatalf("no credential was issued: %s", out)
	}
	cred, err := s.DataStore.GetCredential(issued.SAID)
	if err != nil || cred == nil {
		t.Fatalf("the credential is not on record: %v", err)
	}
	acdc, err := base64.StdEncoding.DecodeString(cred.AcdcJson)
	if err != nil {
		t.Fatal(err)
	}
	var kept struct {
		A struct {
			Request struct {
				Kind, Signer, Signed, Signature string
			} `json:"request"`
		} `json:"a"`
	}
	if err := json.Unmarshal(acdc, &kept); err != nil {
		t.Fatal(err)
	}
	if r := kept.A.Request; r.Kind != "owner" || r.Signer != owner || r.Signed != proof.Signed || r.Signature != proof.Signature {
		t.Fatalf("the credential keeps %+v, not the owner's consent as signed", r)
	}
	oa, _ := s.ownerAuthority()
	if err := authorisation.Check(authorisation.Input{
		Credential: acdc, OwnerKey: oa.PublicKey, Body: string(body), HaveBody: true,
	}); err != nil {
		t.Fatalf("authorisation.Check refused the credential issued on a consent: %v", err)
	}
}
