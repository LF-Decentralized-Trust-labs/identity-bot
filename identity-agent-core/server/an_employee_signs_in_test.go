package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"identity-agent-core/secureenclave/seedwraptest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
)

// An employee signs in to their organisation's website, and a stranger does not.
//
// Every part of this chain existed and no test ran the whole of it, so what each
// piece did in the presence of the others was never observed. This runs it, and
// every link is the production one:
//
//	a root seed on the person's device
//	  → a pairwise key derived from it at the relationship's index
//	  → an assertion signed with that key over the canonical body
//	  → the site posts it to the Identity Agent
//	  → the IA takes the key from the identifier's own key log, carried in the assertion
//	  → the IA checks the signature, the nonce, the audience, the freshness
//	  → the IA asks the membership resolver whether this identifier is an employee
//	  → admitted, with the roster's own answer for who they are
type rosterResolver struct{ active map[string]bool }

func (r rosterResolver) Admit(aid, _ string) (bool, string) {
	if r.active[aid] {
		return true, ""
	}
	return false, "not an active employee"
}

func (r rosterResolver) MemberInfo(aid, _ string) (map[string]string, bool) {
	if !r.active[aid] {
		return nil, false
	}
	return map[string]string{"role": "editor", "display_name": "Alice"}, true
}

// theirAgent is the person's side: a root seed, and a relationship whose key is
// derived from it. Returns the handler that can sign, and the relationship.
func theirAgent(t *testing.T, index int) (*login.Handler, *login.SiteRelationship, ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()

	root := make([]byte, 64)
	for i := range root {
		root[i] = byte(i + 7)
	}
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, root); err != nil {
		t.Fatalf("store root seed: %v", err)
	}

	// The same derivation the agent uses, so the public key below is genuinely
	// the one the assertion will be signed with.
	seed, err := backup.DerivePairwiseSeed(root, index, 0)
	if err != nil {
		t.Fatalf("derive pairwise seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	pub := priv.Public().(ed25519.PublicKey)
	next, err := backup.DerivePairwiseSeed(root, index, 1)
	if err != nil {
		t.Fatalf("derive next seed: %v", err)
	}
	nextPub := ed25519.NewKeyFromSeed(next[:ed25519.SeedSize]).Public().(ed25519.PublicKey)

	// A genuine identity: its identifier is the digest of its own inception,
	// which is what lets a site tie the key to it.
	icp, err := iacrypto.BuildEd25519InceptionOfAnEarlierScheme(pub, nextPub)
	if err != nil {
		t.Fatalf("mint inception: %v", err)
	}

	h, err := login.NewHandler(dir, nil)
	if err != nil {
		t.Fatalf("login handler: %v", err)
	}
	rel := &login.SiteRelationship{
		SiteAID:           "ESiteAID",
		PairwiseAID:       icp.AID,
		RelationshipIndex: index,
		DisplayName:       "Alice",
		Email:             "alice@example.com",
		InceptionB64:      icp.RawBytesB64,
	}
	return h, rel, pub
}

// theirSeed is the pairwise signing seed theirAgent(t, index) signs with.
func theirSeed(t *testing.T, index int) []byte {
	t.Helper()
	root := make([]byte, 64)
	for i := range root {
		root[i] = byte(i + 7)
	}
	seed, err := backup.DerivePairwiseSeed(root, index, 0)
	if err != nil {
		t.Fatal(err)
	}
	return seed[:ed25519.SeedSize]
}

// postAssertion posts a, as written, to the organisation's sign-in callback for
// the challenge token, and returns the answer.
func postAssertion(t *testing.T, s *CoreServer, token string, a *login.Assertion) (int, string) {
	t.Helper()
	body, _ := json.Marshal(a)
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/login/callback?session=%s", token), strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	s.handleLoginCallback(w, req)
	return w.Code, w.Body.String()
}

// nothingIsFetched stands where the assertion says its key lives, and fails the
// test if checking a sign-in reads anything from it. The key comes from the key
// log inside the assertion, so the address it names is never consulted.
func nothingIsFetched(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("checking a sign-in fetched %s from the address the assertion named", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// theirOrganisation is the organisation's side: an agent holding a website asset
// whose sign-in policy says only its employees may in.
func theirOrganisation(t *testing.T, roster map[string]bool) *CoreServer {
	t.Helper()
	ah, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("asset handler: %v", err)
	}
	if err := ah.Store.UpsertAsset(asset.Asset{
		ID: theWebsite, PairwiseAID: "ESiteAID",
		Policy: asset.EnrollmentPolicy{
			Mode:             asset.EnrollmentInvite,
			MembershipSource: "roster_e2e",
		},
	}); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	registerResolverForTest(t, "roster_e2e", rosterResolver{active: roster})

	s := &CoreServer{challenges: map[string]login.ChallengeBundle{}}
	s.assetHandler = ah
	return s
}

// signIn runs one whole attempt and returns what the organisation answered.
func signIn(t *testing.T, s *CoreServer, h *login.Handler, rel *login.SiteRelationship,
	relayURL string) (int, string) {
	t.Helper()

	const token = "session-1"
	bundle := login.ChallengeBundle{
		SiteAID:              "ESiteAID",
		Audience:             "https://portal.example",
		Nonce:                "a-nonce-the-site-invented",
		RequestedDisclosures: []string{"display_name", "email"},
		SessionToken:         token,
		Expiry:               time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeStatus = map[string]map[string]interface{}{token: {"status": "pending"}}
	s.challengeMu.Unlock()

	rel.RelayOOBI = relayURL + "/oobi/" + rel.PairwiseAID
	a, err := h.BuildAssertion(rel, &bundle, nil)
	if err != nil {
		t.Fatalf("build assertion: %v", err)
	}
	return postAssertion(t, s, token, a)
}

// signInReusingSession posts another assertion against a session that already
// exists, which is what a replay looks like.
func signInReusingSession(t *testing.T, s *CoreServer, h *login.Handler,
	rel *login.SiteRelationship, relayURL string) (int, string) {
	t.Helper()
	const token = "session-1"
	s.challengeMu.Lock()
	bundle := s.challenges[token]
	s.challengeMu.Unlock()

	rel.RelayOOBI = relayURL + "/oobi/" + rel.PairwiseAID
	a, err := h.BuildAssertion(rel, &bundle, nil)
	if err != nil {
		t.Fatalf("build assertion: %v", err)
	}
	return postAssertion(t, s, token, a)
}

func TestAnActiveEmployeeSignsIn(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000001)
	relay := nothingIsFetched(t)
	s := theirOrganisation(t, map[string]bool{rel.PairwiseAID: true})

	code, body := signIn(t, s, h, rel, relay.URL)
	if code != http.StatusOK {
		t.Fatalf("an active employee was refused: %d %s", code, body)
	}

	s.challengeMu.Lock()
	st := s.challengeStatus["session-1"]
	s.challengeMu.Unlock()
	if st["status"] != "complete" {
		t.Fatalf("status is %v, want complete: %v", st["status"], st)
	}
	// The roster's own answer for who this is, so the site never reads it.
	info, _ := st["member_info"].(map[string]string)
	if info["role"] != "editor" {
		t.Errorf("member_info did not carry the roster's role: %v", st["member_info"])
	}
}

// The whole point of the gate: a correctly signed assertion from somebody who
// is not an employee proves who they are and does not get them in.
func TestSomebodyWhoIsNotAnEmployeeIsRefused(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000002)
	relay := nothingIsFetched(t)
	s := theirOrganisation(t, map[string]bool{}) // nobody on the roster

	code, body := signIn(t, s, h, rel, relay.URL)
	if code == http.StatusOK {
		t.Fatal("a stranger with a valid signature was admitted")
	}
	if code != http.StatusForbidden {
		t.Errorf("expected 403 for a policy refusal, got %d: %s", code, body)
	}
}

// Removing somebody takes effect on their next sign-in. This is the property
// that decides whether the roster is the authority or merely a record.
func TestRemovingSomebodyStopsThemSigningIn(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000003)
	relay := nothingIsFetched(t)
	roster := map[string]bool{rel.PairwiseAID: true}
	s := theirOrganisation(t, roster)

	if code, body := signIn(t, s, h, rel, relay.URL); code != http.StatusOK {
		t.Fatalf("employee refused while on the roster: %d %s", code, body)
	}

	delete(roster, rel.PairwiseAID) // they leave

	if code, _ := signIn(t, s, h, rel, relay.URL); code == http.StatusOK {
		t.Fatal("somebody removed from the roster still signed in")
	}
}

// A signature that is not by the key the identifier's own log holds is refused
// before any policy is consulted — authentication precedes authorisation.
func TestAForgedSignatureNeverReachesTheGate(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000004)
	s := theirOrganisation(t, map[string]bool{rel.PairwiseAID: true}) // on the roster!

	// The employee's genuine assertion, then the same words signed by somebody
	// else: the employee's own key log, a stranger's signature.
	const token = "session-1"
	bundle := login.ChallengeBundle{SiteAID: "ESiteAID", Audience: "https://portal.example",
		Nonce: "a-nonce", SessionToken: token, Expiry: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeMu.Unlock()
	genuine, err := h.BuildAssertion(rel, &bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	forged := *genuine
	if err := login.SignAssertion(&forged, theirSeed(t, 1000044)); err != nil {
		t.Fatal(err)
	}

	code, _ := postAssertion(t, s, token, &forged)
	if code == http.StatusOK {
		t.Fatal("an assertion signed by the wrong key was admitted")
	}
	if code != http.StatusUnauthorized {
		t.Errorf("expected 401 for a bad signature, got %d", code)
	}
}

// The refusal a stranger sees says nothing about why.
//
// "not an active employee", returned to whoever asked, is an oracle: anybody
// who can reach the endpoint learns whether an identifier they nominate works
// at this organisation, without being able to sign in as them. The
// organisation still needs the specific reason, so it goes to the challenge
// status its own app reads.
func TestARefusalTellsTheCallerNothingAndTheOrganisationEverything(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000005)
	relay := nothingIsFetched(t)
	s := theirOrganisation(t, map[string]bool{})

	_, body := signIn(t, s, h, rel, relay.URL)

	if strings.Contains(strings.ToLower(body), "employee") {
		t.Errorf("the refusal told the caller which gate refused: %q", body)
	}

	s.challengeMu.Lock()
	st := s.challengeStatus["session-1"]
	s.challengeMu.Unlock()
	if got, _ := st["last_refusal"].(string); !strings.Contains(got, "not an active employee") {
		t.Errorf("the organisation was not told why either, which is the other failure: %v", st)
	}
}

// Seeing the QR code must not be enough to collect the result.
//
// The session token travels in the QR code, so reading the result needs the
// collector secret instead; see challengeCollector.
func TestTheQrCodeIsNotEnoughToCollectTheResult(t *testing.T) {
	s := &CoreServer{challenges: map[string]login.ChallengeBundle{}}
	const token = "session-qr"

	secret, err := s.mintCollectorSecret(token)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	s.setChallengeStatus(token, map[string]interface{}{
		"status": "complete", "pairwise_aid": "Ealice",
		"disclosures": map[string]string{"email": "alice@example.com"},
	})

	status := func(offer string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/login/challenge/"+token+"/status", nil)
		if offer != "" {
			req.Header.Set("X-Collector-Secret", offer)
		}
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("token", token)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		w := httptest.NewRecorder()
		s.handleChallengeStatus(w, req)
		return w.Code, w.Body.String()
	}

	// Somebody who only saw the QR code holds the token and nothing else.
	code, body := status("")
	if code == http.StatusOK {
		t.Fatalf("the token alone collected the result: %s", body)
	}
	if strings.Contains(body, "alice@example.com") {
		t.Fatalf("a refused read still disclosed the person's email: %s", body)
	}

	// A guess is refused the same way, so this cannot be used to learn which
	// sign-ins are in progress.
	if code2, _ := status("not-the-secret"); code2 != code {
		t.Errorf("a wrong secret answers differently from none (%d vs %d), which "+
			"tells an attacker they found a live session", code2, code)
	}

	// The browser that started it holds the secret.
	if code3, body3 := status(secret); code3 != http.StatusOK {
		t.Fatalf("the browser that started the login could not read its own result: %d %s", code3, body3)
	}
}

// An assertion answers one question, once.
//
// The nonce made a captured assertion useless against a DIFFERENT sign-in.
// Nothing stopped it being posted again against the SAME one, inside the
// freshness window, by anybody holding a copy of a message that was already
// sent. Each replay ran the gate again — so a refusal could be retried against
// a policy that had since changed, and an admission could be re-established
// after the organisation revoked it.
func TestAnAssertionCannotBePostedTwice(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000006)
	relay := nothingIsFetched(t)
	s := theirOrganisation(t, map[string]bool{rel.PairwiseAID: true})

	if code, body := signIn(t, s, h, rel, relay.URL); code != http.StatusOK {
		t.Fatalf("the first sign-in failed: %d %s", code, body)
	}
	// The same session, answered again.
	code, body := signInReusingSession(t, s, h, rel, relay.URL)
	if code == http.StatusOK {
		t.Fatal("the same sign-in was answered twice")
	}
	if code != http.StatusConflict {
		t.Errorf("expected 409 for an already-answered sign-in, got %d: %s", code, body)
	}
}

// A refusal by policy leaves the sign-in open. Settling it would let anyone
// with a free identity who has seen the QR code end the person's sign-in, and
// being admitted after a policy change is correct. The reason is kept, cut to
// a fixed length, for the person's page.
func TestARefusedSignInStaysOpenForARetry(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000007)
	relay := nothingIsFetched(t)
	roster := map[string]bool{}
	s := theirOrganisation(t, roster)

	if code, _ := signIn(t, s, h, rel, relay.URL); code != http.StatusForbidden {
		t.Fatalf("expected the first attempt to be refused, got %d", code)
	}
	s.challengeMu.Lock()
	st := s.challengeStatus["session-1"]
	s.challengeMu.Unlock()
	if st["status"] != "pending" || st["last_refusal"] == nil {
		t.Fatalf("a refused sign-in must stay pending and say why: %v", st)
	}

	roster[rel.PairwiseAID] = true // the policy changes in their favour

	if code, body := signInReusingSession(t, s, h, rel, relay.URL); code != http.StatusOK {
		t.Fatalf("a refused sign-in could not be retried after the policy changed: %d %s", code, body)
	}
}

func TestALastRefusalIsCutToAFixedLength(t *testing.T) {
	s := &CoreServer{challengeStatus: map[string]map[string]interface{}{"t": {"status": "pending"}}}
	s.recordRefusal("t", strings.Repeat("é", 5000))
	got := s.challengeStatus["t"]["last_refusal"].(string)
	if len(got) > maxRefusalLen || !utf8.ValidString(got) {
		t.Fatalf("last_refusal is %d bytes (valid utf8: %v), want at most %d", len(got), utf8.ValidString(got), maxRefusalLen)
	}
}

// The core ends a sign-in at its expiry itself; it does not wait for the
// person's agent to notice, or for the cap on open sign-ins to evict it.
func TestASignInIsRefusedAfterItsWindow(t *testing.T) {
	h, rel, _ := theirAgent(t, 1000008)
	relay := nothingIsFetched(t)
	s := theirOrganisation(t, map[string]bool{rel.PairwiseAID: true})

	if code, _ := signIn(t, s, h, rel, relay.URL); code != http.StatusOK {
		t.Fatalf("setup: sign-in refused: %d", code)
	}
	// A second sign-in, window over.
	const token = "session-expired"
	bundle := login.ChallengeBundle{
		SiteAID: "ESiteAID", Audience: "https://portal.example", Nonce: "another-nonce",
		RequestedDisclosures: []string{"display_name"}, SessionToken: token,
		Expiry: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
	}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeMu.Unlock()
	rel.RelayOOBI = relay.URL + "/oobi/" + rel.PairwiseAID
	a, err := h.BuildAssertion(rel, &bundle, nil)
	if err != nil {
		t.Fatalf("build assertion: %v", err)
	}
	if code, _ := postAssertion(t, s, token, a); code != http.StatusGone {
		t.Fatalf("an answer after the window got %d, want 410", code)
	}
	s.challengeMu.Lock()
	st := s.challengeStatus[token]
	s.challengeMu.Unlock()
	if st != nil && st["status"] == "complete" {
		t.Fatal("an expired sign-in was completed")
	}
}

// Seeing the QR code must not be enough to learn WHO signed in.
//
// The widget endpoint is the one the SDK polls, so it is the one a relying
// party actually exposes. It used to answer with the identifier, the
// disclosures and the role to anybody holding the session token — and that
// token is in the QR code on the screen.
func TestTheWidgetEndpointWithholdsIdentityWithoutTheSecret(t *testing.T) {
	const token = "session-widget"
	s := &CoreServer{
		localOwnerSecret: testOwnerSecret,
		challengeStatus: map[string]map[string]interface{}{
			token: {
				"status":       "complete",
				"settled_at":   time.Now().Unix(),
				"pairwise_aid": "EPairwiseOfARealPerson",
				"disclosures":  map[string]string{"email": "alice@example.com"},
				"member_info":  map[string]string{"role": "editor"},
			},
		},
	}
	secret, err := s.mintCollectorSecret(token)
	if err != nil {
		t.Fatalf("mint collector secret: %v", err)
	}

	poll := func(offered string) map[string]interface{} {
		t.Helper()
		r := chi.NewRouter()
		s.mountLoginWidgetRoutes(r)
		req := httptest.NewRequest(http.MethodGet, "/api/login/session/5eb5172e000000000000000000000001/"+token, nil)
		if offered != "" {
			req.Header.Set("X-Collector-Secret", offered)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var got map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode: %v (%s)", err, w.Body.String())
		}
		return got
	}

	// Somebody who photographed the screen holds the token and nothing else.
	onlyTheToken := poll("")
	if onlyTheToken["state"] != "verified" {
		t.Errorf("the page's own browser must still learn the sign-in finished, got %v", onlyTheToken["state"])
	}
	for _, leaked := range []string{"app_session_token", "disclosures", "member_info"} {
		if _, present := onlyTheToken[leaked]; present {
			t.Errorf("%s was handed to somebody holding only the QR code: %v", leaked, onlyTheToken)
		}
	}
	if onlyTheToken["identity_withheld"] != true {
		t.Errorf("a caller that cannot collect should be told so, got %v", onlyTheToken)
	}

	// The browser that started the sign-in holds the secret too.
	withSecret := poll(secret)
	if withSecret["app_session_token"] != "EPairwiseOfARealPerson" {
		t.Fatalf("the initiating browser was refused its own result: %v", withSecret)
	}
	if _, ok := withSecret["identity_withheld"]; ok {
		t.Errorf("nothing was withheld, so it should not say so: %v", withSecret)
	}

	// A guessed secret is no better than none.
	if _, present := poll("not-the-secret")["app_session_token"]; present {
		t.Error("a wrong collector secret still collected the identity")
	}
}

// The person's page is told why an answer was refused while the sign-in is
// still open, and only when it holds the collector secret.
func TestThePageIsToldWhyAnAnswerWasRefused(t *testing.T) {
	const token = "session-refused"
	s := &CoreServer{
		localOwnerSecret: testOwnerSecret,
		challengeStatus: map[string]map[string]interface{}{
			token: {"status": "pending"},
		},
	}
	secret, err := s.mintCollectorSecret(token)
	if err != nil {
		t.Fatalf("mint collector secret: %v", err)
	}
	s.recordRefusal(token, "not on the roster")

	poll := func(offered string) map[string]interface{} {
		r := chi.NewRouter()
		s.mountLoginWidgetRoutes(r)
		req := httptest.NewRequest(http.MethodGet, "/api/login/session/5eb5172e000000000000000000000001/"+token, nil)
		if offered != "" {
			req.Header.Set("X-Collector-Secret", offered)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var got map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return got
	}
	if got := poll(secret); got["last_refusal"] != "not on the roster" {
		t.Errorf("the collector was not told why: %v", got)
	}
	if got := poll(""); got["last_refusal"] != nil {
		t.Errorf("someone with only the token was told the reason: %v", got)
	}
}
