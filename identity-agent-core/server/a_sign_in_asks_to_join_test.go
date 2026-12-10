package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/enrolsecret"
	"identity-agent-core/login"
)

// anAssetWithItsOwnList is an asset whose own member list decides who signs
// in, under the given mode ("" is a utility app made with no policy at all).
func anAssetWithItsOwnList(t *testing.T, mode asset.EnrollmentMode) *CoreServer {
	t.Helper()
	ah, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ah.Store.UpsertAsset(asset.Asset{
		ID: theWebsite, PairwiseAID: "ESiteAID", AssetType: "app",
		Policy: asset.EnrollmentPolicy{Mode: mode},
	}); err != nil {
		t.Fatal(err)
	}
	s := &CoreServer{challenges: map[string]login.ChallengeBundle{}, challengeStatus: map[string]map[string]interface{}{}}
	s.assetHandler = ah
	return s
}

// signInAs runs one sign-in to the asset, started with inviteCode when it is
// not empty, answered by the person h holds rel for, and returns the answer and
// what the starting page is shown.
func signInAs(t *testing.T, s *CoreServer, h *login.Handler, rel *login.SiteRelationship, token, inviteCode string) (int, map[string]interface{}) {
	t.Helper()
	bundle := login.ChallengeBundle{
		SiteAID: "ESiteAID", Audience: "https://portal.example", Nonce: "nonce-" + token,
		RequestedDisclosures: []string{"display_name"}, SessionToken: token,
		Expiry: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeStatus[token] = map[string]interface{}{"status": "pending"}
	s.challengeMu.Unlock()
	if inviteCode != "" {
		id, code, msg := s.inviteForNewSignIn(theWebsite, inviteCode)
		if code != 0 {
			t.Fatalf("the invite was refused when the sign-in started: %d %s", code, msg)
		}
		if err := s.keepInviteWithSignIn(token, id); err != nil {
			t.Fatal(err)
		}
	}
	rel.RelayOOBI = nothingIsFetched(t).URL + "/oobi/" + rel.PairwiseAID
	a, err := h.BuildAssertion(rel, &bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := postAssertion(t, s, token, a)
	s.challengeMu.Lock()
	st := map[string]interface{}{}
	for k, v := range s.challengeStatus[token] {
		st[k] = v
	}
	s.challengeMu.Unlock()
	return got, st
}

func membersOf(s *CoreServer) map[string]asset.AssetMember {
	out := map[string]asset.AssetMember{}
	for _, m := range s.assetHandler.Store.ListMembers(theWebsite) {
		out[m.PairwiseAID] = m
	}
	return out
}

// answerRequest posts the owner's approve or decline, with body as sent.
func answerRequest(t *testing.T, s *CoreServer, assetID, reqID, verb, body string) (int, string) {
	t.Helper()
	r := chi.NewRouter()
	r.Post("/api/assets/{id}/requests/{reqID}/approve", s.handleApproveSignInRequest)
	r.Post("/api/assets/{id}/requests/{reqID}/deny", s.handleDeclineSignInRequest)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/assets/"+assetID+"/requests/"+reqID+"/"+verb, strings.NewReader(body)))
	return w.Code, w.Body.String()
}

// A person given an invite signs in with it and is in: the identifier added is
// the one that signed the sign-in, and the invite is spent once.
func TestSigningInWithAnInviteAddsWhoSigned(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentInvite)
	if err := s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "for-ann", AssetID: theWebsite, MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	h, ann, _ := theirAgent(t, 1000701)

	if code, st := signInAs(t, s, h, ann, "s1", "for-ann"); code != http.StatusOK {
		t.Fatalf("a person with an invite was refused: %d %v", code, st)
	}
	m, ok := membersOf(s)[ann.PairwiseAID]
	if !ok {
		t.Fatalf("the person who signed in with the invite is not a member: %v", membersOf(s))
	}
	if m.InviteToken != enrolsecret.Digest("for-ann") || m.Name != "Alice" {
		t.Errorf("the member records invite %q and name %q", m.InviteToken, m.Name)
	}
	if inv, _ := s.assetHandler.Store.GetInvite("for-ann"); inv.UseCount != 1 {
		t.Errorf("the invite was used %d times, want 1", inv.UseCount)
	}
	// Next time no invite is needed, and none is spent.
	if code, _ := signInAs(t, s, h, ann, "s2", ""); code != http.StatusOK {
		t.Fatalf("a member was refused: %d", code)
	}
}

// A one-use invite somebody has used lets nobody else in, and an invite-only
// asset keeps no request from them.
func TestAUsedInviteLetsNobodyElseIn(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentInvite)
	s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "once", AssetID: theWebsite, MaxUses: 1})
	h, ann, _ := theirAgent(t, 1000702)
	hb, bob, _ := theirAgent(t, 1000703)

	// Both start their sign-ins with the code while it is still live.
	bundleFor := func(token string) {
		s.challengeMu.Lock()
		s.challengeStatus[token] = map[string]interface{}{"status": "pending"}
		s.challengeMu.Unlock()
	}
	bundleFor("s-bob")
	id, code, _ := s.inviteForNewSignIn(theWebsite, "once")
	if code != 0 {
		t.Fatal("a live invite was refused")
	}
	if code, _ := signInAs(t, s, h, ann, "s-ann", "once"); code != http.StatusOK {
		t.Fatalf("the first person was refused: %d", code)
	}
	// Bob's sign-in was started with the same code before Ann used it.
	s.challengeMu.Lock()
	s.challenges["s-bob"] = login.ChallengeBundle{SiteAID: "ESiteAID", Audience: "https://portal.example", Nonce: "nonce-s-bob",
		RequestedDisclosures: []string{"display_name"}, SessionToken: "s-bob", Expiry: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}
	s.challengeStatus["s-bob"]["invite_id"] = id
	bundle := s.challenges["s-bob"]
	s.challengeMu.Unlock()
	bob.RelayOOBI = nothingIsFetched(t).URL + "/oobi/" + bob.PairwiseAID
	a, err := hb.BuildAssertion(bob, &bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := postAssertion(t, s, "s-bob", a); code != http.StatusForbidden {
		t.Fatalf("a second person got in on a one-use invite: %d", code)
	}
	if _, in := membersOf(s)[bob.PairwiseAID]; in {
		t.Fatal("a second person was added on a one-use invite")
	}
	if got := s.challengeStatusOf("s-bob")["last_refusal"]; got != refusalInviteNotUsable {
		t.Errorf("the second person's page was told %q", got)
	}
	if n := len(s.assetHandler.Store.ListRequests(theWebsite)); n != 0 {
		t.Errorf("an invite-only asset kept %d requests", n)
	}
}

// A utility app made with no policy at all refuses a stranger, keeps their
// sign-in as a request naming the identifier that signed it, and lets them in
// once the owner approves it.
func TestASignInTheListRefusesAsksTheOwner(t *testing.T) {
	s := anAssetWithItsOwnList(t, "")
	h, ann, _ := theirAgent(t, 1000704)

	code, st := signInAs(t, s, h, ann, "s1", "")
	if code != http.StatusForbidden {
		t.Fatalf("somebody not on the list was let in: %d", code)
	}
	if st["last_refusal"] != refusalAskedToJoin {
		t.Errorf("the person's page was told %q", st["last_refusal"])
	}
	reqs := s.assetHandler.Store.ListRequests(theWebsite)
	if len(reqs) != 1 || reqs[0].PairwiseAID != ann.PairwiseAID || reqs[0].Status != "pending" || reqs[0].Name != "Alice" {
		t.Fatalf("the requests kept: %+v", reqs)
	}
	// Asking again keeps one request, not two.
	signInAs(t, s, h, ann, "s2", "")
	if again := s.assetHandler.Store.ListRequests(theWebsite); len(again) != 1 || again[0].AskedAgainAt == nil {
		t.Fatalf("asking again: %+v", again)
	}

	if code, body := answerRequest(t, s, theWebsite, reqs[0].ID, "approve", ""); code != http.StatusOK {
		t.Fatalf("the owner's approval was refused: %d %s", code, body)
	}
	if _, in := membersOf(s)[ann.PairwiseAID]; !in {
		t.Fatal("the approved person is not a member")
	}
	if code, _ := signInAs(t, s, h, ann, "s3", ""); code != http.StatusOK {
		t.Fatalf("an approved person was refused: %d", code)
	}
	if code, _ := answerRequest(t, s, theWebsite, reqs[0].ID, "approve", ""); code != http.StatusConflict {
		t.Errorf("approving twice answered %d, want 409", code)
	}
}

// A declined person is not added, and may ask again by signing in again.
func TestADeclinedPersonIsNotAdded(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentRequest)
	h, ann, _ := theirAgent(t, 1000705)
	signInAs(t, s, h, ann, "s1", "")
	reqs := s.assetHandler.Store.ListRequests(theWebsite)
	if code, _ := answerRequest(t, s, theWebsite, reqs[0].ID, "deny", ""); code != http.StatusOK {
		t.Fatalf("declining answered %d", code)
	}
	if len(membersOf(s)) != 0 {
		t.Fatal("a declined person was added")
	}
	if code, _ := answerRequest(t, s, theWebsite, reqs[0].ID, "approve", ""); code != http.StatusConflict {
		t.Errorf("approving a declined request answered %d, want 409", code)
	}
	signInAs(t, s, h, ann, "s2", "")
	pending := 0
	for _, r := range s.assetHandler.Store.ListRequests(theWebsite) {
		if r.Status == "pending" {
			pending++
		}
	}
	if pending != 1 {
		t.Errorf("signing in again after a decline left %d requests waiting, want 1", pending)
	}
}

// Nobody joins as somebody else. A third party cannot name another person's
// identifier: not by signing their own key over it, not by sending it to the
// approve route, and not through another asset's route.
func TestNobodyJoinsOrAsksAsSomebodyElse(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentRequest)
	s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "code", AssetID: theWebsite})
	if err := s.assetHandler.Store.UpsertAsset(asset.Asset{ID: "another", PairwiseAID: "EAnother", Policy: asset.EnrollmentPolicy{Mode: asset.EnrollmentRequest}}); err != nil {
		t.Fatal(err)
	}
	h, ann, _ := theirAgent(t, 1000706)
	hm, mallory, _ := theirAgent(t, 1000707)

	// Mallory takes Ann's sign-in words, naming Ann, and signs them with her own key.
	const token = "s-forged"
	bundle := login.ChallengeBundle{SiteAID: "ESiteAID", Audience: "https://portal.example", Nonce: "n",
		SessionToken: token, Expiry: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeStatus[token] = map[string]interface{}{"status": "pending"}
	s.challengeMu.Unlock()
	id, _, _ := s.inviteForNewSignIn(theWebsite, "code")
	s.keepInviteWithSignIn(token, id)
	ann.RelayOOBI = nothingIsFetched(t).URL + "/oobi/" + ann.PairwiseAID
	annsWords, err := h.BuildAssertion(ann, &bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	forged := *annsWords
	if err := login.SignAssertion(&forged, theirSeed(t, 1000707)); err != nil {
		t.Fatal(err)
	}
	if code, _ := postAssertion(t, s, token, &forged); code != http.StatusUnauthorized {
		t.Fatalf("an answer naming Ann, signed by Mallory, answered %d", code)
	}
	if len(membersOf(s)) != 0 || len(s.assetHandler.Store.ListRequests(theWebsite)) != 0 {
		t.Fatal("a forged answer added somebody or left a request")
	}
	if inv, _ := s.assetHandler.Store.GetInvite("code"); inv.UseCount != 0 {
		t.Fatal("a forged answer spent the invite")
	}

	// Mallory asks as herself, then the approval carries Ann's identifier.
	signInAs(t, s, hm, mallory, "s-mallory", "")
	reqs := s.assetHandler.Store.ListRequests(theWebsite)
	if len(reqs) != 1 {
		t.Fatalf("requests: %+v", reqs)
	}
	body, _ := json.Marshal(map[string]string{"pairwise_aid": ann.PairwiseAID})
	// Through another asset's route, the request is not found.
	if code, _ := answerRequest(t, s, "another", reqs[0].ID, "approve", string(body)); code != http.StatusNotFound {
		t.Errorf("another asset's route approved this asset's request: %d", code)
	}
	if code, _ := answerRequest(t, s, theWebsite, reqs[0].ID, "approve", string(body)); code != http.StatusOK {
		t.Fatalf("approval: %d", code)
	}
	got := membersOf(s)
	if _, in := got[ann.PairwiseAID]; in {
		t.Fatal("an identifier sent to the approve route was added")
	}
	if _, in := got[mallory.PairwiseAID]; !in || len(got) != 1 {
		t.Fatalf("the approval did not add exactly who signed the request: %v", got)
	}
}

// The routes an invite was redeemed on, and a request left on, now say how it
// is done, and add nobody.
func TestTheOldRoutesSayToSignIn(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentInvite)
	s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "code", AssetID: theWebsite, MaxUses: 1})
	r := chi.NewRouter()
	r.Post("/api/invites/{token}/redeem", s.handleRedeemBySigningIn)
	r.Post("/api/assets/{id}/requests", s.handleAskBySigningIn)
	for _, p := range []string{"/api/invites/code/redeem", "/api/assets/" + theWebsite + "/requests"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{"pairwise_aid":"EAnn"}`)))
		if w.Code != http.StatusGone || !strings.Contains(w.Body.String(), "signing in") {
			t.Errorf("%s answered %d %s", p, w.Code, w.Body.String())
		}
	}
	if inv, _ := s.assetHandler.Store.GetInvite("code"); inv.UseCount != 0 {
		t.Error("the old redeem route spent the invite")
	}
	if len(membersOf(s)) != 0 || len(s.assetHandler.Store.ListRequests(theWebsite)) != 0 {
		t.Error("an old route added somebody")
	}
}

// A sign-in can only be started with an invite for the asset it is to, and the
// invite's ID never reaches the page reading the sign-in's status.
func TestAnInviteIsCheckedWhenTheSignInStarts(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentInvite)
	s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "here", AssetID: theWebsite})
	s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "there", AssetID: "another"})
	if _, code, _ := s.inviteForNewSignIn(theWebsite, "there"); code != http.StatusBadRequest {
		t.Errorf("another asset's invite answered %d", code)
	}
	if _, code, _ := s.inviteForNewSignIn(theWebsite, "nonsense"); code != http.StatusBadRequest {
		t.Errorf("an unknown code answered %d", code)
	}
	id, code, _ := s.inviteForNewSignIn(theWebsite, "here")
	if code != 0 || id != enrolsecret.Digest("here") {
		t.Fatalf("a live invite: %q %d", id, code)
	}
	s.challengeStatus["s"] = map[string]interface{}{"status": "pending"}
	s.keepInviteWithSignIn("s", id)
	w := httptest.NewRecorder()
	r := chi.NewRouter()
	r.Get("/api/login/challenge/{token}/status", s.handleChallengeStatus)
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/login/challenge/s/status", nil))
	if strings.Contains(w.Body.String(), "invite") {
		t.Errorf("the status shows the invite: %s", w.Body.String())
	}
}

// A sign-in started with an invite that a later check of the sign-in refuses
// adds nobody and spends nothing: here an installed app's key the core never
// proved for this sign-in, refused after the invite was redeemed.
func TestAnInviteRedeemedForARefusedSignInIsGivenBack(t *testing.T) {
	s := anAssetWithItsOwnList(t, asset.EnrollmentInvite)
	if err := s.assetHandler.Store.CreateInvite(asset.AssetInvite{Token: "for-ann", AssetID: theWebsite, MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	h, ann, _ := theirAgent(t, 1000711)
	token := "s-installed"
	bundle := login.ChallengeBundle{
		SiteAID: "ESiteAID", Audience: "https://portal.example", Nonce: "nonce-" + token,
		SessionToken: token, BrowserKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", FrontEnd: login.FrontEndInstalledApp,
		Expiry: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	s.challengeMu.Lock()
	s.challenges[token] = bundle
	s.challengeStatus[token] = map[string]interface{}{"status": "pending"}
	s.challengeMu.Unlock()
	id, code, msg := s.inviteForNewSignIn(theWebsite, "for-ann")
	if code != 0 {
		t.Fatalf("the invite was refused at the start: %d %s", code, msg)
	}
	if err := s.keepInviteWithSignIn(token, id); err != nil {
		t.Fatal(err)
	}
	ann.RelayOOBI = nothingIsFetched(t).URL + "/oobi/" + ann.PairwiseAID
	a, err := h.BuildAssertion(ann, &bundle, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := postAssertion(t, s, token, a); got == http.StatusOK {
		t.Fatal("a sign-in with an unproved installed-app key was accepted")
	}
	if st := s.challengeStatusOf(token); st["reason"] != "the installed app's key was not proved for this sign-in" {
		t.Fatalf("refused for another reason, before the invite was used: %v", st)
	}
	if len(membersOf(s)) != 0 {
		t.Errorf("a refused sign-in left a member: %v", membersOf(s))
	}
	if inv, _ := s.assetHandler.Store.GetInvite("for-ann"); inv.UseCount != 0 {
		t.Errorf("the invite stayed used %d times", inv.UseCount)
	}
}
