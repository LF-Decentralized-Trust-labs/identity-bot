package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
)

// assetThatMaySign finds the asset a page or a server asks this Identity Agent to sign as, and
// refuses what cannot: an asset that is not there, one waiting for its delegator's approval, one with no
// signing key, and a page that is not the asset's own. It returns the audience a request from a page is
// for: the page's own origin. Shared by the sign-in and the statement Ask, so the two cannot differ
// on which page may ask.
func (s *CoreServer) assetThatMaySign(assetID, audience, askedFrom string) (found *asset.Asset, aud string, errCode int, errMsg string) {
	if s.assetHandler == nil || s.KeriDriver == nil {
		return nil, "", http.StatusServiceUnavailable, "asset or keri driver not available"
	}
	assets, err := s.assetHandler.Store.ListAssets()
	if err != nil {
		return nil, "", http.StatusInternalServerError, "asset store unreadable: " + err.Error()
	}
	for _, a := range assets {
		if a.ID == assetID {
			aa := a
			found = &aa
			break
		}
	}
	if found == nil {
		return nil, "", http.StatusNotFound, "asset not found"
	}
	if found.ApprovalPending {
		return nil, "", http.StatusConflict, "this asset is waiting for the device that holds the identity's key to approve it, so it cannot sign anything yet"
	}
	if !found.HasKey() {
		return nil, "", http.StatusConflict, "asset has no signing key (re-create the asset to provision one)"
	}

	if askedFrom != "" {
		if askedFrom == "null" {
			return nil, "", http.StatusBadRequest, "this page has no origin to sign in to"
		}
		if audience != "" && audience != askedFrom {
			return nil, "", http.StatusBadRequest, "a page signs in to its own origin only"
		}
		audience = askedFrom
		if found.Origin != "" && !sameOrigin(found.Origin, askedFrom) {
			return nil, "", http.StatusForbidden, "this website asset is not for this page"
		}
	}

	return found, audience, 0, ""
}

// createSignedAssetChallenge builds, signs, and stores a login challenge bundle for an
// asset, returning the session token + the QR/bundle URL. errCode==0 means success;
// otherwise (errCode, errMsg) is an HTTP error to surface. Shared by the native
// /api/login/challenge endpoint and the widget-compatible /api/login/session endpoint.
//
// askedFrom is the origin of the web page that asked, from the Origin header its
// browser sent, or "" when a server asked. A page cannot choose its Origin, so
// it is the audience: a sign-in asked for from a page is for that page and no
// other, and an asset that names the origin of its website is not signed in to
// from any other page.
//
// frontEnd is the kind of front end the sign-in is for, which a utility app
// admits only by the rules in refuseFrontEnd. installedAppKey is true only
// when the core has verified a hardware attestation of an installed app's own
// key (startFrontEndKeySignIn). The public routes cannot prove that, so they
// pass false and an installed_app sign-in there is refused: without the proof
// it is a bearer QR sign-in nothing tells from a browser's.
func (s *CoreServer) createSignedAssetChallenge(assetID, audience, askedFrom string, disclosures []string, browserKey, frontEnd, publicURL string, installedAppKey bool) (sessionToken, qrURL string, errCode int, errMsg string) {
	return s.createSignedAssetChallengeOn(assetID, audience, askedFrom, disclosures, browserKey, frontEnd, publicURL, installedAppKey, nil)
}

// createSignedAssetChallengeOn is createSignedAssetChallenge for a sign-in
// whose installed app's key the core proved: device is what the proof
// established (the platform) and what the installed app calls its device, and
// both go into the signed challenge so the person's consent can name the
// device. It is nil for every other sign-in, and is used only with an
// installedAppKey the core itself verified.
func (s *CoreServer) createSignedAssetChallengeOn(assetID, audience, askedFrom string, disclosures []string, browserKey, frontEnd, publicURL string, installedAppKey bool, device *installedAppFact) (sessionToken, qrURL string, errCode int, errMsg string) {
	found, audience, errCode, errMsg := s.assetThatMaySign(assetID, audience, askedFrom)
	if errCode != 0 {
		return "", "", errCode, errMsg
	}

	// A utility app is reached only by a front end it offers and its owner has
	// not switched off; this is the owner's Identity Agent's to enforce, and
	// the app's back end is never asked (ADR-072 §3).
	frontEnd, code, why := refuseFrontEnd(*found, frontEnd, browserKey, askedFrom != "", installedAppKey)
	if code != 0 {
		return "", "", code, why
	}

	// A sign-in for a browser's key names its thumbprint in the signed
	// challenge, so the person's approval is for that key (ADR-066).
	if browserKey != "" {
		if err := login.CheckBrowserKeyThumbprint(browserKey); err != nil {
			return "", "", http.StatusBadRequest, err.Error()
		}
	}

	nonceB := make([]byte, 32)
	rand.Read(nonceB)
	sessB := make([]byte, 16)
	rand.Read(sessB)
	sessionToken = hex.EncodeToString(sessB)

	// An asset whose own member list decides asks for a name, so an owner
	// letting somebody in from a request has a name to go by (it is the
	// person's to share, and nothing checks it). Members already let in are
	// asked too, since the asset cannot tell who is signing in until they
	// answer; a person may decline to give it.
	if usesOwnMemberList(*found) && !containsString(disclosures, "display_name") {
		disclosures = append(append([]string(nil), disclosures...), "display_name")
	}

	// A credential-gated asset asks the signer to present the required ACDC.
	var reqCreds []login.RequestedCredential
	if found.Policy.RequiredCredSchema != "" {
		reqCreds = append(reqCreds, login.RequestedCredential{
			SchemaSAID: found.Policy.RequiredCredSchema,
			Required:   true,
		})
	}

	bundle := login.ChallengeBundle{
		V:                    "ASK1",
		T:                    1,
		SiteAID:              found.PairwiseAID,
		SiteOOBI:             fmt.Sprintf("%s/public/oobi/%s", publicURL, found.PairwiseAID),
		Audience:             audience,
		Nonce:                base64.RawURLEncoding.EncodeToString(nonceB),
		Dt:                   time.Now().UTC().Format(time.RFC3339),
		Expiry:               time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		RequestedDisclosures: disclosures,
		RequestedCredentials: reqCreds,
		CallbackURL:          fmt.Sprintf("%s/api/login/callback", publicURL),
		SessionToken:         sessionToken,
		BrowserKey:           browserKey,
		FrontEnd:             frontEnd,
		RelayID:              found.RelayID,
		BackEnd:              found.BackEnd,
	}
	// Only a key the hardware proved names a device: the platform is the
	// proof's, not the request's. A key held in software (ADR-072 Amendment 17)
	// proves no device, so its challenge names none, platform or name.
	if device != nil && installedAppKey && frontEnd == asset.FrontEndInstalledApp {
		platform, ok := signedDevicePlatform(*device)
		if !ok {
			// A TPM proof that records no chip class speaks for no one, so it is
			// not shown to the person either.
			return "", "", http.StatusForbidden, "this device's security chip is of no known kind, so it cannot sign in"
		}
		if platform != "" {
			bundle.DevicePlatform = platform
			bundle.DeviceName = device.DeviceName
		}
	}
	// Membership-gated asset: anchor the relationship to the asset's CONTROLLER
	// (its delegator — an organization or an individual), not the per-asset AID,
	// so the signer presents the same constant pairwise it enrolled with
	// (signer enrolment / add_employee) — "prove you're the identity the controller
	// already knows" instead of creating a fresh per-site account. The scanner
	// independently verifies the delegation (the asset's dip event) before
	// honoring the anchor.
	//
	// A person's key with a delegated asset is made from its delegator's
	// identifier whatever the asset asks, because the scanner reads that from
	// the asset's own log (the key derivation contract, purpose 2). So the
	// delegator's introduction always goes with a delegated asset's challenge:
	// without it the scanner cannot verify the delegation and refuses.
	if found.DelegatorAID != "" {
		bundle.RelationshipAnchorOOBI = fmt.Sprintf("%s/public/oobi/%s", publicURL, found.DelegatorAID)
		if src := found.Policy.MembershipSource; src != "" && src != "asset" {
			bundle.RelationshipAnchorAID = found.DelegatorAID
		}
	}
	seed, derr := asset.AssetSigningSeed(s.DataDir, *found)
	if derr != nil {
		return "", "", http.StatusInternalServerError, "asset seed: " + derr.Error()
	}
	if err := login.SignChallengeForAsset(&bundle, seed); err != nil {
		return "", "", http.StatusInternalServerError, "sign failed: " + err.Error()
	}

	s.challengeMu.Lock()
	if s.challenges == nil {
		s.challenges = make(map[string]login.ChallengeBundle)
	}
	if s.challengeStatus == nil {
		s.challengeStatus = make(map[string]map[string]interface{})
	}
	// Results nobody collected within their window are forgotten first. A
	// failure to record that is not a reason to refuse a new sign-in; the
	// tick tries again.
	if _, err := s.forgetUncollectedResultsLocked(time.Now()); err != nil {
		log.Printf("[identity-agent-core] could not forget uncollected sign-in results: %v", err)
	}
	if len(s.challenges) > 1000 {
		for k := range s.challenges {
			delete(s.challenges, k)
			delete(s.challengeStatus, k)
			delete(s.challengeCollector, k)
			break
		}
	}
	s.challenges[sessionToken] = bundle
	pending := map[string]interface{}{"status": "pending"}
	if askedFrom != "" {
		// Remembered with the sign-in, because only a page with no back end
		// is handed the assertion (see handleLoginSessionStatus).
		pending["asked_from_page"] = true
	}
	s.challengeStatus[sessionToken] = pending
	if err := s.saveChallengeStateLocked(); err != nil {
		// Fail closed: a sign-in the agent cannot record is one a restart
		// forgets, along with whether it was answered.
		delete(s.challenges, sessionToken)
		delete(s.challengeStatus, sessionToken)
		s.challengeMu.Unlock()
		log.Printf("[identity-agent-core] refusing to start a sign-in: %v", err)
		return "", "", http.StatusInternalServerError, "could not record the sign-in"
	}
	s.challengeMu.Unlock()

	return sessionToken, fmt.Sprintf("%s/i/%s", publicURL, sessionToken), 0, ""
}

// mountLoginWidgetRoutes mounts the login-web SignInButton-compatible endpoints. The widget
// is configured with sessionEndpoint = {orgIA}/api/login/session/{asset_id}; it POSTs to
// create a session and polls {sessionEndpoint}/{token}. This lets the unmodified SDK widget
// drop onto any site pointed at an Identity Agent (the relying party) + an asset id — no per-site backend.
func (s *CoreServer) mountLoginWidgetRoutes(r chi.Router) {
	r.Options("/api/login/session/{asset_id}", corsPreflight)
	r.Options("/api/login/session/{asset_id}/{token}", corsPreflight)
	r.Post("/api/login/session/{asset_id}", s.handleCreateLoginSession)
	r.Get("/api/login/session/{asset_id}/{token}", s.handleLoginSessionStatus)
	s.mountStatementRoutes(r)
	s.mountOwnerControlRoutes(r)
	s.mountOwnerConsentRoutes(r)
}

const scoreCannotBeAsked = "this website requires an identity level, and no identity level service provider is connected to confirm one"

// askedScore is the score a website asks for when it starts a sign-in, in each
// spelling a website uses. It is read only to refuse a required one: a sign-in
// started here cannot ask for a score yet, and says so rather than leaving it out.
type askedScore struct {
	RequestScore        json.RawMessage `json:"requestScore"`
	RequestedScore      json.RawMessage `json:"requestedScore"`
	RequestedScoreSnake json.RawMessage `json:"requested_score"`
}

// required says whether a score is required. A request that cannot be read
// counts as one, and so does a "required" that is no boolean.
func (a askedScore) required() bool {
	for _, raw := range []json.RawMessage{a.RequestScore, a.RequestedScore, a.RequestedScoreSnake} {
		if len(raw) == 0 || string(raw) == "null" || string(raw) == "false" {
			continue
		}
		var asked struct {
			Required interface{} `json:"required"`
		}
		if json.Unmarshal(raw, &asked) != nil || (asked.Required != nil && asked.Required != false) {
			return true
		}
	}
	return false
}

// POST /api/login/session/{asset_id} — create a login session (SignInButton-compatible).
func (s *CoreServer) handleCreateLoginSession(w http.ResponseWriter, r *http.Request) {
	corsHeaders(w)
	assetID := chi.URLParam(r, "asset_id")
	var body struct {
		RequestDisclosures []string `json:"requestDisclosures"`
		Audience           string   `json:"audience"`
		BrowserKey         string   `json:"browserKey"`
		FrontEnd           string   `json:"frontEnd"`
		// Invite is the code of an invite the person was given; signing in
		// with it adds them (a_sign_in_asks_to_join.go).
		Invite string `json:"invite"`
		askedScore
	}
	// An empty body asks for nothing in particular. One that cannot be read is
	// refused: whatever it asks for would be left out.
	raw, err := boundedread.All(r.Body, maxSignInStart)
	if err == nil && len(bytes.TrimSpace(raw)) > 0 {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		http.Error(w, "bad json", boundedread.Status(err))
		return
	}
	if body.required() {
		http.Error(w, scoreCannotBeAsked, http.StatusBadRequest)
		return
	}
	inviteID, code, msg := s.inviteForNewSignIn(assetID, body.Invite)
	if code != 0 {
		http.Error(w, msg, code)
		return
	}
	token, qrURL, code, msg := s.createSignedAssetChallenge(assetID, body.Audience, r.Header.Get("Origin"), body.RequestDisclosures, body.BrowserKey, body.FrontEnd, s.getPublicURL(r), false)
	if code != 0 {
		http.Error(w, msg, code)
		return
	}
	if err := s.keepInviteWithSignIn(token, inviteID); err != nil {
		http.Error(w, "could not start a login", http.StatusInternalServerError)
		return
	}
	secret, serr := s.mintCollectorSecret(token)
	if serr != nil {
		http.Error(w, "could not start a login", http.StatusInternalServerError)
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]string{
		"session_token":   token,
		"relay_or_qr_url": qrURL,
		// Held by the browser that started this, and by nothing else.
		// Required to read who signed in. Never put it in a link or a QR code.
		"collector_secret": secret,
	})
}

// GET /api/login/session/{asset_id}/{token} — poll session state (SignInButton-compatible).
// Maps the internal challenge status to the SDK's state vocabulary.
//
// WHETHER somebody signed in is not the same secret as WHO. The session token
// travels in the QR code, so anybody who photographs a sign-in screen holds it.
// They may learn that the sign-in finished — the browser polling from the page
// needs that much to hand off to its own backend, and it reveals nothing about
// the person. They may not learn the identifier, the disclosures or the role,
// which are released only against the collector secret handed once to whoever
// created the session.
func (s *CoreServer) handleLoginSessionStatus(w http.ResponseWriter, r *http.Request) {
	corsHeaders(w)
	token := chi.URLParam(r, "token")
	offered := r.Header.Get("X-Collector-Secret")
	if offered == "" {
		offered = r.URL.Query().Get("collector")
	}

	st, bound, held, cerr := s.collectSignIn(token, offered, time.Now())
	if cerr != nil {
		http.Error(w, "could not read this sign-in", http.StatusInternalServerError)
		return
	}
	// A session created before this existed has nothing to check against, and
	// refusing it would break sign-ins already in flight across an upgrade.
	mayCollect := !bound || held

	resp := map[string]interface{}{"state": "connecting"}
	if st != nil {
		switch st["status"] {
		case "pending":
			// An answer was refused and the sign-in is still open: tell the
			// person's page why, so they can fix it and try again. The reason
			// can name the policy that refused, so it is held to the same
			// standard as the identity. A session with no collector secret has
			// nobody to show it to: whoever holds the token would read it.
			if reason, ok := st["last_refusal"].(string); ok && bound && held {
				resp["last_refusal"] = reason
			}
		case "complete":
			resp["state"] = "verified"
			if !mayCollect {
				// Say so rather than looking like a sign-in that carried no
				// identity, which is what a caller that has lost its secret
				// would otherwise conclude.
				resp["identity_withheld"] = true
				break
			}
			if st["released"] == true {
				// Collected already, or not collected in time: forgotten.
				resp["identity_withheld"] = true
				break
			}
			if p, ok := st["pairwise_aid"].(string); ok {
				resp["app_session_token"] = p
			}
			if d, ok := st["disclosures"]; ok {
				resp["disclosures"] = d
			}
			// What a page with no back end of its own checks the answer
			// against: the assertion, and the nonce and site of the
			// challenge it answers. Released with the identity, once, and
			// only when the sign-in was started from a page. A collector that
			// is a page is any script in it, so the assertion is kept only if it
			// names its credentials by digest (ADR-071, see handleLoginCallback);
			// a server that asked keeps what it always had.
			if a, ok := st["assertion"].(string); ok && held && st["asked_from_page"] == true {
				resp["assertion"] = a
				resp["nonce"] = st["nonce"]
				resp["site_aid"] = st["site_aid"]
			}
			// The browser key the verified assertion repeated (ADR-066): released
			// to the collector only, like who signed in.
			if bk, ok := st["browser_key"].(string); ok {
				resp["browser_key"] = bk
			}
			if fe, ok := st["front_end"].(string); ok {
				resp["front_end"] = fe
			}
			// How an installed app's key was established (ADR-072 Amendment 17).
			if g, ok := st["key_grade"].(string); ok {
				resp["key_grade"] = g
			}
			// Membership-admitted logins: who the admitting roster says this is
			// (e.g. role + display_name), so the RP needs no org-internal lookups.
			if mi, ok := st["member_info"]; ok {
				resp["member_info"] = mi
			}
		case "denied":
			resp["state"] = "declined"
			// A refusal reason can name the policy that refused, so it is held
			// to the same standard as the identity.
			if reason, ok := st["reason"].(string); ok && mayCollect {
				resp["reason"] = reason
			}
		}
	}
	jsonreply.Write(w, http.StatusOK, resp)
}

func corsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Collector-Secret")
}

func corsPreflight(w http.ResponseWriter, r *http.Request) {
	corsHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

// sameOrigin says whether two addresses as they were typed or received are the
// same, ignoring case, surrounding space and a trailing slash. Either may have
// a path, as an address behind a relay does, so it is not held to an origin's
// one spelling (endpointrecord.CheckOrigin), which has none.
func sameOrigin(a, b string) bool {
	norm := func(o string) string { return strings.ToLower(strings.TrimRight(strings.TrimSpace(o), "/")) }
	return a != "" && norm(a) == norm(b)
}

// signedDevicePlatform is the platform a proved key's challenge names. A TPM
// whose endorsement key a virtual or cloud TPM's issuer certified (its owner
// opted in to those) is named as one, so the person's consent can say that
// whoever runs its host can read the key, rather than "a computer". A TPM's
// key is named only for a class the proof recorded: false for one with none,
// which fails closed rather than reading as a physical chip. A key held in
// software names no device ("", true): nothing proved one. Any other platform
// is false, so a platform the person's Identity Agent does not know
// (login.CheckDevice) is never signed into a challenge it would refuse.
func signedDevicePlatform(f installedAppFact) (string, bool) {
	switch f.Platform {
	case PlatformSoftware:
		return "", true
	case login.DeviceAndroid, login.DeviceApple:
		return f.Platform, true
	case login.DeviceTPM:
	default:
		return "", false
	}
	switch f.EKClass {
	case secureenclave.TPMClassVirtual:
		return login.DeviceVirtualTPM, true
	case secureenclave.TPMClassPhysical:
		return login.DeviceTPM, true
	}
	return "", false
}
