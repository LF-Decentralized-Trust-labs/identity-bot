package login

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"

	keri "github.com/grapeid/keri-go"
)

// loadRelationshipSeed makes the relationship's key in force again from the
// protected root: from the party's identifier and the instance for a
// relationship of the key derivation contract, from its index for one of the
// earlier scheme. No relationship keeps a secret of its own.
func loadRelationshipSeed(h *Handler, rel *SiteRelationship) ([]byte, error) {
	return relationshipSeedAt(h, rel, 0)
}

// relationshipSeedAt is the relationship's key of generation.
func relationshipSeedAt(h *Handler, rel *SiteRelationship, generation uint32) ([]byte, error) {
	if rel == nil || h == nil || h.dataDir == "" {
		return nil, fmt.Errorf("no relationship, or nowhere to read a root seed from")
	}
	root, err := secureenclave.LoadRootSeed(h.dataDir)
	if err != nil {
		return nil, err
	}
	if rel.Scheme >= 1 {
		key, err := namedPartyKey(root, partyOfRelationship(rel), rel.Instance, generation)
		if err != nil {
			return nil, err
		}
		return key.Seed(), nil
	}
	if rel.RelationshipIndex > 0 {
		return backup.DerivePairwiseSeed(root, rel.RelationshipIndex, int(generation))
	}
	return nil, fmt.Errorf("no key can be made for relationship %s: it has neither a scheme nor an index", rel.PairwiseAID)
}

type Handler struct {
	Store   *RelationshipStore
	Pending *PendingStore
	// InstalledApps is the person's own record of the installed-app sign-ins they approved.
	InstalledApps *InstalledAppSignInStore
	// BrowserSignIns is the person's own record of the browser sign-ins they approved at utility apps.
	BrowserSignIns *InstalledAppSignInStore
	KeriDriver     drivers.KeriEngine
	DevRelay       string
	HTTPClient     *http.Client
	// PeerClient, when set, is the client for a call to rawURL, an address a site
	// supplied (its challenge, callback, introductions and registry). The server
	// sets it to the guarded client; unset, HTTPClient is used.
	PeerClient     func(rawURL string) *http.Client
	TrustGate      *secureenclave.TrustGate
	dataDir        string // for secure relationship seed storage (never put raw seeds in main JSON)
	OnLoginPending func(LoginPreviewResponse)
	// HeldCredentials returns the ACDCs this agent holds, so a credential-gated
	// login can present a matching one. Wired by the server from the data store;
	// nil in contexts without a credential store (then nothing is presented).
	HeldCredentials func() []PresentedCredential
}

// presentCredentials selects held ACDCs that satisfy the bundle's requested
// credentials (matched by schema SAID), to embed in the assertion.
func (h *Handler) presentCredentials(bundle *ChallengeBundle) []interface{} {
	out := []interface{}{}
	if len(bundle.RequestedCredentials) == 0 || h == nil || h.HeldCredentials == nil {
		return out
	}
	held := h.HeldCredentials()
	for _, rc := range bundle.RequestedCredentials {
		for _, c := range held {
			if c.SchemaSAID == rc.SchemaSAID && isCredentialUsable(c.Status) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// presentedHeld is presentCredentials with each credential as its struct.
func (h *Handler) presentedHeld(bundle *ChallengeBundle) []PresentedCredential {
	var out []PresentedCredential
	for _, c := range h.presentCredentials(bundle) {
		if pc, ok := c.(PresentedCredential); ok {
			out = append(out, pc)
		}
	}
	return out
}

// credentialDigests are what an assertion signs of the credentials it presents
// (ADR-071): the SAID of each, never the credential.
func credentialDigests(creds []PresentedCredential) []interface{} {
	out := make([]interface{}, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.SAID)
	}
	return out
}

// isCredentialUsable treats an empty/issued/valid status as presentable; a
// revoked/expired credential is never presented.
func isCredentialUsable(status string) bool {
	switch status {
	case "", "issued", "valid", "active":
		return true
	default:
		return false
	}
}

func NewHandler(dataDir string, keri drivers.KeriEngine) (*Handler, error) {
	store, err := NewRelationshipStore(dataDir)
	if err != nil {
		return nil, err
	}
	apps, err := NewInstalledAppSignInStore(dataDir)
	if err != nil {
		return nil, err
	}
	browsers, err := NewBrowserSignInStore(dataDir)
	if err != nil {
		return nil, err
	}
	relay := OwnerRelayURL()
	return &Handler{
		InstalledApps:  apps,
		BrowserSignIns: browsers,
		Store:          store,
		Pending:        NewPendingStore(),
		KeriDriver:     keri,
		DevRelay:       relay,
		HTTPClient:     &http.Client{Timeout: 15 * time.Second},
		dataDir:        dataDir,
	}, nil
}

// OwnerRelayURL is the relay the owner configured for this agent: IA_RELAY_URL,
// else IA_DEV_RELAY_URL, else the development relay on this machine. It is the
// owner's own setting, so a call to it is never a stranger's choice of address.
func OwnerRelayURL() string {
	if v := os.Getenv("IA_RELAY_URL"); v != "" {
		return v
	}
	if v := os.Getenv("IA_DEV_RELAY_URL"); v != "" {
		return v
	}
	return "http://127.0.0.1:8765"
}

// peerClient is the client for a call to rawURL, an address a site chose.
func (h *Handler) peerClient(rawURL string) *http.Client {
	if h.PeerClient != nil {
		return h.PeerClient(rawURL)
	}
	return h.HTTPClient
}

func (h *Handler) fetchChallengeBundle(rpBase, sessionToken string) (*ChallengeBundle, error) {
	// Minimal Ask pointer (the login contract §5.2 / the shared module): {origin}/i/{token}.
	url := fmt.Sprintf("%s/i/%s", trimSlash(rpBase), sessionToken)
	resp, err := h.peerClient(url).Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b := boundedread.Snippet(resp.Body)
		return nil, fmt.Errorf("bundle fetch %d: %s", resp.StatusCode, b)
	}
	body, err := boundedread.All(resp.Body, boundedread.Document)
	if err != nil {
		return nil, err
	}
	bundle, err := ReadChallengeBundle(body)
	if err != nil {
		return nil, err
	}
	return &bundle, nil
}

// verifyDelegationAnchor checks that the challenge's site is genuinely
// DELEGATED by the identity it names as the relationship's anchor, from the
// site's own verified log and the delegator's.
//
// The site's log must open with a delegated inception for exactly this site
// naming the anchor as delegator, read from the bytes that were verified
// (site), not from a second fetch nobody checked. And the anchor's own log,
// verified the same way, must carry the seal approving that inception
// (keri.ValidateDelegation). A delegated inception only claims a delegator;
// the delegator's seal is the approval. Without it, any site could write
// "delegated by" the organisation into its own inception and be handed the
// organisation's members' identities.
func (h *Handler) verifyDelegationAnchor(bundle *ChallengeBundle, site VerifiedIdentity) error {
	if len(site.RawEvents) == 0 {
		return fmt.Errorf("the site's log was not verified, so its delegation cannot be read")
	}
	icp, err := keri.ParseEvent(site.RawEvents[0])
	if err != nil {
		return fmt.Errorf("the site's inception does not parse: %w", err)
	}
	if icp.Ilk != "dip" {
		return fmt.Errorf("site inception is %q, not a delegated inception", icp.Ilk)
	}
	if icp.Identifier != bundle.SiteAID {
		return fmt.Errorf("inception AID %q does not match site AID", icp.Identifier)
	}
	if icp.Delegator != bundle.RelationshipAnchorAID {
		return fmt.Errorf("site is delegated by %q, not the claimed anchor %q", icp.Delegator, bundle.RelationshipAnchorAID)
	}
	if bundle.RelationshipAnchorOOBI == "" {
		return fmt.Errorf("the challenge names no introduction for %s, so its approval of the site cannot be checked",
			bundle.RelationshipAnchorAID)
	}
	// Read as the key now in force, not only as "what the log once signed".
	// A key the delegator has since rotated away can still sign a NEW approval
	// on a branch made from the shorter log, and that branch validates. What
	// stops it is the witnesses: they saw the rotation and will not receipt a
	// second event at the same place. So a delegator that names witnesses must
	// show their receipts on every event, the approving seal included. One
	// that names none cannot rotate at all (unprovableRotation).
	delegator, err := identityFromOOBI(h.peerClient(bundle.RelationshipAnchorOOBI), bundle.RelationshipAnchorOOBI, bundle.RelationshipAnchorAID, true)
	if err != nil {
		return fmt.Errorf("the delegator's log does not establish it: %w", err)
	}
	if delegator.NamesWitnesses && !delegator.Witnessed {
		return fmt.Errorf("%s names witnesses, but its introduction does not show their receipts on every "+
			"event, so its approval of this site could have been signed by a key it has since retired",
			bundle.RelationshipAnchorAID)
	}
	if err := keri.ValidateDelegation(site.RawEvents[0], delegator.RawEvents); err != nil {
		return fmt.Errorf("the delegator never approved this site: %w", err)
	}
	return nil
}

// verifyChallengeSig checks the challenge against the site's key from its own
// verified log, and returns that verified identity so nothing about the site
// is fetched and read a second time.
func (h *Handler) verifyChallengeSig(bundle *ChallengeBundle) (bool, VerifiedIdentity, error) {
	if bundle.Sig == "" {
		return false, VerifiedIdentity{}, fmt.Errorf("challenge missing sig")
	}
	body := canonicalChallengeBody(*bundle)
	site, err := h.resolveSite(bundle.SiteOOBI, bundle.SiteAID)
	if err != nil {
		return false, VerifiedIdentity{}, err
	}
	ok, err := verifyUTF8(body, bundle.Sig, site.Key)
	return ok, site, err
}

// resolveSiteKey is the site's signing key, taken from the site's own key log
// at its introduction, which must validate and derive the site's identifier
// (KeyFromOOBI). With no introduction named, the development relay's is used.
func (h *Handler) resolveSiteKey(siteOOBI, siteAID string) ([]byte, error) {
	site, err := h.resolveSite(siteOOBI, siteAID)
	if err != nil {
		return nil, err
	}
	return site.Key, nil
}

func (h *Handler) resolveSite(siteOOBI, siteAID string) (VerifiedIdentity, error) {
	oobi := siteOOBI
	if oobi == "" {
		oobi = OOBIFor(h.DevRelay, siteAID)
	}
	return IdentityFromOOBI(h.peerClient(oobi), oobi, siteAID)
}

// GetOrCreateRelationship is the person's relationship with a verified party,
// made now if there is none.
func (h *Handler) GetOrCreateRelationship(party VerifiedParty, bundle *ChallengeBundle) (*SiteRelationship, error) {
	return h.getOrCreateRelationship(party, bundle)
}

// RelationshipSeed returns the pairwise Ed25519 seed for local signing, made
// again from the root (the AID is the handle; no secret is kept with it).
func (h *Handler) RelationshipSeed(rel *SiteRelationship) ([]byte, error) {
	return loadRelationshipSeed(h, rel)
}

// RelationshipWith is the relationship already kept with a verified party.
func (h *Handler) RelationshipWith(party VerifiedParty) (SiteRelationship, bool) {
	return h.Store.Get(party.context)
}

// getOrCreateRelationship is the relationship kept under the party's
// identifier, or a new one: its keys made from that identifier at the next
// instance (purpose 2 of the key derivation contract), and its founding event
// the one the contract fixes, committing to a post-quantum key beside the
// classical one. The words alone find it again, given the party's identifier.
func (h *Handler) getOrCreateRelationship(party VerifiedParty, bundle *ChallengeBundle) (*SiteRelationship, error) {
	if rel, ok := h.Store.Get(party.context); ok {
		return &rel, nil
	}
	// Read, never made: where no root seed is stored there is no key to make
	// a relationship from (secureenclave.ErrNoRootSeed).
	rootSeed, rerr := secureenclave.LoadRootSeed(h.dataDir)
	if rerr != nil {
		return nil, rerr
	}
	instance := h.Store.NextInstance(party.context)
	founding, err := namedPartyFounding(rootSeed, party, instance)
	if err != nil {
		return nil, fmt.Errorf("the relationship with %s could not be founded: %w", party.context, err)
	}

	relayBase := ""
	if bundle != nil {
		relayBase = h.relayBaseFromOOBI(bundle.SiteOOBI)
	}
	if relayBase == "" {
		relayBase = h.DevRelay
	}
	rel := SiteRelationship{
		SiteAID:      party.context,
		PairwiseAID:  founding.Identifier,
		RelayOOBI:    h.Store.DevRelayOOBI(founding.Identifier, relayBase),
		DisplayName:  "IA User",
		Email:        "user@identity.agent",
		Scheme:       1,
		Instance:     instance,
		InceptionB64: base64.StdEncoding.EncodeToString(founding.Raw),
	}
	if err := h.Store.Put(rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// BuildAssertion signs a login assertion (exported for OIDC adapter).
// The assertion names the credentials it presents by digest only (ADR-071).
func (h *Handler) BuildAssertion(rel *SiteRelationship, bundle *ChallengeBundle, customData map[string]interface{}) (*Assertion, error) {
	a, _, err := h.buildAssertionWithCredentials(rel, bundle, customData)
	return a, err
}

// BuildAssertionWithCredentials is BuildAssertion that also returns the full
// credentials the assertion names, for whoever is entitled to them: the
// website owner's Identity Agent through the callback, or an OIDC relying
// party through its token.
func (h *Handler) BuildAssertionWithCredentials(rel *SiteRelationship, bundle *ChallengeBundle, customData map[string]interface{}) (*Assertion, []PresentedCredential, error) {
	return h.buildAssertionWithCredentials(rel, bundle, customData)
}

func (h *Handler) buildAssertionWithCredentials(rel *SiteRelationship, bundle *ChallengeBundle, customData map[string]interface{}) (*Assertion, []PresentedCredential, error) {
	// Nothing measures a score yet, so a site that requires one is sent no signed
	// answer, on whichever route it asked. The person reads this sentence.
	if bundle.RequestedScore != nil && bundle.RequestedScore.Required {
		return nil, nil, errors.New("no sign-in was sent: this site requires a score, and your Identity Agent has none, because nobody has measured one")
	}
	seed, err := loadRelationshipSeed(h, rel)
	if err != nil {
		return nil, nil, err
	}
	disclosures := map[string]string{}
	for _, field := range bundle.RequestedDisclosures {
		switch field {
		case "display_name":
			disclosures[field] = rel.DisplayName
		case "email":
			disclosures[field] = rel.Email
		default:
			disclosures[field] = "granted"
		}
	}
	keyLog, err := h.relationshipKeyLog(rel, seed)
	if err != nil {
		return nil, nil, err
	}
	if customData != nil {
		if customData, err = asAReaderWritesIt(customData); err != nil {
			return nil, nil, err
		}
	}
	held := h.presentedHeld(bundle)
	a := Assertion{
		V:                   "IALOGIN10JSON",
		T:                   "login-assertion",
		I:                   rel.PairwiseAID,
		RelationshipAIDOOBI: rel.RelayOOBI,
		Audience:            bundle.Audience,
		Nonce:               bundle.Nonce,
		Dt:                  rfc3339UTC(time.Now()),
		Disclosures:         disclosures,
		PresentedACDCs:      credentialDigests(held),
		CustomData:          customData,
		PKEL:                keyLog,
		SiteAID:             bundle.SiteAID,
		BrowserKey:          bundle.BrowserKey,
		FrontEnd:            bundle.FrontEnd,
	}
	if err := SignAssertion(&a, seed); err != nil {
		return nil, nil, err
	}
	return &a, held, nil
}

// asAReaderWritesIt is a JSON object as whoever reads the assertion holds it,
// plain maps and lists. A struct in custom data would be signed with its fields
// in their declared order, and a reader, who writes keys sorted to check the
// signature, would refuse the assertion.
func asAReaderWritesIt(object interface{}) (map[string]interface{}, error) {
	b, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	var plain map[string]interface{}
	err = json.Unmarshal(b, &plain)
	return plain, err
}

// SignAssertion fills in an assertion's digest and signs its canonical body
// with seed.
func SignAssertion(a *Assertion, seed []byte) error {
	d, err := assertionDigest(*a)
	if err != nil {
		return err
	}
	a.D = d
	sig, _, err := signUTF8(canonicalAssertionBody(*a), seed)
	if err != nil {
		return err
	}
	a.Sig = sig
	return nil
}

// RelationshipKeyLog is relationshipKeyLog for a caller outside the package: the
// key log that proves a relationship's identifier, for a statement signed with its key.
func (h *Handler) RelationshipKeyLog(rel *SiteRelationship, seed []byte) (string, error) {
	return h.relationshipKeyLog(rel, seed)
}

// relationshipKeyLog is the pairwise identity's key log, signed with its key,
// in the form an assertion and a key registration carry.
//
// A relationship made before its inception was kept has the inception rebuilt
// from the same keys it was minted with. Either way the log is checked here
// before it leaves, so a relationship that cannot prove its own identifier
// fails now, with a reason, rather than at the site as a refused sign-in.
func (h *Handler) relationshipKeyLog(rel *SiteRelationship, seed []byte) (string, error) {
	var raw []byte
	if rel.InceptionB64 != "" {
		b, err := base64.StdEncoding.DecodeString(rel.InceptionB64)
		if err != nil {
			return "", fmt.Errorf("the inception kept for %s is not readable: %w", rel.PairwiseAID, err)
		}
		raw = b
	} else if rel.Scheme >= 1 {
		if h.dataDir == "" {
			return "", fmt.Errorf("the inception of %s was not kept and cannot be rebuilt here", rel.PairwiseAID)
		}
		root, err := secureenclave.LoadRootSeed(h.dataDir)
		if err != nil {
			return "", err
		}
		founding, err := namedPartyFounding(root, partyOfRelationship(rel), rel.Instance)
		if err != nil {
			return "", err
		}
		raw = founding.Raw
	} else {
		if h.dataDir == "" || rel.RelationshipIndex <= 0 {
			return "", fmt.Errorf("the inception of %s was not kept and cannot be rebuilt here", rel.PairwiseAID)
		}
		root, err := secureenclave.LoadRootSeed(h.dataDir)
		if err != nil {
			return "", err
		}
		next, err := backup.DerivePairwiseSeed(root, rel.RelationshipIndex, 1)
		if err != nil {
			return "", err
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		nextPub := ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey)
		res, err := iacrypto.BuildEd25519InceptionOfAnEarlierScheme(pub, nextPub)
		if err != nil {
			return "", err
		}
		if raw, err = base64.StdEncoding.DecodeString(res.RawBytesB64); err != nil {
			return "", err
		}
	}
	sig, err := SignString(string(raw), seed)
	if err != nil {
		return "", err
	}
	encoded, err := EncodeKeyLog([][]byte{raw}, []string{sig})
	if err != nil {
		return "", err
	}
	if _, err := KeyFromKeyLog(rel.PairwiseAID, encoded); err != nil {
		return "", fmt.Errorf("this relationship cannot prove its identifier: %w", err)
	}
	return encoded, nil
}

func (h *Handler) postAssertion(callbackURL, sessionToken string, assertion *Assertion, creds []PresentedCredential) error {
	b, err := SignInPostBody(assertion, creds)
	if err != nil {
		return err
	}
	url := callbackURL
	if sessionToken != "" {
		sep := "?"
		if bytes.Contains([]byte(url), []byte("?")) {
			sep = "&"
		}
		url = fmt.Sprintf("%s%ssession=%s", url, sep, sessionToken)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.peerClient(callbackURL).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body := boundedread.Snippet(resp.Body)
		return &callbackRefusedError{status: resp.StatusCode, msg: fmt.Sprintf("callback %d: %s", resp.StatusCode, string(body))}
	}
	return nil
}

// callbackRefusedError is the host's own answer that it did not take the
// sign-in. Only a 4xx is a definite refusal; a 5xx leaves it unknown.
type callbackRefusedError struct {
	status int
	msg    string
}

func (e *callbackRefusedError) Error() string { return e.msg }

func (e *callbackRefusedError) definite() bool { return e.status >= 400 && e.status < 500 }

// ScoreAttestation returns the identity-level custom_data for an assertion
// (exported for the OIDC adapter). No provider is asked for a level yet, so it
// says that none was measured.
func (h *Handler) ScoreAttestation(rel *SiteRelationship) (map[string]interface{}, error) {
	return h.scoreAttestation(rel)
}

func (h *Handler) scoreAttestation(rel *SiteRelationship) (map[string]interface{}, error) {
	if err := h.checkTrustGate(); err != nil {
		return nil, err
	}
	seed, err := loadRelationshipSeed(h, rel)
	if err != nil {
		return nil, err
	}
	now := rfc3339UTC(time.Now())
	env := ScoreAttestation{
		RelationshipAID:        rel.PairwiseAID,
		Method:                 MethodNotMeasured,
		Band:                   "red",
		ScoreAsOf:              now,
		FreshnessWindowSeconds: 60,
	}
	// Signed over what the reader receives, without the signature.
	said, err := asAReaderWritesIt(env)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(said)
	if err != nil {
		return nil, err
	}
	sig, _, err := signUTF8(string(b), seed)
	if err != nil {
		return nil, err
	}
	said["sig"] = sig
	return map[string]interface{}{
		"score_attestation": said,
	}, nil
}

func (h *Handler) prepareLogin(req StartLoginRequest) (*ChallengeBundle, *SiteRelationship, *LoginPreviewResponse, error) {
	if req.SessionToken == "" || req.RPSessionURL == "" {
		return nil, nil, nil, fmt.Errorf("session_token and rp_session_url required")
	}

	bundle, err := h.fetchChallengeBundle(req.RPSessionURL, req.SessionToken)
	if err != nil {
		return nil, nil, nil, err
	}
	return h.prepareLoginFrom(req, bundle)
}

// prepareLoginFrom is prepareLogin for a challenge already fetched from
// {rp_session_url}/i/{session_token}: every check on it is the same.
func (h *Handler) prepareLoginFrom(req StartLoginRequest, bundle *ChallengeBundle) (*ChallengeBundle, *SiteRelationship, *LoginPreviewResponse, error) {
	if req.SessionToken == "" || req.RPSessionURL == "" {
		return nil, nil, nil, fmt.Errorf("session_token and rp_session_url required")
	}
	ok, site, err := h.verifyChallengeSig(bundle)
	if err != nil || !ok {
		return nil, nil, nil, fmt.Errorf("challenge verification failed")
	}
	if err := CheckBrowserKeyThumbprint(bundle.BrowserKey); bundle.BrowserKey != "" && err != nil {
		return nil, nil, nil, err
	}
	if err := CheckFrontEnd(bundle.FrontEnd); err != nil {
		return nil, nil, nil, err
	}
	if err := CheckUtilityAppAddress(bundle); err != nil {
		return nil, nil, nil, err
	}
	if err := CheckDevice(bundle.FrontEnd, bundle.DevicePlatform, bundle.DeviceName); err != nil {
		return nil, nil, nil, err
	}
	askedFrom, err := whereItCameFrom(req.RPSessionURL, bundle)
	if err != nil {
		return nil, nil, nil, err
	}
	// The expiry is read from the bundle whose signature was just verified,
	// never from an earlier fetch of the same session, which a relay could
	// have served differently.
	if err := CheckExpiry(bundle.Expiry, time.Now()); err != nil {
		return nil, nil, nil, err
	}

	// Membership-gated assets anchor the relationship to the asset's CONTROLLER
	// (the delegating identity — an organization or an individual) so the
	// presented pairwise equals the one the controller enrolled (e.g. at
	// signer enrolment/add_employee). The anchor is only honored after independently
	// verifying the site is DELEGATED by the claimed controller (its dip event
	// names it as delegator): without this check any page could claim an anchor
	// and harvest the scanner's constant membership AID. Fail closed — a bad
	// anchor rejects the login rather than silently downgrading to a fresh
	// per-site identity.
	//
	// Which identifier the person's key is made from is fixed by the site's
	// own verified log, never by the request: the delegator's where the site's
	// founding is delegated, the site's own otherwise. A request that names an
	// anchor other than that is refused, and a delegated site's delegator is
	// verified with the introduction the request gives for it.
	party, err := h.partyOfVerifiedLog(bundle.SiteAID, site, bundle.RelationshipAnchorOOBI)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("relationship anchor rejected: %w", err)
	}
	if bundle.RelationshipAnchorAID != "" && bundle.RelationshipAnchorAID != party.context {
		return nil, nil, nil, fmt.Errorf("relationship anchor rejected: the site's own log makes the relationship with %s, "+
			"not with %s, which the request named", party.context, bundle.RelationshipAnchorAID)
	}
	rel, err := h.getOrCreateRelationship(party, bundle)
	if err != nil {
		return nil, nil, nil, err
	}

	// Publishing the pairwise key is a courtesy to whoever resolves it later
	// by identifier. The site itself takes the key from the key log inside
	// the assertion, so a registry that is down, full, or at an address that
	// has since moved does not stop the sign-in, and one that hangs does not
	// hold up the person's consent screen: it runs beside the sign-in, on
	// copies, and a failure is said, not swallowed.
	relCopy, bundleCopy := *rel, *bundle
	go func() {
		if err := h.registerPairwiseOnDevRelay(&relCopy, &bundleCopy); err != nil {
			log.Printf("[login] the pairwise key for %s was not published: %v "+
				"(the sign-in goes ahead: the site reads the key from the assertion's key log)",
				relCopy.PairwiseAID, err)
		}
	}()

	preview := &LoginPreviewResponse{
		Pending:              true,
		SessionToken:         req.SessionToken,
		SiteAID:              bundle.SiteAID,
		SiteOOBI:             bundle.SiteOOBI,
		Audience:             bundle.Audience,
		RequestedDisclosures: bundle.RequestedDisclosures,
		DisclosurePreview:    h.previewDisclosures(rel, bundle),
		RequestedCredentials: h.previewRequestedCredentials(bundle),
		RequestedScore:       bundle.RequestedScore,
		Expiry:               bundle.Expiry,
		PairwiseAID:          rel.PairwiseAID,
		// The consent screen names the delegator where there is one: every
		// site it founds sees this same identifier for the person.
		RelationshipAnchorAID: anchorShown(bundle.SiteAID, party),
		FrontEnd:              bundle.FrontEnd,
		LastsUntilEnded:       bundle.FrontEnd == FrontEndInstalledApp,
		DevicePlatform:        bundle.DevicePlatform,
		DeviceName:            bundle.DeviceName,
		RPSessionURL:          req.RPSessionURL,
		AskedFrom:             askedFrom,
	}
	return bundle, rel, preview, nil
}

// previewRequestedCredentials describes the credentials the site asks for,
// including whether we actually hold a usable one — the same match
// presentCredentials will make, so the screen predicts what approving does.
func (h *Handler) previewRequestedCredentials(bundle *ChallengeBundle) []CredentialRequestPreview {
	if bundle == nil || len(bundle.RequestedCredentials) == 0 {
		return nil
	}
	var held []PresentedCredential
	if h != nil && h.HeldCredentials != nil {
		held = h.HeldCredentials()
	}
	out := make([]CredentialRequestPreview, 0, len(bundle.RequestedCredentials))
	for _, rc := range bundle.RequestedCredentials {
		p := CredentialRequestPreview{SchemaSAID: rc.SchemaSAID, Required: rc.Required}
		for _, c := range held {
			if c.SchemaSAID == rc.SchemaSAID && isCredentialUsable(c.Status) {
				p.Held = true
				break
			}
		}
		out = append(out, p)
	}
	return out
}

func (h *Handler) previewDisclosures(rel *SiteRelationship, bundle *ChallengeBundle) map[string]string {
	out := map[string]string{}
	for _, field := range bundle.RequestedDisclosures {
		switch field {
		case "display_name":
			out[field] = rel.DisplayName
		case "email":
			out[field] = rel.Email
		default:
			out[field] = "granted"
		}
	}
	return out
}

func (h *Handler) storePending(req StartLoginRequest, bundle *ChallengeBundle, rel *SiteRelationship) {
	h.keepPending(req, bundle, rel, false)
}

// storePendingUnlisted keeps a sign-in prepared for a consent screen that is
// already showing it, so the pending list does not offer it again.
func (h *Handler) storePendingUnlisted(req StartLoginRequest, bundle *ChallengeBundle, rel *SiteRelationship) {
	h.keepPending(req, bundle, rel, true)
}

func (h *Handler) keepPending(req StartLoginRequest, bundle *ChallengeBundle, rel *SiteRelationship, unlisted bool) {
	key := req.SessionToken + "|" + req.RPSessionURL
	h.Pending.Put(key, &pendingLogin{
		SessionToken: req.SessionToken,
		RPSessionURL: req.RPSessionURL,
		Bundle:       bundle,
		Relationship: rel,
		CreatedAt:    time.Now(),
		Unlisted:     unlisted,
	})
}

func (h *Handler) loadPending(req StartLoginRequest) (*pendingLogin, error) {
	key := req.SessionToken + "|" + req.RPSessionURL
	p, ok := h.Pending.Get(key)
	if !ok {
		return nil, fmt.Errorf("login session not found or expired")
	}
	return p, nil
}

func (h *Handler) relayBaseFromOOBI(oobi string) string {
	if oobi == "" {
		return ""
	}
	// Preserve the full path prefix up to /oobi/ — RP-hosted serves under
	// /auth/ia/site, so dropping to scheme://host would point the relationship
	// OOBI + registration at the wrong routes (404 → SPA HTML → key-resolve
	// failure). Mirrors resolveSiteKey. Dev relay (root /oobi/) is unaffected.
	if i := strings.Index(oobi, "/oobi/"); i >= 0 {
		return oobi[:i]
	}
	req, err := http.NewRequest(http.MethodGet, oobi, nil)
	if err != nil || req.URL == nil {
		return ""
	}
	return fmt.Sprintf("%s://%s", req.URL.Scheme, req.URL.Host)
}

// registerPairwiseOnDevRelay publishes the pairwise key, with its key log, to
// the site's registry. The site's current address, from the challenge just
// verified, is used when there is one, so a relationship made when the site
// lived elsewhere does not keep posting to an address that has gone.
func (h *Handler) registerPairwiseOnDevRelay(rel *SiteRelationship, bundle *ChallengeBundle) error {
	relayBase := ""
	if bundle != nil {
		relayBase = h.relayBaseFromOOBI(bundle.SiteOOBI)
	}
	if relayBase == "" {
		relayBase = h.relayBaseFromOOBI(rel.RelayOOBI)
	}
	if relayBase == "" {
		relayBase = h.DevRelay
	}
	seed, err := loadRelationshipSeed(h, rel)
	if err != nil {
		return err
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	// The key log goes with the key: a registry checks that it derives the
	// identifier before it will answer for it, so the key alone is refused.
	keyLog, err := h.relationshipKeyLog(rel, seed)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{
		"aid":            rel.PairwiseAID,
		"public_key_b64": base64.RawURLEncoding.EncodeToString(pub),
		"key_log":        keyLog,
	})

	registerPath := "/_dev/register"
	if !strings.Contains(relayBase, "127.0.0.1") && !strings.Contains(relayBase, "localhost") {
		registerPath = "/_register"
	}

	url := trimSlash(relayBase) + registerPath
	resp, err := h.peerClient(url).Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		// Said now, with the address, rather than left to surface later at
		// the site as a sign-in that fails for no reason anybody can see.
		return fmt.Errorf("the site's key registry at %s could not be reached: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b := boundedread.Snippet(resp.Body)
		return fmt.Errorf("relay register %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (h *Handler) completeLogin(p *pendingLogin) (map[string]interface{}, error) {
	if err := h.checkTrustGate(); err != nil {
		return nil, err
	}
	rel := p.Relationship
	bundle := p.Bundle
	// A login prepared earlier can expire before the person approves it.
	if err := CheckExpiry(bundle.Expiry, time.Now()); err != nil {
		return nil, err
	}

	var customData map[string]interface{}
	var err error
	if bundle.RequestedScore != nil {
		customData, err = h.scoreAttestation(rel)
		if err != nil {
			return nil, err
		}
	}

	assertion, creds, err := h.buildAssertionWithCredentials(rel, bundle, customData)
	if err != nil {
		return nil, err
	}

	// An installed app's approval lasts until it is ended, so the person's own
	// record is kept first: a grant the host accepts always has one to end it by.
	undo, err := h.recordInstalledAppSignIn(rel, bundle)
	if err != nil {
		return nil, fmt.Errorf("could not keep a record of this sign-in, so it was not approved: %w", err)
	}
	undoBrowser, err := h.recordBrowserSignIn(rel, bundle)
	if err != nil {
		undo()
		return nil, fmt.Errorf("could not keep a record of this sign-in, so it was not approved: %w", err)
	}
	if err := h.postAssertion(bundle.CallbackURL, bundle.SessionToken, assertion, creds); err != nil {
		// Drop the record only when the host definitely refused (a 4xx). A
		// timeout or a server error may have come after the host accepted, and a
		// live grant with no record is one the person cannot end; a record for a
		// grant that was never made is cleared by the host's 410 when they try
		// to end it.
		var refused *callbackRefusedError
		if errors.As(err, &refused) && refused.definite() {
			undo()
			undoBrowser()
		}
		return nil, err
	}

	key := p.SessionToken + "|" + p.RPSessionURL
	h.Pending.Delete(key)

	return map[string]interface{}{
		"ok":           true,
		"pairwise_aid": rel.PairwiseAID,
		"disclosures":  assertion.Disclosures,
	}, nil
}

// HandleStart queues a login for user consent (B1).
func (h *Handler) HandleStart(w http.ResponseWriter, r *http.Request) {
	var req StartLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	bundle, rel, preview, err := h.prepareLogin(req)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "verification failed") {
			status = http.StatusBadRequest
			if strings.Contains(err.Error(), "verification failed") {
				status = http.StatusUnauthorized
			}
		}
		jsonreply.Write(w, status, map[string]string{"error": err.Error()})
		return
	}

	h.storePending(req, bundle, rel)
	if h.OnLoginPending != nil {
		h.OnLoginPending(*preview)
	}
	jsonreply.Write(w, http.StatusOK, preview)
}

// HandlePreview returns login consent details without completing the flow.
func (h *Handler) HandlePreview(w http.ResponseWriter, r *http.Request) {
	h.HandleStart(w, r)
}

// HandleApprove completes a pending login after user consent.
func (h *Handler) HandleApprove(w http.ResponseWriter, r *http.Request) {
	var req StartLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	p, err := h.loadPending(req)
	if err != nil {
		// Allow approve without prior start when mobile scans QR directly.
		bundle, rel, preview, prepErr := h.prepareLogin(req)
		if prepErr != nil {
			jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": prepErr.Error()})
			return
		}
		h.storePending(req, bundle, rel)
		_ = preview
		p, err = h.loadPending(req)
		if err != nil {
			jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}

	result, err := h.completeLogin(p)
	if err != nil {
		jsonreply.Write(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	jsonreply.Write(w, http.StatusOK, result)
}

// HandleDecline rejects a pending login.
func (h *Handler) HandleDecline(w http.ResponseWriter, r *http.Request) {
	var req StartLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonreply.Write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	key := req.SessionToken + "|" + req.RPSessionURL
	h.Pending.Delete(key)
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"ok": true, "declined": true})
}

// HandlePendingList returns queued login sessions awaiting consent.
func (h *Handler) HandlePendingList(w http.ResponseWriter, _ *http.Request) {
	items := h.Pending.List()
	out := make([]LoginPreviewResponse, 0, len(items))
	for _, p := range items {
		// Read once already, when the sign-in was prepared.
		askedFrom, _ := AskedFrom(p.RPSessionURL)
		out = append(out, LoginPreviewResponse{
			Pending:              true,
			SessionToken:         p.SessionToken,
			SiteAID:              p.Bundle.SiteAID,
			SiteOOBI:             p.Bundle.SiteOOBI,
			Audience:             p.Bundle.Audience,
			RequestedDisclosures: p.Bundle.RequestedDisclosures,
			DisclosurePreview:    h.previewDisclosures(p.Relationship, p.Bundle),
			RequestedCredentials: h.previewRequestedCredentials(p.Bundle),
			RequestedScore:       p.Bundle.RequestedScore,
			Expiry:               p.Bundle.Expiry,
			PairwiseAID:          p.Relationship.PairwiseAID,
			FrontEnd:             p.Bundle.FrontEnd,
			LastsUntilEnded:      p.Bundle.FrontEnd == FrontEndInstalledApp,
			DevicePlatform:       p.Bundle.DevicePlatform,
			DeviceName:           p.Bundle.DeviceName,
			RPSessionURL:         p.RPSessionURL,
			AskedFrom:            askedFrom,
		})
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"pending": out})
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// checkTrustGate refuses a sign-in this Identity Agent may not vouch for. A
// self-attestation that has merely aged past its cadence is renewed first
// (TrustGate.BlockedReasonNow), so only a real problem refuses.
func (h *Handler) checkTrustGate() error {
	if h.TrustGate == nil {
		return nil
	}
	if reason := h.TrustGate.BlockedReasonNow(context.Background()); reason != "" {
		return fmt.Errorf("trust gate blocked: %s", reason)
	}
	return nil
}

// anchorShown is the delegator a sign-in's identifier is made with, or "" when
// it is made with the site's own identifier.
func anchorShown(siteAID string, party VerifiedParty) string {
	if party.context == siteAID {
		return ""
	}
	return party.context
}
