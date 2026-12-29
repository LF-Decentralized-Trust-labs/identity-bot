package login

// ChallengeBundle is the login Ask (the login contract §2 / the shared module): v="ASK1", t=1 (login
// action). The IA fetches it from the minimal QR pointer (/i/{token}) and
// verifies its signature against the site KEL before showing consent.
type ChallengeBundle struct {
	V                    string                `json:"v"`
	T                    int                   `json:"t"`
	SiteAID              string                `json:"site_aid"`
	SiteOOBI             string                `json:"site_oobi"`
	Audience             string                `json:"audience"`
	Nonce                string                `json:"nonce"`
	Dt                   string                `json:"dt"`
	Expiry               string                `json:"expiry"`
	RequestedDisclosures []string              `json:"requested_disclosures"`
	RequestedCredentials []RequestedCredential `json:"requested_credentials"`
	RequestedScore       *RequestedScore       `json:"requested_score,omitempty"`
	CallbackURL          string                `json:"callback_url"`
	SessionToken         string                `json:"session_token"`
	// Membership-gated assets: the relationship ANCHOR is the asset's CONTROLLER
	// (the delegating identity — an organization or an individual), not the
	// per-asset AID, so the pairwise presented at login is the same constant AID
	// the controller enrolled (e.g. at signer enrolment/add_employee). Empty → anchor
	// to SiteAID (the default per-RP unlinkability model).
	RelationshipAnchorAID  string `json:"relationship_anchor_aid,omitempty"`
	RelationshipAnchorOOBI string `json:"relationship_anchor_oobi,omitempty"`
	// BrowserKey is the thumbprint (RFC 7638, SHA-256, base64url) of the key
	// a browser holds and cannot export, when the sign-in is for that browser
	// (ADR-066). Signed in the challenge; the person's assertion repeats it.
	BrowserKey string `json:"browser_key,omitempty"`
	// FrontEnd names the kind of front end the sign-in is for, "browser" or
	// "installed_app", when the site is a utility app (ADR-072 section 2,
	// amended). Signed in the challenge; the person's assertion repeats it, so
	// the person approves a named kind and a relying party can refuse an answer
	// for another. Omitted when the challenge names none, so a challenge for
	// anything else keeps its form.
	FrontEnd string `json:"front_end,omitempty"`
	// RelayID is the relay identifier of the utility app the sign-in is for, as the
	// owner's Identity Agent recorded it (ADR-072 Amendment 7). Signed in the
	// challenge, so a front end that was handed a link naming another relay
	// identifier or back end can see the challenge is not for it, and refuse. Omitted
	// when none is recorded, so a challenge for anything else keeps its form.
	RelayID string `json:"rid,omitempty"`
	// BackEnd is the address of the utility app's back end, as the owner's Identity
	// Agent recorded it (ADR-072 Amendment 8). Signed in the challenge, so a front end
	// handed a link that names another back end can see the challenge is not for it,
	// and so the person's Identity Agent knows where to send the end of a session.
	// Omitted when none is recorded.
	BackEnd string `json:"api,omitempty"`
	// DevicePlatform and DeviceName say which device an installed app runs on,
	// when the sign-in is for an installed app's key. DevicePlatform is what
	// the core that checked the key's hardware proof established, "android",
	// "apple", "tpm" or "virtual_tpm"; DeviceName is the label the installed app gave its
	// device, which nothing proves. Both are signed in the challenge, so a
	// relay cannot change them, and both are omitted when empty so a
	// challenge for anything else keeps its form. See CheckDevice.
	DevicePlatform string `json:"device_platform,omitempty"`
	DeviceName     string `json:"device_name,omitempty"`
	Sig            string `json:"sig,omitempty"`
}

type RequestedCredential struct {
	SchemaSAID string `json:"schema_said"`
	Required   bool   `json:"required"`
}

// PresentedCredential is a held ACDC the signer presents in an assertion to
// satisfy a RequestedCredential. It carries the fields the relying party needs
// to authorize (schema + issuer + status) and the RAW ACDC bytes (base64) so the
// RP can cryptographically verify the SAID + issuer anchoring via the KERI driver.
// The presentation-signature fields (holder binding) are optional and filled when
// the signer produces a signed presentation.
type PresentedCredential struct {
	SAID        string `json:"said"`
	SchemaSAID  string `json:"schema_said"`
	IssuerAID   string `json:"issuer_aid"`
	HolderAID   string `json:"holder_aid"`
	Status      string `json:"status"`
	AcdcJsonB64 string `json:"acdc_json_b64"` // base64 of the ORIGINAL acdc_json (exact bytes for SAID)
	// Holder-binding presentation (optional; proves the presenter controls the holder AID).
	PresSaidB64     string `json:"pres_said_b64,omitempty"`
	CesrSig         string `json:"cesr_sig,omitempty"`
	HolderPublicKey string `json:"holder_public_key,omitempty"`
}

// CredentialRequestPreview is one credential the site asks for, as the consent
// screen needs to describe it: what is asked, whether it is optional, and
// whether approving would actually present something.
type CredentialRequestPreview struct {
	SchemaSAID string `json:"schema_said"`
	Required   bool   `json:"required"`
	Held       bool   `json:"held"`
}

type RequestedScore struct {
	MinBand  string `json:"min_band,omitempty"`
	MinScore int    `json:"min_score,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type Assertion struct {
	V                   string                 `json:"v"`
	T                   string                 `json:"t"`
	D                   string                 `json:"d,omitempty"`
	I                   string                 `json:"i"`
	RelationshipAIDOOBI string                 `json:"relationship_aid_oobi"`
	Audience            string                 `json:"audience"`
	Nonce               string                 `json:"nonce"`
	Dt                  string                 `json:"dt"`
	Disclosures         map[string]string      `json:"disclosures"`
	PresentedACDCs      []interface{}          `json:"presented_acdcs"`
	CustomData          map[string]interface{} `json:"custom_data,omitempty"`
	PKEL                string                 `json:"p_kel,omitempty"`
	// SiteAID is the site whose signed challenge the person approved. The
	// audience, nonce and callback a site puts in its challenge are only text
	// it chose, so a site can copy them from another's live challenge; the
	// identity whose key signed the challenge is the one thing it cannot copy.
	// A relying party refuses an assertion that names any site but its own.
	SiteAID string `json:"site_aid,omitempty"`
	// BrowserKey repeats the thumbprint of the browser key the challenge
	// named (ADR-066). The signature covers it, so the person approved a
	// sign-in for that browser's key and no other.
	BrowserKey string `json:"browser_key,omitempty"`
	// FrontEnd repeats the kind of front end the challenge named. The signature
	// covers it, so the person approved a sign-in for that kind and no other.
	FrontEnd string `json:"front_end,omitempty"`
	Sig      string `json:"sig,omitempty"`
}

type SiteRelationship struct {
	SiteAID     string `json:"site_aid"`
	PairwiseAID string `json:"pairwise_aid"`
	// SeedB64 kept for compat but not used for secrets (re-derive from root + RelationshipIndex)
	SeedB64     string `json:"seed_b64"`
	RelayOOBI   string `json:"relay_oobi"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
	// RelationshipIndex is the index a relationship of the earlier scheme
	// (scheme 0) was made at. A relationship of the key derivation contract
	// has none.
	RelationshipIndex int `json:"relationship_index,omitempty"`
	// Scheme is the key derivation scheme the relationship's keys come from:
	// 0 (absent) for the earlier tree, 1 for the key derivation contract,
	// whose keys are made from SiteAID (the party's verified identifier) and
	// Instance.
	Scheme   int    `json:"scheme,omitempty"`
	Instance uint32 `json:"instance,omitempty"`
	// Owner is set while an organisation holds this person's owner key, made
	// from this relationship's identifier; such a relationship is not
	// forgotten.
	Owner bool `json:"owner,omitempty"`
	// InceptionB64 is the pairwise identity's inception exactly as it was
	// serialised (standard base64). It travels in every assertion's key log,
	// which is the only thing that ties the pairwise key to the identifier.
	// Empty for relationships made before it was kept; those are rebuilt.
	InceptionB64 string `json:"inception_b64,omitempty"`
}

type StartLoginRequest struct {
	SessionToken string `json:"session_token"`
	RPSessionURL string `json:"rp_session_url"`
}

type LoginPreviewResponse struct {
	Pending              bool              `json:"pending"`
	SessionToken         string            `json:"session_token"`
	SiteAID              string            `json:"site_aid"`
	SiteOOBI             string            `json:"site_oobi"`
	Audience             string            `json:"audience"`
	RequestedDisclosures []string          `json:"requested_disclosures"`
	DisclosurePreview    map[string]string `json:"disclosure_preview"`
	// RequestedCredentials and RequestedScore are the rest of what the site is
	// asking for. They belong in the preview because presenting a credential or
	// a trust score discloses more than any profile field, and a consent screen
	// that lists only the fields is telling the user less than the truth.
	RequestedCredentials []CredentialRequestPreview `json:"requested_credentials,omitempty"`
	RequestedScore       *RequestedScore            `json:"requested_score,omitempty"`
	Expiry               string                     `json:"expiry"`
	PairwiseAID          string                     `json:"pairwise_aid,omitempty"`
	// Set when the login uses a controller-anchored membership relationship
	// (verified delegation) — lets consent UI say "sign in as a member" vs.
	// "use your account with this site".
	RelationshipAnchorAID string `json:"relationship_anchor_aid,omitempty"`
	// FrontEnd is the kind of front end the sign-in is for, as the signed
	// challenge names it, so the consent screen can say what is being approved.
	FrontEnd string `json:"front_end,omitempty"`
	// LastsUntilEnded is true when approving this sign-in lets the front end's
	// key speak for the person until they or the app's owner end it, not for the
	// asset's sign-in lifetime: an installed app's app-key grant (ADR-072 section 4). The
	// consent screen shows it before the person approves.
	LastsUntilEnded bool `json:"lasts_until_ended,omitempty"`
	// DevicePlatform is the kind of device an installed app's key was proved
	// to be held on, and DeviceName the label the installed app gave it. The
	// platform is proved; the name is the installed app's word, and the
	// consent screen says so.
	DevicePlatform string `json:"device_platform,omitempty"`
	DeviceName     string `json:"device_name,omitempty"`
	RPSessionURL   string `json:"rp_session_url"`
	// AskedFrom is the address the challenge was fetched from and the answer
	// goes to, whole and in one spelling (see AskedFrom): who a consent screen
	// says is asking. Audience is only what the site calls itself, which nothing
	// checks.
	AskedFrom string `json:"asked_from"`
}

// MethodNotMeasured is the Method of a statement that nothing was measured. Its
// band is red, the lowest, for a reader that knows only bands, and it carries no
// score, so it meets no minimum score and no band above red.
const MethodNotMeasured = "not_measured"

// ScoreAttestation is a signed statement about the holder's identity level.
//
// The level is only meaningful alongside WHO is asserting it: a relying party
// deciding whether to trust "green" needs to know which provider said so and
// how they established it. An agent may be configured with any provider, so the
// envelope carries the issuer rather than the protocol assuming one.
type ScoreAttestation struct {
	RelationshipAID string `json:"relationship_aid"`
	// Issuer identifies the provider asserting the level — an AID where the
	// provider has one, otherwise a stable name. Empty means self-asserted.
	Issuer string `json:"issuer,omitempty"`
	// Method is how the level was established (e.g. "document_check",
	// "self_asserted"), free-form because providers differ, except for
	// MethodNotMeasured.
	Method                 string `json:"method,omitempty"`
	Band                   string `json:"band"`
	Score                  int    `json:"score,omitempty"`
	ScoreAsOf              string `json:"score_as_of"`
	FreshnessWindowSeconds int    `json:"freshness_window_seconds"`
	Sig                    string `json:"sig,omitempty"`
}
