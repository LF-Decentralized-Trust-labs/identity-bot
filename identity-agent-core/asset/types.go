package asset

import (
	"time"

	"identity-agent-core/vault"
)

type EnrollmentMode string

const (
	EnrollmentOpen    EnrollmentMode = "open"
	EnrollmentRequest EnrollmentMode = "request"
	EnrollmentInvite  EnrollmentMode = "invite"
)

// EnrollmentPolicy is stored in full by OSS core.
// The core has no assurance-level, badge or score step, so required_aal,
// required_badge and required_ofa_score cannot be checked here. A policy that
// sets any of them is refused when it is saved (see UnsupportedGate), and a
// sign-in to an asset that already carries one is refused too, never admitted.
type EnrollmentPolicy struct {
	Mode EnrollmentMode `json:"mode"`
	// MembershipSource selects which roster the membership gate consults when
	// Mode != "open". "" or "asset" = this asset's own member list (the built-in
	// path). Any other value (e.g. "employees") is resolved by a MembershipResolver
	// registered at runtime — see server.RegisterMembershipResolver. This is the
	// generic seam that lets an overlay (or a third-party org agent) gate login on
	// its own roster without forking the core; the core ships no non-default
	// resolvers, so an unrecognized source fails closed.
	MembershipSource string `json:"membership_source"` // ""|"asset"|<resolver key>
	RequiredAAL      int    `json:"required_aal"`
	RequiredBadge    string `json:"required_badge"`     // ""|"green"|"yellow"|"red"
	RequiredOFAScore int    `json:"required_ofa_score"` // 0 = not required
	// Credential gating: when RequiredCredSchema is set, a sign-in is authorized
	// only if the assertion presents a valid, unrevoked ACDC of that schema. If
	// RequiredCredIssuer is also set, the credential must have been issued by
	// that issuer AID (e.g. the org's own AID → an employee credential).
	RequiredCredSchema string `json:"required_cred_schema"` // schema SAID; "" = no credential required
	RequiredCredIssuer string `json:"required_cred_issuer"` // issuer AID; "" = any issuer
}

// Reasons a gate the core cannot check is named, at save time and at sign-in.
const (
	GateScoreUnavailable = "minimum score gate is not available yet"
	GateBadgeUnavailable = "badge gate is not available yet"
	GateAALUnavailable   = "assurance level gate is not available yet"
)

// UnsupportedGate returns the reason for the first gate set in the policy that
// the core has no way to check, or "" if there is none. A negative score or AAL
// counts as set: only zero means "not required".
func (p EnrollmentPolicy) UnsupportedGate() string {
	switch {
	case p.RequiredOFAScore != 0:
		return GateScoreUnavailable
	case p.RequiredBadge != "":
		return GateBadgeUnavailable
	case p.RequiredAAL != 0:
		return GateAALUnavailable
	}
	return ""
}

type Asset struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	AssetType   string `json:"asset_type"` // "domain" | "application"
	Origin      string `json:"origin"`
	PairwiseAID string `json:"pairwise_aid"`
	// PublicKey is the signing key of an asset that BROUGHT ITS OWN — a machine
	// that generated a keypair and enrolled with the public half.
	//
	// Empty for every asset the agent minted itself, and correctly so: those
	// keys are recoverable from the asset's id and the owner's seed, so storing a
	// copy would add a second place for them to drift. An enrolled asset's key
	// is nowhere in that tree, so if it is not recorded here nothing can ever
	// verify anything the machine says.
	PublicKey string `json:"public_key,omitempty"`
	// MachineIDKind and MachineIDValue record WHICH PHYSICAL MACHINE enrolled,
	// captured at the one moment a person could vouch for it.
	//
	// Attestation proves what a machine is, never whose it is — the
	// manufacturer's key service answers to anybody, so a machine an attacker
	// owns attests as well as ours. Pinning to the value recorded here is what
	// turns "some machine of this make" into "the machine we enrolled".
	//
	// Empty when the machine could not be identified, with MachineIDWhy saying
	// so. Absent is a legitimate state — a machine without the hardware still
	// enrols — and it must stay distinguishable from identified, which is why
	// nothing here is ever filled in with a placeholder.
	MachineIDKind   string `json:"machine_id_kind,omitempty"`
	MachineIDValue  string `json:"machine_id_value,omitempty"`
	MachineIDWhy    string `json:"machine_id_why,omitempty"`
	DelegationModel string `json:"delegation_model"` // "delegated" | "standalone"
	DelegatorAID    string `json:"delegator_aid,omitempty"`
	// ApprovalPending is set on a delegated asset whose delegator's approval is
	// not yet in the delegator's key log, because the key that signs it is held
	// on another device and has not yet signed. The asset exists, so it can be
	// listed and removed, and it cannot act: nothing speaks or signs as it
	// until its approval is appended.
	ApprovalPending bool             `json:"approval_pending,omitempty"`
	Policy          EnrollmentPolicy `json:"policy"`
	// DeviceFrontEnds are the front ends a utility app offers, from its
	// manifest's device_front_ends (ADR-012 Amendment 5): "browser" and/or
	// "installed_app". Only the app's owner sets it, when the app is made or
	// enrolled, or once for an app that has none (HandleSetOfferedFrontEnds);
	// a front-end switch can never add to it (ADR-072 §3).
	DeviceFrontEnds []string `json:"device_front_ends,omitempty"`
	// FrontEndsDeclared is true once the owner has said what the app offers,
	// even if that is nothing. Without it the list being empty means the app
	// was made before it could say, which is not the same as offering none
	// (ADR-072 §3, older apps): such an app signs people in as it always did.
	FrontEndsDeclared bool `json:"front_ends_declared,omitempty"`
	// RelayID is the utility app's relay identifier, as its owner's Identity Agent
	// recorded it (HandleSetRelayID). A sign-in challenge for the utility app carries it,
	// signed (login.ChallengeBundle.RelayID), so a front end handed a link that names
	// another relay identifier can see the challenge is not for it. Empty until recorded.
	RelayID string `json:"relay_id,omitempty"`
	// BackEnd is the address of the utility app's back end, as its owner's Identity
	// Agent recorded it (HandleSetBackEnd): lower case, no trailing slash. A sign-in
	// challenge for the app carries it beside the relay identifier, signed
	// (login.ChallengeBundle.BackEnd), and the person's Identity Agent keeps it with
	// the sign-in, which is where it sends an end to the session. Empty until recorded.
	BackEnd string `json:"back_end,omitempty"`
	// InstalledApp is who the owner says the installed front end is, which the
	// Identity Agent holds a hardware attestation to (ADR-072 section 4).
	InstalledApp InstalledAppIdentity `json:"installed_app_identity,omitempty"`
	// FrontEndsOff are the offered front ends the owner has switched off. Always
	// a subset of DeviceFrontEnds.
	FrontEndsOff []string `json:"front_ends_off,omitempty"`
	// SignInLifetimeSeconds is how long a person's sign-in to this utility app
	// lets their browser's key speak for them, as its owner set it; 0 is the
	// default. Read it through SignInLifetime. SignInLifetimeHours is what a
	// version that knows only whole hours reads of the same time, and what such a
	// version wrote.
	SignInLifetimeSeconds int64 `json:"sign_in_lifetime_seconds,omitempty"`
	SignInLifetimeHours   int   `json:"sign_in_lifetime_hours,omitempty"`
	// SignInClosedBefore is only ever set on disk (asAnOlderVersionReads).
	SignInClosedBefore *signInClosedBefore `json:"sign_in_closed_before,omitempty"`
	// RequireHardwareKey is the owner's word that an installed front end of this
	// utility app signs in only with a key its device's secure hardware proves
	// (ADR-072 Amendment 17). False, the default, also accepts a key held in
	// software, at the lower grade. Only the owner's route and an add-on acting for
	// the owner set it (SetRequireHardwareKey); nothing the app sends is read for it.
	RequireHardwareKey bool `json:"require_hardware_key"`
	// KeyScheme is 1 for an asset whose key is made from its id by the key
	// derivation contract (purpose 3), re-derived on demand from the owner's
	// root and the id: the raw private key is never persisted. 0 (absent) for
	// an asset enrolled with a key held elsewhere.
	KeyScheme int `json:"key_scheme,omitempty"`
	// Capabilities is the capability ceiling for an ai_agent asset: the ids this
	// agent may invoke through the governed endpoint. It is the granted scope a
	// capability-endowment ACDC can later formalize; for now it is the
	// authoritative ceiling the gateway enforces. Empty for non-agent assets.
	Capabilities []string `json:"capabilities,omitempty"`
	// AgentConfig is the operational configuration of an ai_agent asset — beyond its
	// identity and capability ceiling: its role, system prompt, which LLM brain it
	// connects to, and how it is exposed. Nil for non-agent assets.
	AgentConfig *AgentConfig `json:"agent_config,omitempty"`
	// GrantValidUntil is when the asset's grant lapses; nil holds until revoked.
	// Kept on the asset, not only in the credential, so re-issuing the grant
	// carries the owner's chosen lapse forward instead of silently dropping it.
	GrantValidUntil *time.Time `json:"grant_valid_until,omitempty"`
	// GrantConstraints are the per-capability argument limits in the asset's
	// grant, kept for the same reason: re-issuing the grant must carry them
	// forward, because a grant re-issued without them is a wider grant.
	GrantConstraints map[string]interface{} `json:"grant_constraints,omitempty"`
	// MadeByController is the machine that created this asset, when a
	// controller did rather than the owner. The asset keeps working after that
	// machine's grant ends, so it is recorded here for whoever revokes it.
	MadeByController string    `json:"made_by_controller,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// AgentConfig captures what an ai_agent is and how it operates. The identity + grant
// (above) make it governed; this makes it usable.
type AgentConfig struct {
	Role         string      `json:"role,omitempty"`          // catalog role or short description
	SystemPrompt string      `json:"system_prompt,omitempty"` // the agent's instructions
	Brain        BrainConfig `json:"brain"`                   // how it reaches its LLM
	Exposure     Exposure    `json:"exposure"`                // how tools reach it
	// Machine is what the machine it runs on must provide. What services it
	// may use is its grant's to say, the same on any machine.
	Machine *MachineNeeds `json:"machine,omitempty"`
}

// MachineNeeds is what an AI agent's machine must provide — a screen, a code
// toolchain, Xcode — by the names the AI-agent add-on gives them. Empty is a machine that only
// carries messages.
type MachineNeeds struct {
	Provides []string `json:"provides"`
}

// BrainConfig is how an agent connects to its LLM (its probabilistic brain). Kept
// entirely separate from where the Identity Agent itself runs (its deterministic host).
type BrainConfig struct {
	// Kind: how the brain is signed in — see Provider.
	Kind string `json:"kind,omitempty"`
	// Kind and Provider are kept normalised by the AI-agent add-on: kind
	// "api_key"|"subscription"|"local", provider "anthropic"|"openai"|"google"|
	// "xai"|"openrouter"|"claude-code"|"codex"|"grok"|"local". Older records may
	// still say "cli" or "remote", or carry a display label, which that
	// add-on normalises on reading.
	Provider string `json:"provider,omitempty"`
	// Model is the one default model: what runs when a task does not ask for
	// another, and what every reader that knows one model reads.
	Model string `json:"model,omitempty"`
	// Models are the models this AI agent may use besides Model. The core only
	// stores the list; which of them a task runs on is chosen by the add-on
	// that runs the AI agent. Empty means only Model.
	Models []string `json:"models,omitempty"`
	// Endpoint is the base URL for a local (or self-hosted) model API.
	Endpoint string `json:"endpoint,omitempty"`
	// CredentialRef names the vault entry holding the brain's sign-in
	// (vault.BrainSignInRef). The key or token itself is never stored on the asset:
	// one sent here is moved into the vault and replaced by its reference.
	CredentialRef string `json:"credential_ref,omitempty"`
	// TEEAttestedOnly is a governance restriction: only a TEE-attested model may wear
	// this identity (brain-topology enforcement).
	TEEAttestedOnly bool `json:"tee_attested_only,omitempty"`
	// Program is what runs the brain on its body: empty for the program its
	// provider is run by; a value meaning none for an AI agent that only
	// reads and answers, whose body calls the model itself, through the
	// Identity Agent, with no program of its own; or a value meaning the
	// machine program's own loop. The AI-agent add-on defines the values.
	Program string `json:"program,omitempty"`
}

// HoldsASecret reports whether CredentialRef carries something other than a
// reference to a brain sign-in — a key typed where the reference belongs.
// isVaultEntry says whether a name is an entry the vault already holds, which
// is a reference too.
func (b BrainConfig) HoldsASecret(isVaultEntry func(string) bool) bool {
	ref := b.CredentialRef
	if ref == "" || vault.IsBrainSignInRef(ref) {
		return false
	}
	return isVaultEntry == nil || !isVaultEntry(ref)
}

// ForDisplay is the asset as it may be shown to anybody: a brain's credential
// reference survives only when it is a reference — to a brain sign-in, or to
// an entry the vault holds (vaultHas; nil knows of none) — so a key an older
// version stored in its place is never returned.
func (a Asset) ForDisplay(vaultHas func(string) bool) Asset {
	a.AgentConfig = a.AgentConfig.ForDisplay(vaultHas)
	return a
}

// ForDisplay is the brain configuration without anything that could be a
// secret.
func (b BrainConfig) ForDisplay(vaultHas func(string) bool) BrainConfig {
	if b.HoldsASecret(vaultHas) {
		b.CredentialRef = ""
	}
	return b
}

// ForDisplay is the AI agent's configuration as it may be shown.
func (c *AgentConfig) ForDisplay(vaultHas func(string) bool) *AgentConfig {
	if c == nil {
		return nil
	}
	out := *c
	out.Brain = out.Brain.ForDisplay(vaultHas)
	return &out
}

// Exposure is how an agent's capabilities are reached by tools and other agents.
type Exposure struct {
	MCP       bool `json:"mcp"`                  // on the Identity Agent's MCP server (default)
	DirectAPI bool `json:"direct_api,omitempty"` // a plain HTTPS endpoint for non-MCP callers
}

// The invite code is a secret the holder presents; the store keeps only its
// digest (package enrolsecret), which is ID. Token is set only on the value
// returned when the invite is made, the one time it can be shown.
type AssetInvite struct {
	ID        string    `json:"id"`
	Token     string    `json:"token,omitempty"`
	AssetID   string    `json:"asset_id"`
	Label     string    `json:"label,omitempty"`
	MaxUses   int       `json:"max_uses"` // 0 = unlimited (Slack-style default)
	UseCount  int       `json:"use_count"`
	CreatedAt time.Time `json:"created_at"`
	Revoked   bool      `json:"revoked"`
}

// AssetMember is a person the asset's own member list admits. PairwiseAID is
// the identifier they sign in to this asset with, and it is only ever written
// from a sign-in that identifier signed: redeeming an invite during that
// sign-in, or the owner approving the request that sign-in left.
type AssetMember struct {
	AssetID     string    `json:"asset_id"`
	PairwiseAID string    `json:"pairwise_aid"`
	JoinedAt    time.Time `json:"joined_at"`
	// InviteToken is the ID (the digest) of the invite redeemed to join, never
	// the code. Empty for a member the owner approved.
	InviteToken string `json:"invite_token,omitempty"`
	// Name is the name the person disclosed when they signed in, when they
	// disclosed one. It is what they said, not something checked.
	Name string `json:"name,omitempty"`
	// ApprovedBy is the controller that approved the request, or "" when the
	// owner did or the member joined by invite.
	ApprovedBy string `json:"approved_by,omitempty"`
}

// AssetAccessRequest is a sign-in the asset's member list refused, kept for
// the owner to approve or decline. It is made only by the sign-in itself, so
// PairwiseAID is the identifier that signed it.
type AssetAccessRequest struct {
	ID          string `json:"id"`
	AssetID     string `json:"asset_id"`
	PairwiseAID string `json:"pairwise_aid,omitempty"`
	// Name is the name the person disclosed when they signed in, if any.
	Name string `json:"name,omitempty"`
	// RequesterInfo is kept so a request saved before PairwiseAID existed
	// still reads. Such a request names nobody and cannot be approved.
	RequesterInfo map[string]string `json:"requester_info,omitempty"`
	Status        string            `json:"status"` // "pending"|"approved"|"denied"
	CreatedAt     time.Time         `json:"created_at"`
	// AskedAgainAt is the last time the same person tried to sign in while
	// the request waited.
	AskedAgainAt *time.Time `json:"asked_again_at,omitempty"`
	// Asks is how many times they have tried to sign in while it waited.
	Asks       int        `json:"asks,omitempty"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	// ResolvedBy is the controller that approved or declined, or "" for the owner.
	ResolvedBy string `json:"resolved_by,omitempty"`
}

// EmployeeInvite is an org-scoped (not asset-scoped) invitation to join the org
// as an employee. Redeeming it via the add_employee (t=3) action creates a
// pending Employee. MaxUses mirrors AssetInvite (0 = unlimited; 1 = a single
// named hire). The token is rendered as a QR code / link by the org app.
//
// As with AssetInvite, the store keeps only the digest of the code (ID); Token
// is set only on the value returned when the invite is made.
type EmployeeInvite struct {
	ID      string `json:"id"`
	Token   string `json:"token,omitempty"`
	Role    string `json:"role"`
	Label   string `json:"label,omitempty"`
	MaxUses int    `json:"max_uses"` // 0 = unlimited
	// The portal (asset) this employment grants access to. The accepting employee
	// derives their stable per-site pairwise AID against SiteAID during add_employee,
	// so it equals the AID they later present at that portal's login (AID method).
	AssetID  string `json:"asset_id,omitempty"`
	SiteAID  string `json:"site_aid,omitempty"`
	SiteOOBI string `json:"site_oobi,omitempty"`
	// IsSigner marks the organisation-founding invite (t=4): redeeming it makes the
	// individual an ACTIVE super-admin immediately (they're a founding signer,
	// there's no one above them to approve), and requires a vouch signature.
	IsSigner bool `json:"is_signer,omitempty"`
	// Purpose is "" for an invitation to be an employee or a signer. An invite
	// of one purpose is not accepted as another.
	Purpose   string    `json:"purpose,omitempty"`
	UseCount  int       `json:"use_count"`
	CreatedAt time.Time `json:"created_at"`
	Revoked   bool      `json:"revoked"`
	// ExpiresAt, when set, is when the invite stops being accepted; an invite
	// without one does not expire.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Employee is a first-class org roster entry — employment is org-scoped, not
// asset-scoped, so it has its own lifecycle (pending → active → revoked) rather
// than reusing AssetMember. The PairwiseAID is the AID the employee established
// with the org during add_employee; the membership gate (MembershipSource ==
// "employees") admits only Status == "active" entries. CredentialSAID records
// the issued Employee-Authorization ACDC (set on approval).
type Employee struct {
	PairwiseAID string `json:"pairwise_aid"`
	// MachineOwnerAID is the identity this person will claim a rented machine
	// with, minted when they agreed rather than when they claim.
	//
	// A machine is told who may claim it before it starts, so the identity has
	// to exist before anybody asks for one. Empty is ordinary: somebody may
	// agree to own an organisation and never rent anything.
	MachineOwnerAID string `json:"machine_owner_aid,omitempty"`
	Name            string `json:"name"`
	Role            string `json:"role"`
	Status          string `json:"status"` // "pending"|"active"|"revoked"
	InviteToken     string `json:"invite_token,omitempty"`
	CredentialSAID  string `json:"credential_said,omitempty"`
	OOBI            string `json:"oobi,omitempty"`
	// ApprovedByController is the machine that approved this member, when a
	// controller did rather than the owner. The approval outlives that
	// machine's grant, so it is recorded for whoever revokes the machine.
	ApprovedByController string `json:"approved_by_controller,omitempty"`
	// IsSigner and the vouch: set when this member is a founding signer of the
	// organisation.
	// VouchSig is the individual's signature over {signer_aid, org_aid} — the
	// org's stored proof that a real person stands behind it.
	IsSigner     bool      `json:"is_signer,omitempty"`
	VouchSig     string    `json:"vouch_sig,omitempty"`
	VouchPayload string    `json:"vouch_payload,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
