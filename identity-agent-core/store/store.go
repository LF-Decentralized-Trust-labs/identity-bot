package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
)

type EventRecord struct {
	AID            string `json:"aid"`
	SequenceNumber int    `json:"sequence_number"`
	EventType      string `json:"event_type"`
	EventJSON      string `json:"event_json"`
	PublicKey      string `json:"public_key"`
	NextKeyDigest  string `json:"next_key_digest"`
	Timestamp      string `json:"timestamp"`
	// CesrSignature: the signature over the event body, indexed (AA..., 88-char)
	// at place 0, written on the device by keymath. A legacy record may hold the
	// unindexed 0B form, which reads as the same signature at place 0. Empty for
	// older records still.
	CesrSignature string `json:"cesr_signature,omitempty"`
	// RawBytesB64 is the event exactly as KERI serialised it, base64.
	//
	// EventJSON is not that, and cannot be. A KERI event's serialisation is
	// ordered — the version string comes first and states the length — and
	// anything that puts a JSON object through a map loses it: the encoders on
	// both sides of this pipeline emit keys alphabetically, which moves `v` to
	// the end and makes the length wrong. The bytes were produced, handed out
	// to be signed, and then dropped.
	//
	// Everything an event's own digest is good for needs them back. Its SAID is
	// a digest OF these bytes, so without them the identifier an event claims
	// for itself can be read but never checked, and a signature over that
	// identifier — a witness receipt — attests to a digest nobody verified.
	// They are also the only form another KERI implementation would accept, so
	// a log published without them is one nothing else can read.
	//
	// Empty on events written before this was kept. Absent is reported as
	// unverifiable rather than treated as passing, because the whole point is
	// that an unchecked digest is what got us here.
	RawBytesB64 string `json:"raw_bytes_b64,omitempty"`
	// Signatures are every controller signature over the event, each indexed
	// as KERI attaches it. An event with several signers carries several;
	// CesrSignature is the first, kept for readers of one.
	Signatures []string `json:"signatures,omitempty"`
	// UnsignedAtUpgrade marks an event that was already in the log without a
	// signature when this version first ran. Only such an event may have a
	// signature attached after it was added; every event added since is added
	// signed or not at all (ADR-061).
	UnsignedAtUpgrade bool `json:"unsigned_at_upgrade,omitempty"`
}

// ControllerSignatures are the signatures stored over the event, in whichever
// field an earlier version wrote them.
func (e EventRecord) ControllerSignatures() []string {
	return ControllerSignaturesOf(e.Signatures, e.CesrSignature)
}

// ControllerSignaturesOf is an event's signatures from a list and the one
// signature kept before lists were: the list where there is one.
func ControllerSignaturesOf(list []string, single string) []string {
	if len(list) > 0 {
		return list
	}
	if single != "" {
		return []string{single}
	}
	return nil
}

type IdentityState struct {
	AID           string `json:"aid"`
	PublicKey     string `json:"public_key"`
	NextKeyDigest string `json:"next_key_digest"`
	Created       string `json:"created"`
	EventCount    int    `json:"event_count"`
	// DerivationIndex and KeyGeneration are how this identity's keys are
	// found again.
	//
	// Without them an identity created from a derived seed cannot ROTATE.
	// A rotation must carry the key the previous event committed to, and
	// that key is derived from the root seed at a particular index — so an
	// agent that recorded the resulting AID and forgot where the key came
	// from has an identity it can never change the keys of.
	//
	// DerivationIndex is the branch; KeyGeneration is how far along it the
	// identity currently is. Inception is generation 0, meaning the current
	// key is at key-index 0 and the committed successor at 1. Each rotation
	// advances both by one.
	//
	// Zero on an identity whose keys were not derived this way — one created
	// from a key the controller minted elsewhere — which is why the two are
	// read together with the seed rather than trusted alone.
	DerivationIndex int `json:"derivation_index,omitempty"`
	KeyGeneration   int `json:"key_generation,omitempty"`

	// HandedOver is set when an ownership change gave this identity's keys to
	// its owners' own devices. From then on nothing here derives or signs a key
	// of it: the PublicKey is the one owner's key that signs for it alone, or
	// empty where its threshold needs owners together, and DerivationIndex and KeyGeneration
	// describe the key this Identity Agent held before, which is no longer in force.
	// Nothing clears it: a flow that ever gave an identity back to this Identity
	// Agent would have to decide that on purpose, with a rotation the owners sign.
	HandedOver bool `json:"handed_over,omitempty"`

	// NoLongerListed is the digest of the witnessed establishment event of
	// an organisation that lists none of this machine's keys (ADR-087
	// Amendment 6, rule 10), or empty. While it is set nothing here signs as
	// the identity. Unlike HandedOver it is cleared, once the witnessed log
	// lists a key of this machine's again. Only SetNoLongerListed writes it:
	// SaveIdentity leaves it as it is, except that a record handed over
	// carries none, and SetNoLongerListed does not mark one.
	NoLongerListed string `json:"no_longer_listed,omitempty"`
	// RotatedElsewhere is the digest of the newest establishment event this
	// device took up from the identity's witnesses after somebody else
	// rotated its key log (ADR-016). While the kept log's newest establishment
	// event is that one, or the kept log does not hold it yet, the device
	// signs nothing as the identity. Only SetRotatedElsewhere writes it; a
	// save of the record leaves it as it is.
	RotatedElsewhere string `json:"rotated_elsewhere,omitempty"`

	// FoundingSalt is the salt every key of an identity founded by an
	// exchange is derived through (ADR-087 Amendment 1 item 4), or empty for
	// an identity that has none and derives as before. It is kept here, and so
	// in every backup of this store, because without it the identity's keys
	// cannot be derived again from the root seed.
	FoundingSalt []byte `json:"founding_salt,omitempty"`
}

// ContactRecord stores a resolved contact in the Identity Agent.
//
// Two-axis contact model:
//   - ContactSource (provenance): "keri" | "imported" | "manual"
//   - ContactCategory (user-facing label): "transactional" | "general" | "trusted" | "professional"
//
// Relationship AIDs are standalone icp (never dip for ordinary relationships).
// The Root AID never appears in OOBI/QR/bundle/DIDComm for relationships; a per-contact
// RelationshipAID (our local standalone P-AID) is used for outbound identity with this contact.
// A private salted-hash binding (at issuer) anchors the contact's Root to its relationship P-AID.
type ContactRecord struct {
	AID                 string `json:"aid"`
	Alias               string `json:"alias"`
	PublicKey           string `json:"public_key"`
	OobiURL             string `json:"oobi_url"`
	Verified            bool   `json:"verified"`
	DiscoveredAt        string `json:"discovered_at"`
	Status              string `json:"status"`
	ContactSource       string `json:"contact_source"`                  // keri | imported | manual
	ContactCategory     string `json:"contact_category"`                // transactional | general | trusted | professional
	RelationshipAID     string `json:"relationship_aid,omitempty"`      // our per-contact standalone icp P-AID for this contact (Root never disclosed for relationships) -- the handle/reference
	RelationshipIndex   int    `json:"relationship_index,omitempty"`    // stable monotonic HD index for BIP32/SLIP-0010 derivation from root seed (allocated via never-reused counter, survives deletes)
	RelationshipSeedB64 string `json:"relationship_seed_b64,omitempty"` // deprecated for secrets; kept for schema compat only. Private seeds live in secureenclave storage (AID is the key). Never write raw seeds here.
	IsWitness           bool   `json:"is_witness"`                      // KERI witness role — auto-managed
	JCard               *JCard `json:"jcard,omitempty"`
	Photo               string `json:"photo,omitempty"`
	// KeyScheme says how RelationshipAID's key is made: 1, the key derivation
	// contract's purpose 1 (package keyderivation), with KeyBytes as its
	// context. 0 where no identifier of ours is kept, or where a save leaves
	// the one kept as it is; a key of any other scheme is not read.
	KeyScheme int `json:"key_scheme,omitempty"`
	// KeyBytes is the 32 random bytes a scheme 1 contact's key is made from.
	// They are never sent to anybody: no API view, no JSON form of this record
	// carries them. They travel in a backup inside the database itself.
	KeyBytes []byte `json:"-"`
}

// TaskRecord represents an automated background task tracked by the Identity Agent.
// Tasks are always automated — they show system operation status, not user actions.
// Status: "pending" | "in_progress" | "completed" | "failed"
type TaskRecord struct {
	ID         string `json:"id"`
	Type       string `json:"type"` // e.g. "witness_request_sent", "kel_sync"
	Status     string `json:"status"`
	ContactAID string `json:"contact_aid"` // related contact AID, if applicable
	Progress   int    `json:"progress"`    // 0–100
	Detail     string `json:"detail"`      // human-readable status message
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

type JCard struct {
	FullName   string `json:"fn"`
	FamilyName string `json:"family_name,omitempty"`
	GivenName  string `json:"given_name,omitempty"`
	Org        string `json:"org,omitempty"`
	Title      string `json:"title,omitempty"`
	Email      string `json:"email,omitempty"`
	Tel        string `json:"tel,omitempty"`
	Note       string `json:"note,omitempty"`
	UID        string `json:"uid,omitempty"`
	XKeriAID   string `json:"x-keri-aid"`
	XKeriOOBI  string `json:"x-keri-oobi,omitempty"`
	XKeriRole  string `json:"x-keri-role"`
}

type SettingsData struct {
	TunnelProvider        string `json:"tunnel_provider"`
	NgrokAuthToken        string `json:"ngrok_auth_token,omitempty"`
	CloudflareTunnelToken string `json:"cloudflare_tunnel_token,omitempty"`
	// RetiredTunnelName is the name an instance claimed with the retired
	// Chisel tunnel provider. It is read once, at start-up, to carry the name
	// over to a public relay address, and then cleared. Nothing else uses it.
	RetiredTunnelName string `json:"tunnel_extension,omitempty"`

	// IngressMode is the instance's default way of becoming reachable from
	// outside: "relay" (private addresses, one per relationship, at a relay),
	// "public" (one stable public address at a relay), "tunnel" (a development
	// tunnel, not private), or "direct" (the Identity Agent's own reachable
	// address, a developer/testing toggle). Empty means "unset" — the server then resolves a
	// default from the entity type rather than storing one, so an instance that
	// has never chosen a mode is not pinned to whatever the default was on the day
	// it was first written.
	IngressMode string `json:"ingress_mode,omitempty"`

	// RelayOperator is the base URL of the URL-relay operator this instance
	// enrolls with when in relay mode (or when it allocates relay URLs alongside
	// another default mode). Empty falls back to the RELAY_BASE_URL env var for
	// back-compat. The OSS core bundles no operator, so a deployment that wants
	// URL Relay names one here.
	RelayOperator string `json:"relay_operator,omitempty"`

	// PublicRelayOperator is the base URL of the relay that gives this instance
	// its public address in public mode. Empty falls back to the
	// PUBLIC_RELAY_BASE_URL env var. A public relay is a separate deployment
	// from a private one, so the two are configured separately.
	PublicRelayOperator string `json:"public_relay_operator,omitempty"`

	// PublicRelayName is the name asked for at the public relay. Empty lets the
	// relay choose one.
	PublicRelayName string `json:"public_relay_name,omitempty"`

	// ReachabilityNotice is something the owner should be told about how this
	// Identity Agent is reached, such as a provider it used being retired. It
	// is shown until the owner next saves reachability.
	ReachabilityNotice string `json:"reachability_notice,omitempty"`
}

type PendingRequest struct {
	AID         string `json:"aid"`
	Alias       string `json:"alias"`
	PublicKey   string `json:"public_key"`
	OobiURL     string `json:"oobi_url"`
	ReceivedAt  string `json:"received_at"`
	ExpiresAt   string `json:"expires_at"`
	ErrorReason string `json:"error_reason,omitempty"`
	JCard       *JCard `json:"jcard,omitempty"`
}

type ProfileData struct {
	FullName   string `json:"fn"`
	FamilyName string `json:"family_name,omitempty"`
	GivenName  string `json:"given_name,omitempty"`
	Org        string `json:"org,omitempty"`
	Title      string `json:"title,omitempty"`
	Email      string `json:"email,omitempty"`
	Tel        string `json:"tel,omitempty"`
	Note       string `json:"note,omitempty"`
	Photo      string `json:"photo,omitempty"`
	UID        string `json:"uid,omitempty"`

	// Organization-specific fields (entity_type = "organization").
	// Identity Agent Protocol-level per ADR-020. Jurisdiction is free-text for now (formal spec TBD).
	EntityType   string `json:"entity_type,omitempty"` // "individual" | "organization"
	OrgName      string `json:"org_name,omitempty"`
	OrgType      string `json:"org_type,omitempty"`     // e.g. "school", "business", "healthcare"
	Jurisdiction string `json:"jurisdiction,omitempty"` // free-text for now
}

func (p *ProfileData) ToJCard(aid string, oobiURL string) *JCard {
	if p == nil {
		return nil
	}
	return &JCard{
		FullName:   p.FullName,
		FamilyName: p.FamilyName,
		GivenName:  p.GivenName,
		Org:        p.Org,
		Title:      p.Title,
		Email:      p.Email,
		Tel:        p.Tel,
		Note:       p.Note,
		UID:        p.UID,
		XKeriAID:   aid,
		XKeriOOBI:  oobiURL,
	}
}

// CredentialRecord stores a credential held or issued by this agent.
// format: "acdc" | "w3c_vc" | "sd_jwt" | "mdl"
// For non-ACDC formats, raw_json holds the original bytes and acdc_json holds the thin ACDC wrapper
// anchored to the holder's KEL via an IXN event.
type CredentialRecord struct {
	SAID           string `json:"said"`
	IssuerAID      string `json:"issuer_aid"`
	HolderAID      string `json:"holder_aid"`
	SchemaSAID     string `json:"schema_said"`
	AcdcJson       string `json:"acdc_json"`
	IxnSAID        string `json:"ixn_said"`
	CesrSignature  string `json:"cesr_signature,omitempty"`
	IssuedAt       string `json:"issued_at"`
	Status         string `json:"status"`
	Format         string `json:"format"`
	CredentialType string `json:"credential_type"`
	IssuerName     string `json:"issuer_name"`
	IssuerLogoURL  string `json:"issuer_logo_url"`
	ExpiryDate     string `json:"expiry_date"`
	RawJson        string `json:"raw_json,omitempty"`
	// RegistrySAID + IssSAID link a credential to its TEL registry and issuance
	// event, enabling cryptographic revocation (a `rev` event referencing IssSAID).
	// Empty for legacy (non-registry) credentials.
	RegistrySAID string `json:"registry_said,omitempty"`
	IssSAID      string `json:"iss_said,omitempty"`
}

// CredentialRegistry is a TEL (transaction event log) registry an issuer creates to
// back its credentials, so they can be cryptographically revoked. One per issuer AID.
type CredentialRegistry struct {
	RegistrySAID string `json:"registry_said"`
	IssuerAID    string `json:"issuer_aid"`
	VcpJson      string `json:"vcp_json,omitempty"`
	// VcpRawB64 is the registry's inception event as it was published. The
	// parsed form in VcpJson cannot stand in for it: re-serialising an event
	// changes its field order, so it digests to a different identifier and the
	// registry's log chains to nothing. Empty for a registry made before the
	// bytes were kept.
	VcpRawB64 string `json:"vcp_raw_b64,omitempty"`
	CreatedAt string `json:"created_at"`
}

// CredentialTELEvent is one event in a credential's transaction log, kept as
// the bytes it was published as, so the log can be handed to a verifier after
// a restart. The engine holds a credential's log only in memory; without this
// a revocation made yesterday could not be proved today.
type CredentialTELEvent struct {
	RegistrySAID string `json:"registry_said"`
	AcdcSAID     string `json:"acdc_said"`
	// Seq is the event's place in the credential's log: 0 for the issuance,
	// 1 for a revocation.
	Seq int `json:"seq"`
	// SAID is the event's own digest; Kind is its type ("iss" or "rev").
	SAID       string `json:"said"`
	Kind       string `json:"kind"`
	RawB64     string `json:"raw_b64"`
	RecordedAt string `json:"recorded_at"`
}

// RecordAnchor is one anchoring of the record: what was anchored, and the
// interaction in the record identity's key log that carries its digest.
type RecordAnchor struct {
	// Seq is the interaction's place in the record identity's key log, SAID
	// its digest.
	Seq  int    `json:"seq"`
	SAID string `json:"said"`
	// Statement is what was anchored, as digested; Digest is the seal the
	// interaction carries.
	Statement string `json:"statement"`
	Digest    string `json:"digest"`
	CreatedAt string `json:"created_at"`
}

// CredentialSchemaRecord caches a fetched ACDC schema by its SAID.
type CredentialSchemaRecord struct {
	SAID       string `json:"said"`
	SchemaJson string `json:"schema_json"`
	FetchedAt  string `json:"fetched_at"`
}

// PresentationRecord stores a verifiable presentation created by the holder.
type PresentationRecord struct {
	SAID                string `json:"said"`
	CredentialSAID      string `json:"credential_said"`
	HolderAID           string `json:"holder_aid"`
	IssuerAID           string `json:"issuer_aid"`
	PresentationJsonB64 string `json:"presentation_json_b64"`
	CesrSignature       string `json:"cesr_signature,omitempty"`
	CreatedAt           string `json:"created_at"`
	Status              string `json:"status"`
}

// ContactKELRecord stores a contact's validated Key Event Log.
// This is the cryptographic proof of a contact's identity history.
// The kinds of signed endpoint record a store holds, as EndpointRecord.Route.
// A witness keeps the one a controller published for it; an Identity Agent that
// looks a contact up keeps the newest it has verified, so it is never taken back
// to an older address.
const (
	EndpointRecordHeld = "endpoint-record/1"
	EndpointRecordSeen = "endpoint-record/1:seen"
)

// EndpointRecord is a controller's signed statement of where it currently is.
//
// It complements the KEL rather than living in it. The KEL says who an identity
// is and never changes its mind; an endpoint record says where to reach it
// today and is expected to be superseded. Witnesses hold these so a counterparty
// whose stored address has stopped working has somewhere stable to ask, instead
// of being stranded by an infrastructure change neither party made.
type EndpointRecord struct {
	SAID string `json:"said"`
	// CID is the controller the statement is about.
	CID string `json:"cid"`
	// EID is the endpoint provider. Often the controller itself.
	EID  string `json:"eid,omitempty"`
	Role string `json:"role,omitempty"`
	// Scheme and URL are set on /loc/scheme records. An empty URL is
	// meaningful: it nullifies the location, which is how an identity says
	// "not here any more" rather than leaving a dead address published.
	Scheme string `json:"scheme,omitempty"`
	URL    string `json:"url,omitempty"`
	// Route is /end/role/add, /end/role/cut or /loc/scheme.
	Route      string                 `json:"route"`
	Record     map[string]interface{} `json:"record"`
	Signature  string                 `json:"signature,omitempty"`
	Stamp      string                 `json:"stamp,omitempty"`
	ReceivedAt string                 `json:"received_at,omitempty"`
}

// SigningRequest is something only the device holding the keys can sign,
// waiting for that device to be opened.
//
// The core queues these when it cannot sign for itself — which for the root
// identity is always, by design. What is stored is the bytes to be signed and
// enough plain language for a person to know what they are agreeing to; never
// anything that would let this agent produce the signature on its own.
type SigningRequest struct {
	ID  string `json:"id"`
	AID string `json:"aid"`
	// Kind tells whoever queued the request what to do with the signature
	// once it arrives, so this queue does not have to know.
	Kind string `json:"kind"`
	// Summary is the one line a person sees. Detail explains why their
	// phone has to do this rather than their computer.
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
	// PayloadB64 is exactly what gets signed. Stored rather than
	// reconstructed, so what was shown and what was signed cannot drift.
	PayloadB64 string `json:"payload_b64"`
	// Presentation is how this reaches the person: consent, notify or
	// automatic. See the constants in the server package.
	Presentation string `json:"presentation"`
	Status       string `json:"status"`
	Signature    string `json:"signature,omitempty"`
	CreatedAt    string `json:"created_at"`
	ResolvedAt   string `json:"resolved_at,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
}

// Notification is something another agent told this one.
//
// It is the counterpart to SigningRequest: that queue exists because only the
// device holding the keys can act, this one exists because only the person can.
// Both are things waiting to be looked at; neither can be resolved by the core
// on its own.
//
// The core does not interpret Kind or Payload. A notification carries whatever
// the sender needed to say, and a core that understood the contents would have
// to be taught every sender's vocabulary — which is how a general mechanism
// becomes a list of special cases.
type Notification struct {
	ID string `json:"id"`
	// FromAID and ToAID are the AUTHENTICATED envelope headers, never a field
	// from inside the message. A sender that could name itself could name
	// somebody else.
	FromAID string `json:"from_aid"`
	ToAID   string `json:"to_aid"`
	// Kind groups notifications in the sender's own vocabulary.
	Kind string `json:"kind"`
	// Severity is info, warning or critical — how loudly to say it. The sender
	// decides, because only the sender knows whether this is a receipt or a
	// deadline.
	Severity string `json:"severity"`
	// Title is the one line a person sees. Body is the rest.
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
	// Payload is the original message, verbatim, for anything that wants more
	// than the text.
	Payload string `json:"payload,omitempty"`
	// Status is unread, read or dismissed.
	Status string `json:"status"`
	// Verified records whether the envelope's signature checked out. Always
	// true for anything the inbound path stored, which refuses everything else;
	// recorded rather than assumed so an unverified row looks unverified.
	Verified   bool   `json:"verified"`
	ReceivedAt string `json:"received_at"`
	ReadAt     string `json:"read_at,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	// SignedMessage is the sender's signed message as it was inside the
	// envelope (base64), and SenderDID the sender's keys when it arrived. With
	// both, the sender's signature can be checked again later by anybody,
	// without this agent's keys. The fields above are what the message said;
	// these are the proof that the sender said it. Empty for a notification
	// that did not arrive signed.
	SignedMessage string `json:"signed_message,omitempty"`
	SenderDID     string `json:"sender_did,omitempty"`
	// SenderKeyTrust is how SenderDID was tied to the sender when the message
	// arrived (anchored in its identifier, vouched for by its key, or one of
	// this agent's own AI agents, which is this agent's own word), and
	// SenderKELSaid and SenderKELEvents the
	// last event and length of the sender's key history then. The tie is
	// checked again against that history, so a later rotation neither breaks
	// an old message nor lets a retired key vouch for a new one.
	SenderKeyTrust  string `json:"sender_key_trust,omitempty"`
	SenderKELSaid   string `json:"sender_kel_said,omitempty"`
	SenderKELEvents int    `json:"sender_kel_events,omitempty"`
	// SenderKEL is that history itself (JSON), cut where it stood, kept with
	// the message because the contact's own record is replaced on refetch and
	// removed with the contact.
	SenderKEL string `json:"sender_kel,omitempty"`
}

// Notification severities and statuses.
const (
	NotificationInfo     = "info"
	NotificationWarning  = "warning"
	NotificationCritical = "critical"

	NotificationUnread    = "unread"
	NotificationRead      = "read"
	NotificationDismissed = "dismissed"
)

type ContactKELRecord struct {
	AID string `json:"aid"`
	// KEL events as received from the contact's OOBI endpoint.
	KEL         []map[string]interface{} `json:"kel"`
	KelVerified bool                     `json:"kel_verified"`
	// CurrentPublicKey: the CESR Ed25519 key active after the last validated event.
	CurrentPublicKey string   `json:"current_public_key"`
	EventsValidated  int      `json:"events_validated"`
	ValidationErrors []string `json:"validation_errors,omitempty"`
	ValidatedAt      string   `json:"validated_at"`
	// Witnessed reports whether this contact's log reached the number of
	// witness receipts it asked for.
	//
	// Kept separate from KelVerified because they answer different questions. A
	// verified log is one self-consistent history signed by the keys it
	// declares — which somebody who invented the history can also produce. A
	// witnessed one has been seen by parties it named in advance, and that is
	// what would make a second, equally well-formed history detectable as the
	// forgery.
	Witnessed bool `json:"witnessed"`
}

// ErrHandedOverIsNotMarked refuses to mark an identity handed to its owners
// as no longer listing this machine's key: the hand-over is for good, and
// says more than the mark.
var ErrHandedOverIsNotMarked = errors.New("the identity's keys were handed to its owners, so it is not marked as no longer listing this machine")

// ErrLogDoesNotExtend is returned by SaveContactKEL when the record offered would
// replace a verified log with something that is not that log carried further.
var ErrLogDoesNotExtend = errors.New("the log offered does not carry on from the verified log already held for this identifier")

// saidOfRecord is the event identifier (d) of one log record, read from the
// raw bytes the record carries and from nothing else: a field served beside
// the bytes is not part of what was verified. "" means it cannot be read.
func saidOfRecord(rec map[string]interface{}) string {
	said, _ := saidAndIlkOfRecord(rec)
	return said
}

// saidAndIlkOfRecord is the event identifier (d) and type (t) of one log
// record, read from its raw bytes alone, as saidOfRecord is.
func saidAndIlkOfRecord(rec map[string]interface{}) (said, ilk string) {
	return drivers.EventIDOfRecord(rec)
}

// ErrKeyNotEstablished is returned when a verified record states a current key
// that its own events do not establish.
var ErrKeyNotEstablished = errors.New("the current key stated does not match the key the log's own events establish")

// settleCurrentKey makes a verified record's CurrentPublicKey the key its events
// establish, worked out from the events and never from the stored column, which
// owner_anchor.go, owner_signature.go and first_contact.go trust. A stated key
// that is empty is filled in; one that disagrees is refused with
// ErrKeyNotEstablished. An unverified record is left alone: nothing trusts its
// key. Call after sealFromVerifiedBytes.
func (r *ContactKELRecord) settleCurrentKey() error {
	if !r.KelVerified {
		return nil
	}
	key, err := drivers.KeyEstablishedBy(r.AID, r.KEL)
	if err != nil {
		return fmt.Errorf("%w (%s: %v)", ErrKeyNotEstablished, r.AID, err)
	}
	if r.CurrentPublicKey != "" && r.CurrentPublicKey != key {
		return fmt.Errorf("%w (%s: stated %s, events establish %s)",
			ErrKeyNotEstablished, r.AID, r.CurrentPublicKey, key)
	}
	r.CurrentPublicKey = key
	return nil
}

// refuseAnEarlierLog is the rule every store applies before it replaces a held
// log; both arguments are already sealed from their bytes (sealFromVerifiedBytes).
//
// A verified log is a key this machine trusts, like the sealed one, so it only
// ever moves forward: the log offered must hold every event the held one does,
// the same events, in the same places, and may add to them. Counting events is
// not enough. Someone holding a key the owner has since rotated away from can
// sign events of their own after the rotation that key was current at; that fork
// verifies cleanly, can be as long as the real log, and would otherwise make the
// retired key the owner's again. It has the real log's first events and then
// different ones, so the event identifiers (never a count the caller supplies,
// like EventsValidated) are what tell the two apart. The log offered must also
// be verified itself: a held verified log is replaced only by a verified one.
//
// The one fork that is moving forward is a recovery (ADR-061 section 10): a
// rotation, signed by the keys the log committed to next, in place of
// interactions a stolen current key signed. It may leave the log as long as the
// one held, or shorter, and it is how the owner takes the identity back, so a
// log that diverges from the held one is taken when every held event from there
// on is an interaction and the log offered has a rotation there. Somebody
// holding only the current key cannot make that rotation: it is signed by the
// next keys, and the log offered is verified.
func refuseAnEarlierLog(held *ContactKELRecord, offered ContactKELRecord) error {
	if held == nil || !held.KelVerified {
		return nil
	}
	// Only a verified log may take the place of a verified one. A record marked
	// unverified that repeats every held event would otherwise be accepted, and
	// once an unverified log is held nothing is checked against it any more, so a
	// fork could follow it in.
	if !offered.KelVerified {
		return fmt.Errorf("%w (%s: the log offered is not verified, and a verified one is held)",
			ErrLogDoesNotExtend, offered.AID)
	}
	if err := ALogMovesForward(held.KEL, offered.KEL); err != nil {
		return fmt.Errorf("%w (%s: %v)", ErrLogDoesNotExtend, offered.AID, err)
	}
	return nil
}

// ALogMovesForward reports whether offered, a verified key log, may take the
// place of held, the verified log of the same identifier already kept: it holds
// every held event, the same events in the same places, and may add to them,
// or it replaces held interactions by a recovery (recoversFrom). Both are logs
// as records with their raw bytes (ContactKELRecord.KEL), compared by the event
// identifiers in those bytes, never by how many there are: a fork can be as
// long as the real log, and a recovery can leave it shorter. The rule for any
// holder of somebody's log, this store's or a machine's own.
func ALogMovesForward(held, offered []map[string]interface{}) error {
	for i, h := range held {
		want := saidOfRecord(h)
		var got string
		if i < len(offered) {
			got = saidOfRecord(offered[i])
		}
		if want != "" && got == want {
			continue
		}
		if want != "" && recoversFrom(held[i:], offered, i) {
			return nil
		}
		return fmt.Errorf("event %d is not the one already held; holds %d events, offered %d",
			i, len(held), len(offered))
	}
	return nil
}

// recoversFrom reports whether offered, which agrees with the held log before
// position at, replaces the held events from there (heldFrom) by a recovery:
// every one of them an interaction, and a rotation in their place. A delegated
// rotation (drt) is not taken: its recovery needs the delegator's approval,
// which nothing here checks.
func recoversFrom(heldFrom, offered []map[string]interface{}, at int) bool {
	if at >= len(offered) {
		return false
	}
	if _, ilk := saidAndIlkOfRecord(offered[at]); ilk != "rot" {
		return false
	}
	for _, h := range heldFrom {
		if said, ilk := saidAndIlkOfRecord(h); said == "" || ilk != "ixn" {
			return false
		}
	}
	return true
}

// ShareAction defines a user-facing engagement action shown in the Share menu.
// The list is managed by the Data Manager sandbox app and persisted in identity.db.
// Actions with IsEnabled=false appear in the UI as "Coming Soon".
type ShareAction struct {
	ID        string `json:"id"`
	ActionKey string `json:"action_key"` // used as ?action= param in OOBI URLs
	Name      string `json:"name"`
	Subtitle  string `json:"subtitle"`
	Icon      string `json:"icon"` // Material Icons name string
	IsEnabled bool   `json:"is_enabled"`
	SortOrder int    `json:"sort_order"`
	UpdatedAt string `json:"updated_at"`
}

// WitnessReceiptRecord stores one witness receipt for a specific event SAID.
// One is kept per (EventSAID, WitnessAID), and only one that verifies.
type WitnessReceiptRecord struct {
	EventSAID     string `json:"event_said"`
	WitnessAID    string `json:"witness_aid"`
	CesrSignature string `json:"cesr_signature"`
	ReceivedAt    string `json:"received_at"`
	// Event is the serialised event the receipt is of, when the caller has it.
	// It is read when the receipt is saved and not kept: a receipt signed over
	// the event is checked against it then, and by whoever reads the event later.
	Event []byte `json:"-"`
}

// KerlEntry is a Key Event Receipt Log entry: one event plus all its receipts.
type KerlEntry struct {
	EventSAID    string                 `json:"event_said"`
	Receipts     []WitnessReceiptRecord `json:"receipts"`
	ReceiptCount int                    `json:"receipt_count"`
	ThresholdMet bool                   `json:"threshold_met"`
}

// ── Guardianship ────────────────────────────────────────────────────────────

type GuardianshipRecord struct {
	ID                  string               `json:"id"`
	Type                string               `json:"type"`          // minor_child|elderly|disability|temporary
	DependentAID        string               `json:"dependent_aid"` // the dependent's own identifier, founded by a standalone inception (ADR-019 amendment)
	DependentName       string               `json:"dependent_name"`
	Status              string               `json:"status"`       // active|expired|revoked|emancipated
	HostingType         string               `json:"hosting_type"` // cloud|device
	HostingURL          string               `json:"hosting_url"`
	CreatedAt           string               `json:"created_at"`
	UpdatedAt           string               `json:"updated_at"`
	EmancipationTrigger *EmancipationTrigger `json:"emancipation_trigger,omitempty"`
	// The keys in the dependent's multi-signature key set, each with what it is
	// for. Public keys only: no identifier of any guardian is kept, because none
	// is written into the dependent's key history either.
	MultisigParticipants []MultisigParticipant `json:"multisig_participants"`
	MultisigThreshold    int                   `json:"multisig_threshold"`
	Metadata             map[string]string     `json:"metadata"`
	CredentialSAID       string                `json:"credential_said"` // SAID of the guardianship ACDC proving this relationship
}

// A MultisigParticipant is one public key in a dependent's key set.
type MultisigParticipant struct {
	PublicKey string `json:"public_key"`
	Role      string `json:"role"` // guardian|co_guardian|court|emergency|dependent
}

type EmancipationTrigger struct {
	Type  string `json:"type"`  // age|date|manual
	Value string `json:"value"` // date string or empty for manual
}

// ── Service Providers ───────────────────────────────────────────────────────

type ServiceProviderRecord struct {
	ID              string            `json:"id"`
	ProviderName    string            `json:"provider_name"`
	ProviderAID     string            `json:"provider_aid"`
	Category        string            `json:"category"` // infrastructure|witness|cloud_hsm|tunneling
	DisplayName     string            `json:"display_name"`
	EndpointURL     string            `json:"endpoint_url"`
	Status          string            `json:"status"` // available|connected|disconnected|error
	Health          string            `json:"health"` // healthy|degraded|unreachable|unknown
	HealthCheckedAt string            `json:"health_checked_at"`
	CompanyHQ       string            `json:"company_hq"`
	ServerRegion    string            `json:"server_region"`
	IdentityLevel   int               `json:"identity_level"`
	GrapeScore      int               `json:"grape_score"`
	Capabilities    []string          `json:"capabilities"`
	TermsURL        string            `json:"terms_url"`
	TermsAcceptedAt string            `json:"terms_accepted_at"`
	TermsVersion    string            `json:"terms_version"`
	ConnectedAt     string            `json:"connected_at"`
	Configuration   map[string]string `json:"configuration"`
	IsDefault       bool              `json:"is_default"`
	Source          string            `json:"source"` // builtin|directory|manual
	CreatedAt       string            `json:"created_at"`
	UpdatedAt       string            `json:"updated_at"`
}

type Store interface {
	SaveEvent(record EventRecord) error
	// SaveContactEvent saves an event of our own identifier with a contact. It
	// is ErrPlaceTaken where the log has an event at that place, and
	// ErrNoSuchContact where no row of contactAID names the identifier, so no
	// such log is kept without the contact it is for.
	SaveContactEvent(contactAID string, record EventRecord) error
	GetEvents(aid string) ([]EventRecord, error)
	// SaveSupersedingEvent saves record, a recovery rotation, at its sequence
	// number, and in the same write moves the events of its identity from that
	// sequence number on out of the key log, into the record of what was
	// superseded. Nothing is deleted, and either both happen or neither.
	SaveSupersedingEvent(record EventRecord) error
	// SetAsideEventsFrom moves the events of aid from sequence number fromSN
	// on out of its key log, into the record of what was set aside (the one
	// SupersededEvents reads), for events the log should never have held.
	// Nothing is deleted, and either all move or none.
	SetAsideEventsFrom(aid string, fromSN int) error
	// SaveRestoredIdentity saves an identity's whole key log and its record
	// together: all of it or none.
	SaveRestoredIdentity(events []EventRecord, state IdentityState, proof foundingproof.Proof) error
	// SupersededEvents are what SaveSupersedingEvent moved aside for aid,
	// oldest first.
	SupersededEvents(aid string) ([]EventRecord, error)
	// AIDsOfEvent are the identities whose stored key log holds an event
	// whose own identifier (its d field) is said. An Identity Agent keeps
	// more than one identity's log — its own, its record identity's, others
	// it holds — and an event is judged against the log it belongs to.
	AIDsOfEvent(said string) ([]string, error)

	// The machines this identity has adopted. An owner that cannot list them
	// has not finished adopting one: the machine knows who owns it, and
	// without these the owner knows nothing about the machine.
	SaveAdoptedAgent(a AdoptedAgent) error
	MoveAdoptedAgent(a AdoptedAgent) error
	ListAdoptedAgents() ([]AdoptedAgent, error)
	// An identity minted for a machine that does not exist yet. See
	// machine_owner_identities.go for why it is kept rather than handed out
	// and taken back.
	RememberDrawnMachineOwnerIdentity(aid string, ownerBytes []byte, kind string) error
	// The table of draws: every draw of random bytes a key is made from is
	// recorded before the key is made, and a repeat is refused
	// (a_draw_of_random_bytes_is_never_used_twice.go).
	RecordDraw(purpose int, drawn []byte) error
	DrawWasRecorded(drawn []byte) (bool, error)
	// GiveContactItsKey writes a contact with its own identifier and the bytes
	// its key is made from, once.
	GiveContactItsKey(c ContactRecord) error
	// EarlierSchemeRows names what the store holds that was made at an index
	// of the earlier tree, which this build does not read (ADR-089 Amendment 1).
	EarlierSchemeRows() ([]string, error)
	// What is kept about an owner identity, and the one way
	// its key log is extended: at a place reserved before anything is signed.
	// See an_owner_log_is_extended_only_at_a_reserved_place.go.
	MachineOwnerIdentity(aid string) (MachineOwnerIdentity, bool, error)
	MachineOwnerIdentities() ([]MachineOwnerIdentity, error)
	// WhatOnlyABackupBringsBack is a digest of what this store holds that
	// neither the recovery words nor the witnesses bring back, and whether
	// there is any (what_only_a_backup_brings_back.go).
	WhatOnlyABackupBringsBack() (digest []byte, any bool, err error)
	// ForgetOwnerIdentityNeverHandedOut removes the record of an owner identity
	// whose mint failed after it was kept. Its draw stays recorded.
	ForgetOwnerIdentityNeverHandedOut(aid string) error
	GiveUpMachineOwnerIdentity(aid, m string) error
	MarkMachineOwnerIdentityDuplicitous(aid string, sn int) error
	ReserveOwnerLogPlace(r OwnerLogReservation, m string) (OwnerLogReservation, error)
	OwnerLogReservations(ownerAID string) ([]OwnerLogReservation, error)
	KeepOwnerLogEvent(ev EventRecord) error
	// A founding as the machine keeps it, from offer to its end, and the owner
	// log it verified; and a founding as the owner's device keeps it. See
	// a_founding_exchange_is_kept_until_it_ends.go and
	// a_founding_attempt_is_written_before_anything_is_sent.go.
	FoundingExchange(id string) (*FoundingExchange, error)
	LiveFoundingExchange() (*FoundingExchange, error)
	LiveExchange() (*FoundingExchange, error)
	OfferRestoreExchange(e FoundingExchange) error
	MoveExchange(id, from, to string) error
	EndRestoreExchange(id string, from []string, state, refusal string) error
	RefuseRestoreStillPuttingBack(id, refusal string) error
	BeginRestoring(id, approvalText string) error
	KeepRestoreApproval(a RestoreApproval) error
	RestoreApprovalOf(id string) (*RestoreApproval, error)
	// What an owner's device signed from each establishment event of an
	// organisation's key history: an_owner_signs_one_rotation_from_each_establishment_event.go.
	RotationSigned(organisation, digest, owner string) (*AnOwnersRotationSignature, error)
	AnotherRotationSignedFrom(organisation, estDigest, digest string) (bool, error)
	KeepTheRotationSignedAt(r AnOwnersRotationSignature) (AnOwnersRotationSignature, error)
	KeepTheRotationSignedAbandoningTheEarlier(r AnOwnersRotationSignature, signedBefore time.Time) (AnOwnersRotationSignature, error)
	ForgetRestoreApprovals(id string, olderThan time.Time) error
	OfferFoundingExchange(e FoundingExchange) (*FoundingExchange, bool, error)
	PrepareFoundingExchange(e FoundingExchange) error
	CommitFoundingExchange(id string, event EventRecord, identity IdentityState, ownerKEL string, proof foundingproof.Proof) error
	FinishFoundingExchange(id string) error
	EndFoundingExchange(id string) (*FoundingExchange, error)
	KeepFoundingOwnerLog(owner, machine, kel string) error
	FoundingOwnerLogs() (map[string]string, error)
	SaveFoundingAttempt(a FoundingAttempt) error
	FoundingAttempt(id string) (*FoundingAttempt, error)
	FoundingAttempts() ([]FoundingAttempt, error)
	MarkAdoptedAgentSeen(aid string) error
	ForgetAdoptedAgent(aid string) error
	GetIdentity() (*IdentityState, error)
	// SaveIdentity updates the identity record that is there. It never
	// creates one and refuses a change of identifier.
	SaveIdentity(state IdentityState) error
	// SetNoLongerListed records said, the digest of the witnessed
	// establishment event that lists none of this machine's keys, on the
	// identity aid; an empty said clears it. An identity handed over is not
	// marked: ErrHandedOverIsNotMarked.
	SetNoLongerListed(aid, said string) error
	// SetRotatedElsewhere records said, the digest of the newest
	// establishment event taken up from the identity's witnesses after
	// somebody else rotated its key log, on the identity aid.
	SetRotatedElsewhere(aid, said string) error
	// RecordFirstIdentity writes the first identity record, behind proof that
	// this device's root seed makes the identity's key
	// (the_first_identity_record_needs_proof.go). What the record says of the
	// key is taken from the proof.
	RecordFirstIdentity(state IdentityState, proof foundingproof.Proof) error
	SaveContact(contact ContactRecord) error
	// ChangeContact saves what change makes of the contact aid as it is held
	// now, and reports ErrNoSuchContact where there is none. Nothing else is
	// written between the read and the save, so a contact that was removed stays
	// removed and no other change is lost. An error of change's is returned and
	// nothing is saved. change must not use the store.
	ChangeContact(aid string, change func(*ContactRecord) error) error
	// KeepRequestToConnect keeps request as a contact that waits for the owner's
	// answer, and reports false, changing nothing, where the contact is held
	// already. At most most requests wait: the one that has waited longest is
	// deleted to make room. A contact the owner has answered or added, and one
	// that has an identifier of ours, is never deleted.
	KeepRequestToConnect(request ContactRecord, most int) (bool, error)
	GetContacts() ([]ContactRecord, error)
	GetContact(aid string) (*ContactRecord, error)
	DeleteContact(aid string) error
	// DeleteContactAndOurLog deletes a contact and, where its row names ours as
	// our own identifier with it, the key log of ours. The caller has proved
	// that the row's bytes make ours: a row alone could name any log.
	DeleteContactAndOurLog(aid, ours string) error
	GetContactsByStatus(status string) ([]ContactRecord, error)
	SaveContactKEL(record ContactKELRecord) error
	SaveEndpointRecord(record EndpointRecord) error
	// ReplaceEndpointRecord makes record the only one held for its controller
	// with its route: every other of that controller and route is removed in
	// the same step. A route that is open to anybody must not keep a row for
	// every record ever sent.
	ReplaceEndpointRecord(record EndpointRecord) error
	SaveSigningRequest(req SigningRequest) error
	GetSigningRequest(id string) (*SigningRequest, error)
	GetPendingSigningRequests() ([]SigningRequest, error)
	SaveNotification(n Notification) error
	GetNotification(id string) (*Notification, error)
	// GetNotifications returns the newest first. An empty status means every
	// status, so a client can show a history rather than only what is waiting.
	GetNotifications(status string, limit int) ([]Notification, error)
	SetNotificationStatus(id, status string) error
	GetEndpointRecords(cid string) ([]EndpointRecord, error)
	// AllocateNextRelationshipIndex returns a strictly increasing, never-reused index
	// for the given pool, starting at the pool's own base (PoolBase). It is a persisted high-water mark
	// that survives row deletions (unlike MAX over live rows).
	AllocateNextRelationshipIndex(namespace string) (int, error)
	GetContactKEL(aid string) (*ContactKELRecord, error)
	// The rules for a credential's record are in one_identifier_one_credential.go.
	//
	// SaveCredential keeps a credential this identity issued: as revoked where
	// its key log holds the revocation, whatever the record says.
	SaveCredential(record CredentialRecord) error
	// ReceiveCredential keeps a credential that came from outside, waiting to be
	// accepted or accepted, and reports whether anything was written. Received
	// again, it changes nothing, but that one waiting is accepted when it is
	// taken in as accepted, and one its issuer's key log here revokes is revoked.
	ReceiveCredential(record CredentialRecord) (written bool, err error)
	// RestoreCredential keeps a credential a backup holds. One accepted that
	// cannot be checked is kept as CredentialUnchecked, and reported so.
	RestoreCredential(record CredentialRecord) (unchecked bool, err error)
	// SettleCredentials settles each record that has both an anchor and the
	// status of a received credential, and records as revoked each one in force
	// that its issuer's key log here revokes
	// (a_record_marked_as_received_is_settled.go).
	SettleCredentials() (SettledCredentials, error)
	// EndCredentialsNotKnown records as revoked those that were returned as not
	// known, where they still are not. All of them are, or none.
	EndCredentialsNotKnown(saids []string) error
	GetCredential(said string) (*CredentialRecord, error)
	GetCredentials() ([]CredentialRecord, error)
	GetCredentialsFiltered(role, status string) ([]CredentialRecord, error)
	// UpdateCredentialStatus records a credential issued here as withdrawn, in
	// the withdrawn status given. One issued by somebody else is
	// ErrCredentialNotIssuedHere. One withdrawn keeps a withdrawn status, and one
	// revoked stays revoked.
	UpdateCredentialStatus(said, status string) error
	// AcceptCredential accepts a credential that waits for it. One accepted
	// already stays so; any other is ErrCredentialNotWaiting.
	AcceptCredential(said string) error
	// RejectCredential removes a credential that waits to be accepted, and
	// DeleteCredential any that may be removed (ErrCredentialRecordStays).
	RejectCredential(said string) error
	DeleteCredential(said string) error
	SaveRegistry(r CredentialRegistry) error
	GetRegistryByIssuer(issuerAID string) (*CredentialRegistry, error)
	// ForgetRegistryInception clears the kept inception of a registry whose
	// anchor was removed from the key log, which makes it a registry that is
	// not used (a saved registry never loses an inception it has, so this is
	// the one way). The registry stays named, and what was issued into it.
	ForgetRegistryInception(registrySAID string) error
	GetRegistry(registrySAID string) (*CredentialRegistry, error)
	// KeepEvents keeps several events together or none of them.
	KeepEvents(events ...EventRecord) error
	// KeepRecordAnchor keeps an anchoring interaction and what it anchors
	// together, or neither.
	KeepRecordAnchor(ev EventRecord, a RecordAnchor) error
	GetRecordAnchors() ([]RecordAnchor, error)
	// GetLatestRecordAnchor is the newest anchoring, or nil when there is none.
	GetLatestRecordAnchor() (*RecordAnchor, error)
	// The request a credential was issued on: one request, one credential.
	KeepCredentialRequest(credentialSAID, requestDigest, body string) error
	CredentialRequestUsed(requestDigest string) (bool, error)
	GetCredentialRequestBody(credentialSAID string) (string, bool, error)
	// SavePendingIssuance, GetPendingIssuance and DeletePendingIssuance keep
	// an issuance prepared for the device that holds the identity's key, by
	// the signing request that asks it to sign.
	SavePendingIssuance(signingRequestID, body string) error
	GetPendingIssuance(signingRequestID string) (string, bool, error)
	DeletePendingIssuance(signingRequestID string) error
	ListPendingIssuances() (map[string]string, error)
	// KeepSignedForAnother and SignedForAnother keep, on the device that
	// holds the key, the parts shown with an interaction it signed for
	// another Identity Agent, by the interaction's identifier.
	KeepSignedForAnother(ixnSAID, parts string) error
	SignedForAnother(ixnSAID string) (string, bool, error)
	// A credential's transaction log, as published. Appending the same event
	// twice keeps one copy; the log is read back in order.
	AppendCredentialTELEvent(ev CredentialTELEvent) error
	// KeepCredentialEvent keeps an event and the key-log event anchoring it
	// together, or neither.
	KeepCredentialEvent(ev CredentialTELEvent, anchor *EventRecord) error
	// KeepRegistry keeps a registry and its inception's anchor together, or neither.
	KeepRegistry(r CredentialRegistry, anchor *EventRecord) error
	GetCredentialTEL(registrySAID, acdcSAID string) ([]CredentialTELEvent, error)

	// A registry event this identity made waits in an outbox until its
	// witnesses have it (see TELPush). Enqueuing one already waiting changes
	// nothing.
	// KeepIssuerAnswer keeps what an issuer's records say of a credential held,
	// and IssuerAnswers is all that is kept, by the credential's identifier.
	KeepIssuerAnswer(a IssuerAnswer) error
	IssuerAnswers() (map[string]IssuerAnswer, error)
	EnqueueTELPush(p TELPush) error
	// PendingTELPushes are the events still waiting, whether or not they are due,
	// at most limit of them, taken fairly: the oldest of every issuer in turn, so
	// that one issuer with a great many waiting does not crowd out the others.
	PendingTELPushes(limit int) ([]TELPush, error)
	// DueTELPushes are the waiting events whose next attempt is not after now
	// (RFC 3339), taken as PendingTELPushes takes them.
	DueTELPushes(limit int, nowRFC3339 string) ([]TELPush, error)
	// FinishTELPushes removes events every witness has taken. It is the only
	// way an event leaves the outbox.
	FinishTELPushes(issuerAID string, saids []string) error
	// FailedTELPush records one more unsuccessful attempt, why, and when the
	// next may be made.
	FailedTELPush(issuerAID string, saids []string, reason, nextAttemptRFC3339 string) error
	// WaitingRevocations are the revocations waiting since before the cutoff.
	WaitingRevocations(cutoffRFC3339 string) ([]TELPush, error)
	// ListRegistries is every registry this agent holds, whoever issues into it.
	ListRegistries() ([]CredentialRegistry, error)
	// GetRegistryTEL is every credential event kept in a registry, in the
	// order they were kept.
	GetRegistryTEL(registrySAID string) ([]CredentialTELEvent, error)
	// TELBackfillDone reports whether the events made before the outbox existed
	// have been queued; MarkTELBackfillDone records that they have.
	TELBackfillDone() (bool, error)
	MarkTELBackfillDone() error
	SaveCredentialSchema(record CredentialSchemaRecord) error
	GetCredentialSchemas() ([]CredentialSchemaRecord, error)
	GetCredentialSchema(said string) (*CredentialSchemaRecord, error)
	SavePresentation(record PresentationRecord) error
	GetPresentation(said string) (*PresentationRecord, error)
	GetPresentations() ([]PresentationRecord, error)
	SaveWitnessReceipt(record WitnessReceiptRecord) error
	GetWitnessReceipts(eventSAID string) ([]WitnessReceiptRecord, error)
	GetSettings() (*SettingsData, error)
	SaveSettings(settings SettingsData) error
	SavePendingRequest(req PendingRequest) error
	GetPendingRequests() ([]PendingRequest, error)
	DeletePendingRequest(aid string) error
	GetProfile() (*ProfileData, error)
	SaveProfile(profile ProfileData) error
	SaveTask(task TaskRecord) error
	GetTasks() ([]TaskRecord, error)
	GetTask(id string) (*TaskRecord, error)
	DeleteTask(id string) error
	GetShareActions() ([]ShareAction, error)
	GetShareAction(id string) (*ShareAction, error)
	UpsertShareAction(action ShareAction) error
	DeleteShareAction(id string) error
	SaveGuardianship(record GuardianshipRecord) error
	GetGuardianships() ([]GuardianshipRecord, error)
	GetGuardianship(id string) (*GuardianshipRecord, error)
	GetGuardianshipByDependentAID(dependentAID string) (*GuardianshipRecord, error)
	DeleteGuardianship(id string) error
	SaveServiceProvider(record ServiceProviderRecord) error
	GetServiceProviders() ([]ServiceProviderRecord, error)
	GetServiceProvider(id string) (*ServiceProviderRecord, error)
	GetServiceProvidersByCategory(category string) ([]ServiceProviderRecord, error)
	GetServiceProvidersByStatus(status string) ([]ServiceProviderRecord, error)
	DeleteServiceProvider(id string) error
	ResetAll() error
	Close() error
}

type FileStore struct {
	dir      string
	mu       sync.RWMutex
	counters map[string]int // persisted high-water marks for relationship indices
}

// NewFileStore is TEST-ONLY: the running agent uses SQLiteStore. FileStore does
// not implement Store, so a restore (recovery.Service takes a Store) cannot be
// pointed at it, and nothing writes contact_kels.json back from a backup. Its
// SaveContactKEL applies the same rules as the SQLite one (forward-only, key
// from the events) because tests save through it.
func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create store directory: %w", err)
	}
	fs := &FileStore{dir: dir, counters: map[string]int{}}
	if err := fs.loadCounters(); err != nil {
		return nil, err
	}
	log.Printf("[store] Initialized file store at: %s", dir)
	return fs, nil
}

func (s *FileStore) loadCounters() error {
	// Only what was stored is loaded. A pool's first index comes from PoolBase
	// when it is allocated, so this store and the SQLite one start each pool
	// in the same place from one definition.
	path := filepath.Join(s.dir, "counters.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s.counters = map[string]int{}
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &s.counters); err != nil {
		return err
	}
	if s.counters == nil {
		s.counters = map[string]int{}
	}
	return nil
}

func (s *FileStore) saveCountersLocked() error {
	path := filepath.Join(s.dir, "counters.json")
	b, err := json.MarshalIndent(s.counters, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0600)
}

func (s *FileStore) SaveEvent(record EventRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	events, err := s.loadEvents()
	if err != nil {
		events = []EventRecord{}
	}

	events = append(events, record)

	return s.writeJSON(filepath.Join(s.dir, "kel.json"), events)
}

// SaveSupersedingEvent writes the record of what was superseded first and the
// log, with the rotation in place of what it superseded, second, so a crash
// between the two leaves the events in both places rather than in neither.
func (s *FileStore) SaveSupersedingEvent(record EventRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	aid, fromSN := record.AID, record.SequenceNumber
	events, err := s.loadEvents()
	if err != nil {
		return err
	}
	var aside []EventRecord
	if b, err := os.ReadFile(filepath.Join(s.dir, "kel_superseded.json")); err == nil {
		_ = json.Unmarshal(b, &aside)
	}
	kept := events[:0]
	for _, e := range events {
		if e.AID == aid && e.SequenceNumber >= fromSN {
			aside = append(aside, e)
			continue
		}
		kept = append(kept, e)
	}
	if err := s.writeJSON(filepath.Join(s.dir, "kel_superseded.json"), aside); err != nil {
		return err
	}
	return s.writeJSON(filepath.Join(s.dir, "kel.json"), append(kept, record))
}

// SetAsideEventsFrom is SaveSupersedingEvent without the event that takes the
// place: the record of what was set aside is written first and the log second,
// so a crash between the two leaves the events in both places rather than in
// neither.
func (s *FileStore) SetAsideEventsFrom(aid string, fromSN int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	events, err := s.loadEvents()
	if err != nil {
		return err
	}
	var aside []EventRecord
	if b, err := os.ReadFile(filepath.Join(s.dir, "kel_superseded.json")); err == nil {
		_ = json.Unmarshal(b, &aside)
	}
	var kept []EventRecord
	moved := false
	for _, e := range events {
		if e.AID == aid && e.SequenceNumber >= fromSN {
			aside, moved = append(aside, e), true
			continue
		}
		kept = append(kept, e)
	}
	if !moved {
		return nil
	}
	if err := s.writeJSON(filepath.Join(s.dir, "kel_superseded.json"), aside); err != nil {
		return err
	}
	return s.writeJSON(filepath.Join(s.dir, "kel.json"), kept)
}

func (s *FileStore) SupersededEvents(aid string) ([]EventRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var aside, out []EventRecord
	if b, err := os.ReadFile(filepath.Join(s.dir, "kel_superseded.json")); err == nil {
		if err := json.Unmarshal(b, &aside); err != nil {
			return nil, err
		}
	}
	for _, e := range aside {
		if e.AID == aid {
			out = append(out, e)
		}
	}
	return out, nil
}

// SaveRestoredIdentity writes the log first and the identity record last, so
// an identity is never recorded over a log that is not all there.
func (s *FileStore) SaveRestoredIdentity(events []EventRecord, state IdentityState, proof foundingproof.Proof) error {
	for _, ev := range events {
		if err := s.SaveEvent(ev); err != nil {
			return err
		}
	}
	return s.RecordFirstIdentity(state, proof)
}

func (s *FileStore) GetEvents(aid string) ([]EventRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	events, err := s.loadEvents()
	if err != nil {
		return nil, err
	}

	var filtered []EventRecord
	for _, e := range events {
		if e.AID == aid {
			filtered = append(filtered, e)
		}
	}
	return filtered, nil
}

func (s *FileStore) AIDsOfEvent(said string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events, err := s.loadEvents()
	if err != nil {
		return nil, err
	}
	var aids []string
	for _, e := range events {
		if eventSAIDIs(e.EventJSON, said) && !slices.Contains(aids, e.AID) {
			aids = append(aids, e.AID)
		}
	}
	return aids, nil
}

// eventSAIDIs reports whether the stored event JSON's d field is said.
func eventSAIDIs(eventJSON, said string) bool {
	var ked struct {
		D string `json:"d"`
	}
	return said != "" && json.Unmarshal([]byte(eventJSON), &ked) == nil && ked.D == said
}

func (s *FileStore) GetIdentity() (*IdentityState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadIdentity()
}

func (s *FileStore) loadIdentity() (*IdentityState, error) {
	path := filepath.Join(s.dir, "identity.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read identity: %w", err)
	}

	var state IdentityState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("failed to parse identity: %w", err)
	}
	return &state, nil
}

// SaveIdentity updates the identity record that is there, as the SQLite store
// does: it never creates one and refuses a change of identifier.
func (s *FileStore) SaveIdentity(state IdentityState) error {
	held, err := s.GetIdentity()
	if err != nil {
		return err
	}
	if held == nil || held.AID == "" {
		return ErrNoIdentityToUpdate
	}
	if held.AID != state.AID {
		return fmt.Errorf("%w: it holds %s, not %s", ErrIdentifierMayNotChange, held.AID, state.AID)
	}
	// As the SQLite store does, a save leaves the mark SetNoLongerListed
	// keeps as it is, except on a record handed over, which carries none.
	state.NoLongerListed = held.NoLongerListed
	state.RotatedElsewhere = held.RotatedElsewhere
	if state.HandedOver {
		state.NoLongerListed = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "identity.json"), state)
}

// SetNoLongerListed records or clears the mark on the identity held.
func (s *FileStore) SetNoLongerListed(aid, said string) error {
	held, err := s.GetIdentity()
	if err != nil {
		return err
	}
	if held == nil || held.AID != aid {
		return ErrNoIdentityToUpdate
	}
	if said != "" && held.HandedOver {
		return ErrHandedOverIsNotMarked
	}
	held.NoLongerListed = said
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "identity.json"), *held)
}

// SetRotatedElsewhere records the mark on the identity held.
func (s *FileStore) SetRotatedElsewhere(aid, said string) error {
	held, err := s.GetIdentity()
	if err != nil {
		return err
	}
	if held == nil || held.AID != aid {
		return ErrNoIdentityToUpdate
	}
	held.RotatedElsewhere = said
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "identity.json"), *held)
}

// RecordFirstIdentity writes the first identity record, behind proof, as the
// SQLite store does.
func (s *FileStore) RecordFirstIdentity(state IdentityState, proof foundingproof.Proof) error {
	if !proof.Holds() || proof.AID() == "" || proof.AID() != state.AID {
		return ErrFirstIdentityNotProved
	}
	held, err := s.GetIdentity()
	if err != nil {
		return err
	}
	if held != nil && held.AID != "" && !proof.OfAFixtureIdentity() {
		if held.AID != state.AID {
			return fmt.Errorf("%w: it holds %s, not %s", ErrIdentifierMayNotChange, held.AID, state.AID)
		}
		return fmt.Errorf("the identity %s is already recorded here; a record that is there is updated, not recorded again", held.AID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !proof.OfAFixtureIdentity() {
		if err := s.keepOnlyTheProvedLog(state.AID, proof); err != nil {
			return err
		}
	}
	return s.writeJSON(filepath.Join(s.dir, "identity.json"), asProved(state, proof))
}

// keepOnlyTheProvedLog is theStoredLogIsTheProvedLog for this store: the
// events of aid kept are the ones proof checked, each once, with the
// signatures it checked, and a checked event that is not stored refuses the
// record. Called with s.mu held.
func (s *FileStore) keepOnlyTheProvedLog(aid string, proof foundingproof.Proof) error {
	events, err := s.loadEvents()
	if err != nil {
		return err
	}
	proved := map[int]foundingproof.Checked{}
	for _, e := range proof.Log() {
		proved[e.SN] = e
	}
	found := map[int]bool{}
	kept := events[:0:0]
	for _, e := range events {
		if e.AID != aid {
			kept = append(kept, e)
			continue
		}
		raw, _, rerr := whatAnEventIs(e)
		want, ok := proved[e.SequenceNumber]
		if rerr != nil || !ok || found[e.SequenceNumber] || !bytes.Equal(raw, want.Raw) {
			continue
		}
		found[e.SequenceNumber] = true
		e.Signatures = slices.Clone(want.Sigs)
		e.CesrSignature = ""
		if len(want.Sigs) > 0 {
			e.CesrSignature = want.Sigs[0]
		}
		kept = append(kept, e)
	}
	for sn := range proved {
		if !found[sn] {
			return fmt.Errorf("%w: the event at %d of %s is not stored", ErrStoredLogIsNotTheProvedLog, sn, aid)
		}
	}
	return s.writeJSON(filepath.Join(s.dir, "kel.json"), kept)
}

func (s *FileStore) SaveContact(contact ContactRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	contacts, err := s.loadContacts()
	if err != nil {
		contacts = []ContactRecord{}
	}

	updated := false
	for i, c := range contacts {
		if c.AID == contact.AID {
			contacts[i] = contact
			updated = true
			break
		}
	}
	if !updated {
		contacts = append(contacts, contact)
	}

	return s.writeJSON(filepath.Join(s.dir, "contacts.json"), contacts)
}

func (s *FileStore) GetContacts() ([]ContactRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.loadContacts()
}

func (s *FileStore) GetContact(aid string) (*ContactRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	contacts, err := s.loadContacts()
	if err != nil {
		return nil, err
	}

	for _, c := range contacts {
		if c.AID == aid {
			return &c, nil
		}
	}
	return nil, nil
}

func (s *FileStore) DeleteContact(aid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	contacts, err := s.loadContacts()
	if err != nil {
		return err
	}

	var filtered []ContactRecord
	for _, c := range contacts {
		if c.AID != aid {
			filtered = append(filtered, c)
		}
	}

	return s.writeJSON(filepath.Join(s.dir, "contacts.json"), filtered)
}

func (s *FileStore) GetContactsByStatus(status string) ([]ContactRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	contacts, err := s.loadContacts()
	if err != nil {
		return nil, err
	}

	var filtered []ContactRecord
	for _, c := range contacts {
		if c.Status == status {
			filtered = append(filtered, c)
		}
	}
	return filtered, nil
}

func (s *FileStore) GetSettings() (*SettingsData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	path := filepath.Join(s.dir, "settings.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read settings: %w", err)
	}

	var settings SettingsData
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("failed to parse settings: %w", err)
	}
	return &settings, nil
}

func (s *FileStore) SaveSettings(settings SettingsData) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeJSON(filepath.Join(s.dir, "settings.json"), settings)
}

func (s *FileStore) Close() error {
	return nil
}

func (s *FileStore) AllocateNextRelationshipIndex(namespace string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := allocatable(namespace); err != nil {
		return 0, err
	}
	base, _ := PoolBase(namespace)
	if s.counters == nil {
		s.counters = map[string]int{}
	}
	// Each pool starts at its own base (PoolBase), as in the SQLite store,
	// because every pairwise key is derived from one root seed and an index:
	// two pools allocating from the same range hand out the same key for
	// unrelated purposes. A counter stored below its base, written when this
	// store started pools at 1, moves up to the base rather than carrying on
	// in another pool's range. An index this pool already handed out is never
	// handed out again: the counter only ever rises.
	idx := s.counters[namespace]
	if idx < base {
		idx = base
	}
	if err := withinItsRange(namespace, idx); err != nil {
		return 0, err
	}
	s.counters[namespace] = idx + 1
	if err := s.saveCountersLocked(); err != nil {
		return 0, err
	}
	return idx, nil
}

func (s *FileStore) loadContacts() ([]ContactRecord, error) {
	path := filepath.Join(s.dir, "contacts.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []ContactRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read contacts: %w", err)
	}

	var contacts []ContactRecord
	if err := json.Unmarshal(data, &contacts); err != nil {
		return nil, fmt.Errorf("failed to parse contacts: %w", err)
	}
	return contacts, nil
}

func (s *FileStore) loadEvents() ([]EventRecord, error) {
	path := filepath.Join(s.dir, "kel.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []EventRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read KEL: %w", err)
	}

	var events []EventRecord
	if err := json.Unmarshal(data, &events); err != nil {
		return nil, fmt.Errorf("failed to parse KEL: %w", err)
	}
	return events, nil
}

func (s *FileStore) SavePendingRequest(req PendingRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	requests, err := s.loadPendingRequests()
	if err != nil {
		requests = []PendingRequest{}
	}

	updated := false
	for i, r := range requests {
		if r.AID == req.AID {
			requests[i] = req
			updated = true
			break
		}
	}
	if !updated {
		requests = append(requests, req)
	}

	return s.writeJSON(filepath.Join(s.dir, "pending_requests.json"), requests)
}

func (s *FileStore) GetPendingRequests() ([]PendingRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	requests, err := s.loadPendingRequests()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var active []PendingRequest
	var expired []string
	for _, r := range requests {
		expiry, err := time.Parse(time.RFC3339, r.ExpiresAt)
		if err != nil || now.Before(expiry) {
			active = append(active, r)
		} else {
			expired = append(expired, r.AID)
		}
	}

	if len(expired) > 0 {
		s.writeJSON(filepath.Join(s.dir, "pending_requests.json"), active)
		log.Printf("[store] Auto-deleted %d expired pending requests", len(expired))
	}

	if active == nil {
		active = []PendingRequest{}
	}
	return active, nil
}

func (s *FileStore) DeletePendingRequest(aid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	requests, err := s.loadPendingRequests()
	if err != nil {
		return err
	}

	var filtered []PendingRequest
	for _, r := range requests {
		if r.AID != aid {
			filtered = append(filtered, r)
		}
	}

	return s.writeJSON(filepath.Join(s.dir, "pending_requests.json"), filtered)
}

func (s *FileStore) loadPendingRequests() ([]PendingRequest, error) {
	path := filepath.Join(s.dir, "pending_requests.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []PendingRequest{}, nil
		}
		return nil, fmt.Errorf("failed to read pending requests: %w", err)
	}

	var requests []PendingRequest
	if err := json.Unmarshal(data, &requests); err != nil {
		return nil, fmt.Errorf("failed to parse pending requests: %w", err)
	}
	return requests, nil
}

func (s *FileStore) GetProfile() (*ProfileData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	path := filepath.Join(s.dir, "profile.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read profile: %w", err)
	}

	var profile ProfileData
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, fmt.Errorf("failed to parse profile: %w", err)
	}
	return &profile, nil
}

func (s *FileStore) SaveProfile(profile ProfileData) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeJSON(filepath.Join(s.dir, "profile.json"), profile)
}

func (s *FileStore) SavePresentation(record PresentationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	pres, err := s.loadPresentations()
	if err != nil {
		pres = map[string]PresentationRecord{}
	}
	pres[record.SAID] = record
	return s.writeJSON(filepath.Join(s.dir, "presentations.json"), pres)
}

func (s *FileStore) GetPresentation(said string) (*PresentationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pres, err := s.loadPresentations()
	if err != nil {
		return nil, err
	}
	r, ok := pres[said]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (s *FileStore) GetPresentations() ([]PresentationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pres, err := s.loadPresentations()
	if err != nil {
		return nil, err
	}
	list := make([]PresentationRecord, 0, len(pres))
	for _, p := range pres {
		list = append(list, p)
	}
	return list, nil
}

func (s *FileStore) loadPresentations() (map[string]PresentationRecord, error) {
	path := filepath.Join(s.dir, "presentations.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]PresentationRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read presentations: %w", err)
	}
	var pres map[string]PresentationRecord
	if err := json.Unmarshal(data, &pres); err != nil {
		return nil, fmt.Errorf("failed to parse presentations: %w", err)
	}
	return pres, nil
}

func (s *FileStore) GetCredential(said string) (*CredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	creds, err := s.loadCredentials()
	if err != nil {
		return nil, err
	}
	r, ok := creds[said]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (s *FileStore) GetCredentials() ([]CredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	creds, err := s.loadCredentials()
	if err != nil {
		return nil, err
	}
	list := make([]CredentialRecord, 0, len(creds))
	for _, c := range creds {
		list = append(list, c)
	}
	return list, nil
}

func (s *FileStore) credentialsFile() string { return filepath.Join(s.dir, "credentials.json") }

func (s *FileStore) loadCredentials() (map[string]CredentialRecord, error) {
	data, err := os.ReadFile(s.credentialsFile())
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]CredentialRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read credentials: %w", err)
	}
	var creds map[string]CredentialRecord
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("failed to parse credentials: %w", err)
	}
	return creds, nil
}

func (s *FileStore) GetCredentialsFiltered(role, status string) ([]CredentialRecord, error) {
	// FileStore is only used in tests/mobile fallback; full filtering not needed.
	return s.GetCredentials()
}

func (s *FileStore) SaveCredentialSchema(record CredentialSchemaRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	schemas, err := s.loadCredentialSchemas()
	if err != nil {
		schemas = map[string]CredentialSchemaRecord{}
	}
	schemas[record.SAID] = record
	return s.writeJSON(filepath.Join(s.dir, "credential_schemas.json"), schemas)
}

func (s *FileStore) GetCredentialSchemas() ([]CredentialSchemaRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	schemas, err := s.loadCredentialSchemas()
	if err != nil {
		return nil, err
	}
	list := make([]CredentialSchemaRecord, 0, len(schemas))
	for _, sc := range schemas {
		list = append(list, sc)
	}
	return list, nil
}

func (s *FileStore) GetCredentialSchema(said string) (*CredentialSchemaRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	schemas, err := s.loadCredentialSchemas()
	if err != nil {
		return nil, err
	}
	r, ok := schemas[said]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (s *FileStore) loadCredentialSchemas() (map[string]CredentialSchemaRecord, error) {
	path := filepath.Join(s.dir, "credential_schemas.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]CredentialSchemaRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read credential schemas: %w", err)
	}
	var schemas map[string]CredentialSchemaRecord
	if err := json.Unmarshal(data, &schemas); err != nil {
		return nil, fmt.Errorf("failed to parse credential schemas: %w", err)
	}
	return schemas, nil
}

func (s *FileStore) SaveContactKEL(record ContactKELRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// A file that cannot be read says nothing about what it held. Treating it
	// as empty skipped the guard and then wrote over every log in it, so the
	// save is refused instead, naming the file.
	kels, err := s.loadContactKELs()
	if err != nil {
		return fmt.Errorf("refusing to save the log for %s, because %s cannot be read and may hold verified logs: %w",
			record.AID, filepath.Join(s.dir, "contact_kels.json"), err)
	}
	record.sealFromVerifiedBytes()
	if err := record.settleCurrentKey(); err != nil {
		return err
	}
	if held, ok := kels[record.AID]; ok {
		held.sealFromVerifiedBytes()
		if err := refuseAnEarlierLog(&held, record); err != nil {
			return err
		}
	}
	kels[record.AID] = record
	return s.writeJSON(filepath.Join(s.dir, "contact_kels.json"), kels)
}

func (s *FileStore) GetContactKEL(aid string) (*ContactKELRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	kels, err := s.loadContactKELs()
	if err != nil {
		return nil, err
	}
	r, ok := kels[aid]
	if !ok {
		return nil, nil
	}
	r.sealFromVerifiedBytes()
	return &r, nil
}

// sealFromVerifiedBytes makes a verified record say only what was verified:
// KelVerified is a verdict on each event's raw bytes and signature, so every
// other field of the log is derived from those bytes, on the way in and on the
// way out (a record stored before this was kept is corrected when read).
func (r *ContactKELRecord) sealFromVerifiedBytes() {
	r.KEL, r.KelVerified, r.ValidationErrors = drivers.SealedKEL(r.KEL, r.KelVerified, r.ValidationErrors)
}

// reverify takes away a verified mark the log's own signatures do not earn. A
// backup's kel_verified is a claim by whoever made the file, so a restore
// validates the log again and believes the result: a log that fails (an event
// not signed by the key in force, a log of another identifier) is unverified,
// which leaves a held verified log in place under refuseAnEarlierLog.
func (r *ContactKELRecord) reverify() {
	if !r.KelVerified {
		return
	}
	in, ok := drivers.ValidateKELInputFromRecords(r.AID, r.KEL)
	if ok {
		if res, err := drivers.ValidateKELFromBytes(in); err == nil && res.KelVerified {
			return
		}
	}
	r.KelVerified = false
	r.ValidationErrors = append(append([]string(nil), r.ValidationErrors...),
		"the backup marks the log verified, but validating it again does not verify it")
}

func (s *FileStore) loadContactKELs() (map[string]ContactKELRecord, error) {
	path := filepath.Join(s.dir, "contact_kels.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]ContactKELRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read contact KELs: %w", err)
	}
	var kels map[string]ContactKELRecord
	if err := json.Unmarshal(data, &kels); err != nil {
		return nil, fmt.Errorf("failed to parse contact KELs: %w", err)
	}
	return kels, nil
}

// SaveWitnessReceipt keeps a receipt that verifies, replacing whatever was held
// for that event and witness. See a_receipt_is_kept_only_if_it_verifies.go.
func (s *FileStore) SaveWitnessReceipt(record WitnessReceiptRecord) error {
	if err := checkReceiptToSave(record); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	receipts, err := s.loadWitnessReceipts()
	if err != nil {
		receipts = map[string][]WitnessReceiptRecord{}
	}
	key := record.EventSAID
	existing := receipts[key]
	replaced := false
	for i, r := range existing {
		if r.WitnessAID == record.WitnessAID {
			existing[i] = record
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, record)
	}
	receipts[key] = existing
	return s.writeJSON(filepath.Join(s.dir, "witness_receipts.json"), receipts)
}

func (s *FileStore) GetWitnessReceipts(eventSAID string) ([]WitnessReceiptRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	receipts, err := s.loadWitnessReceipts()
	if err != nil {
		return nil, err
	}
	return verifiedReceipts(receipts[eventSAID]), nil
}

func (s *FileStore) loadWitnessReceipts() (map[string][]WitnessReceiptRecord, error) {
	path := filepath.Join(s.dir, "witness_receipts.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string][]WitnessReceiptRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read witness receipts: %w", err)
	}
	var receipts map[string][]WitnessReceiptRecord
	if err := json.Unmarshal(data, &receipts); err != nil {
		return nil, fmt.Errorf("failed to parse witness receipts: %w", err)
	}
	return receipts, nil
}

// ── Guardianship (FileStore stubs — SQLiteStore is the active implementation) ─

func (s *FileStore) SaveGuardianship(record GuardianshipRecord) error {
	return fmt.Errorf("guardianship not supported by FileStore — use SQLiteStore")
}

func (s *FileStore) GetGuardianships() ([]GuardianshipRecord, error) {
	return []GuardianshipRecord{}, nil
}

func (s *FileStore) GetGuardianship(id string) (*GuardianshipRecord, error) {
	return nil, nil
}

func (s *FileStore) GetGuardianshipByDependentAID(dependentAID string) (*GuardianshipRecord, error) {
	return nil, nil
}

func (s *FileStore) DeleteGuardianship(id string) error {
	return fmt.Errorf("guardianship not supported by FileStore — use SQLiteStore")
}

// ── Service Provider (FileStore stubs — SQLiteStore is the active implementation) ─

func (s *FileStore) SaveServiceProvider(record ServiceProviderRecord) error {
	return fmt.Errorf("service providers not supported by FileStore — use SQLiteStore")
}

func (s *FileStore) GetServiceProviders() ([]ServiceProviderRecord, error) {
	return []ServiceProviderRecord{}, nil
}

func (s *FileStore) GetServiceProvider(id string) (*ServiceProviderRecord, error) {
	return nil, nil
}

func (s *FileStore) GetServiceProvidersByCategory(category string) ([]ServiceProviderRecord, error) {
	return []ServiceProviderRecord{}, nil
}

func (s *FileStore) GetServiceProvidersByStatus(status string) ([]ServiceProviderRecord, error) {
	return []ServiceProviderRecord{}, nil
}

func (s *FileStore) DeleteServiceProvider(id string) error {
	return fmt.Errorf("service providers not supported by FileStore — use SQLiteStore")
}

func (s *FileStore) ResetAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	files := []string{"identity.json", "kel.json", "contacts.json", "settings.json", "pending_requests.json", "profile.json", "endpoint.json", "contact_kels.json", "credentials.json", "credential_issuer_answers.json", "credential_schemas.json", "presentations.json", "witness_receipts.json", "service_credentials.enc"}
	for _, f := range files {
		path := filepath.Join(s.dir, f)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", f, err)
		}
	}
	return nil
}

func (s *FileStore) writeJSON(path string, v interface{}) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal data: %w", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}
	return nil
}

// SaveEndpointRecord stores a controller's statement of where it currently is.
//
// Keyed by SAID, so replaying the same record is idempotent — a witness that
// receives it twice holds it once. Superseding is by publishing a NEW record
// rather than mutating this one: the old statement stays until something more
// recent says otherwise, which is what lets a counterparty tell "moved" from
// "never said".
func (s *FileStore) SaveEndpointRecord(record EndpointRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	records, err := s.loadEndpointRecords()
	if err != nil {
		records = map[string]EndpointRecord{}
	}
	records[record.SAID] = record
	return s.writeJSON(filepath.Join(s.dir, "endpoint_records.json"), records)
}

// ReplaceEndpointRecord holds record as the only one of its controller and
// route. A file that cannot be read is an error and is left as it is: this is
// reached by a route open to anybody, and starting over from an empty map would
// let a stranger wipe every record held.
func (s *FileStore) ReplaceEndpointRecord(record EndpointRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	records, err := s.loadEndpointRecords()
	if err != nil {
		return err
	}
	for said, r := range records {
		if r.CID == record.CID && r.Route == record.Route {
			delete(records, said)
		}
	}
	records[record.SAID] = record
	return s.writeJSON(filepath.Join(s.dir, "endpoint_records.json"), records)
}

// GetEndpointRecords returns every endpoint statement held for a controller,
// most recently received first — the answer to "where is this identity now".
func (s *FileStore) GetEndpointRecords(cid string) ([]EndpointRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	records, err := s.loadEndpointRecords()
	if err != nil {
		return nil, err
	}
	var out []EndpointRecord
	for _, r := range records {
		if r.CID == cid {
			out = append(out, r)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ReceivedAt > out[j-1].ReceivedAt; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (s *FileStore) loadEndpointRecords() (map[string]EndpointRecord, error) {
	path := filepath.Join(s.dir, "endpoint_records.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]EndpointRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read endpoint records: %w", err)
	}
	records := map[string]EndpointRecord{}
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("failed to parse endpoint records: %w", err)
	}
	return records, nil
}

// SaveSigningRequest stores or updates a request for the controller device.
//
// Upsert rather than insert-only, because the same record moves through
// pending, then signed or refused, and keeping one row is what lets "you were
// asked and said no" be told apart from "you were never asked".
func (s *FileStore) SaveSigningRequest(req SigningRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	requests, err := s.loadSigningRequests()
	if err != nil {
		requests = map[string]SigningRequest{}
	}
	requests[req.ID] = req
	return s.writeJSON(filepath.Join(s.dir, "signing_requests.json"), requests)
}

func (s *FileStore) GetSigningRequest(id string) (*SigningRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	requests, err := s.loadSigningRequests()
	if err != nil {
		return nil, err
	}
	r, ok := requests[id]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

// GetPendingSigningRequests returns what is still waiting, oldest first — the
// order somebody would want to work through them.
func (s *FileStore) GetPendingSigningRequests() ([]SigningRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	requests, err := s.loadSigningRequests()
	if err != nil {
		return nil, err
	}
	var out []SigningRequest
	for _, r := range requests {
		if r.Status == "pending" {
			out = append(out, r)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt < out[j-1].CreatedAt; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (s *FileStore) loadSigningRequests() (map[string]SigningRequest, error) {
	path := filepath.Join(s.dir, "signing_requests.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]SigningRequest{}, nil
		}
		return nil, fmt.Errorf("failed to read signing requests: %w", err)
	}
	requests := map[string]SigningRequest{}
	if err := json.Unmarshal(data, &requests); err != nil {
		return nil, fmt.Errorf("failed to parse signing requests: %w", err)
	}
	return requests, nil
}

// TELPush is a registry event (a registry inception, an issuance or a
// revocation) this identity made, as published, waiting to be sent to the
// witnesses its key log names.
type TELPush struct {
	IssuerAID string
	SAID      string
	Kind      string // "vcp", "iss" or "rev"
	RawB64    string
	CreatedAt string
	Attempts  int
	LastError string
	// NextAttemptAt is when it may be tried again (RFC 3339); empty is now.
	NextAttemptAt string
}
