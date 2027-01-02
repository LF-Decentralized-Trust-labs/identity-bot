// Package addon is the plug-in point for an add-on: the handle an add-on has
// on the Identity Agent core it is built into, beyond the server's exported
// API.
//
// An add-on is a Go package an app chooses to include alongside the core. It
// registers with server.RegisterAddon from its init, so importing it is what
// includes it, and it may live in any module: the core never imports one.
// What it gives the core is server.Addon; what it may ask of the server it
// runs on is exactly this package: Host, for one server, and Helpers, for
// what needs no server. Its tests build their worlds with addontest.
//
// The core's rules hold for every add-on, whoever wrote it. The add-ons are
// settled when server.New first runs, and none registers after. Every route
// an add-on mounts lies under a prefix it owns, which no core route and no
// other add-on's prefix can match, and a route mounted twice stops the
// server. When the core asks the add-ons who a caller is, an answer more than
// one gives is nobody's, and an error fails closed. An add-on's rules for a
// machine acting for the owner can only make a route harder to reach.
//
// None of this is a security boundary. An add-on is code the app's maker
// chose to link into the same process, and such code can reach anything in
// that process. What the handle does is keep the core's secrets and owner-only
// handlers off the add-on's ordinary path: it signs as the identity rather
// than giving out the key, and it offers no core handler or router. The
// server hands it out only through this package (internal/hostlink), so every
// use is found here, and a program that includes no add-on links none of it.
// Which code is trusted is decided by whoever builds the app, by choosing its
// add-ons.
//
// Every method calls the server's own: nothing here is a second copy.
package addon

import (
	"context"
	"identity-agent-core/asset"
	"identity-agent-core/authprovider"
	"identity-agent-core/didcomm"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/internal/hostlink"
	"identity-agent-core/limits"
	"identity-agent-core/permission"
	"identity-agent-core/schemas"
	"identity-agent-core/secureenclave"
	"identity-agent-core/server"
	"identity-agent-core/store"
	"net/http"
	"time"
)

// The plain data the core and an add-on hand each other.
type (
	// Authority is who authorised a credential.
	Authority = coretypes.Authority
	// SignedRequest is a request exactly as it was signed, with its body.
	SignedRequest = coretypes.SignedRequest
	// Signer is one of the people who sign for this identity.
	Signer = coretypes.Signer
	// ControllerProof is a controller's signature over a request, as proof
	// of what the person behind it asked.
	ControllerProof = coretypes.ControllerProof
	// AppCaller is the app behind a request its back end signed as the app.
	AppCaller = server.AppCaller
	// AgentRef is an AI agent an identity holds, as its asset names it.
	AgentRef = coretypes.AgentRef
	// GrantRef is a grant an identity issued, by its SAID.
	GrantRef = coretypes.GrantRef
	// OwnEvidence is what is kept with a message from one of this Identity
	// Agent's own AI agents, so its proof is checked again later from it
	// alone.
	OwnEvidence = coretypes.OwnEvidence
	// LogSignerRecord is which identity signs the governance log, and where
	// its signed chain begins.
	LogSignerRecord = coretypes.LogSignerRecord
	// KeySigner signs with one key the core holds, which stays in the core.
	KeySigner = coretypes.KeySigner
	// OwnerConsentAct is what an add-on registers for a route it mounted so
	// the owner can be asked to approve a request to it on their own device
	// (Host.RegisterOwnerConsentAct).
	OwnerConsentAct = server.OwnerConsentAct
	// KeptOpen is what let in a request that goes on (Host.KeepOpen).
	KeptOpen = server.KeptOpen
	// FrozenRequest is the request the owner is asked to approve, exactly as
	// it will run.
	FrozenRequest = server.FrozenRequest
)

// QuotedLabel is a name somebody chose as an owner is shown it in an act's
// wording: in quotes, on one line, without the characters that are not shown
// as themselves (zero-width and other format characters), cut to 40
// characters.
func QuotedLabel(name string) string { return server.QuotedLabel(name) }

// ErrKeysUnavailable is a key the core holds and cannot read right now: the
// Identity Agent's fault, not the caller's. MessagingKeysOf, PackSignedAs and
// OpenSealedTo return it, wrapped, for that and for nothing else.
var ErrKeysUnavailable = coretypes.ErrKeysUnavailable

// RefuseAnAppOverItsRate answers 429 with a Retry-After when err, from
// ThePersonAsking, says the app is over its request rate, and reports whether
// it did. Every route that asks ThePersonAsking calls it before its own errors.
func RefuseAnAppOverItsRate(w http.ResponseWriter, err error) bool {
	return server.RefuseAnAppOverItsRate(w, err)
}

// Of is the handle on s.
func Of(s *server.CoreServer) Host { return server.AddonHost(s, hostlink.New()).(Host) }

// Shared is the handle on what needs no server.
func Shared() Helpers { return server.AddonHost(nil, hostlink.New()).(Helpers) }

// Host is what an add-on may ask of the server it runs on.
type Host interface {
	// AddonState is what an add-on keeps for this server under key, made by
	// make the first time it is asked for. Keep a key of an unexported type
	// of the add-on's own, so no two add-ons share one.
	AddonState(key any, make func() any) any
	// AppLimits is what apps are held to, the numbers an add-on that keeps a
	// conversation trail or a delivery queue builds them from.
	AppLimits() limits.Limits

	AnchorRecord() (bool, error)
	AssetHandler() *asset.Handler
	// AuthorityOf is who authorised r. For a machine's request it holds the
	// machine's grant against being withdrawn or replaced until the returned
	// func is called, so call it as soon as what rests on the grant is done,
	// and do not ask the host to grant, withdraw or bind a machine (BindSigner)
	// before it is called: those wait for the hold, and would wait forever.
	AuthorityOf(r *http.Request) (Authority, func(), error)
	AwaitingFor(holder string, pending bool) string
	BindSigner(aid string, signer string) (server.ControllerGrant, error)
	// EndBrowserKeys ends, before its lifetime is up, what a sign-in let a
	// browser's key say: the key with this thumbprint, or, when thumbprint is
	// empty, every key the person (by their identifier at the asset) holds. r is
	// the request the app's back end signed, and the asset is that app's own,
	// never one the caller names. It returns how many
	// records ended. An app calls it when it signs a person out.
	EndBrowserKeys(r *http.Request, thumbprint, person string) (int, error)
	// AppKeyStillSpeaks is whether the key with this thumbprint still speaks for the
	// person at the app's own asset (callerAsset, found by the add-on as for EndAppKey):
	// not ended, not lapsed, its front-end kind not switched off, the person still admitted.
	AppKeyStillSpeaks(callerAsset, thumbprint, person string) bool
	// EndAppKey is EndBrowserKeys for an add-on that has authenticated the app's
	// machine itself: callerAsset is the app it found asking (never from the request
	// body), the same rules as StartFrontEndKeySignIn hold, and only the named key of
	// that app's own asset ends. How many records ended is returned.
	EndAppKey(r *http.Request, callerAsset, thumbprint string) (int, error)
	CredentialLog(registrySAID string, acdcSAID string) ([]string, string, error)
	DelegatedFromHere(aid string, e OwnEvidence) error
	EngineSigns()
	EnrichProvenCaller(caller *permission.CallerContext)
	FindAgentAssetByAID(aid string) *AgentRef
	FindCapabilityGrant(aid string) *GrantRef
	GetPublicURL(r *http.Request) string
	// StartBrowserKeySignIn is a sign-in as the asset with this id, for the
	// browser key with this RFC 7638 thumbprint (ADR-066): the core's signed
	// challenge, the one POST /api/login/challenge makes, with the secret that
	// releases its result. The person's Identity Agent answers it at the
	// core's own routes.
	StartBrowserKeySignIn(assetID, audience, browserKey, publicURL string) (server.BrowserKeySignIn, error)
	// StartFrontEndKeySignIn is StartBrowserKeySignIn for the kind of front end
	// that holds the key: "browser", or "installed_app" for a key held in the
	// device's secure hardware, whose sign-in is an app-key grant that lasts
	// until it is ended instead of a session that lapses (ADR-072 section 4).
	// callerAsset is the app the add-on found asking from its own verified
	// binding (never from the request body); when the core itself verified r as
	// signed by an app, that app is the one asking and callerAsset must agree
	// or be "". r must not come from a web page, and assetID must be the asking
	// app's own. An installed_app
	// sign-in must carry proof, a hardware attestation of the key that the core
	// verifies against the program the app's owner named; naming the kind is
	// not proof.
	StartFrontEndKeySignIn(r *http.Request, callerAsset, assetID, audience, key, frontEnd, publicURL string, proof *server.InstalledAppKeyProof) (server.BrowserKeySignIn, error)
	// BeginInstalledAppKey is the first step of an installed_app sign-in: the
	// core issues the challenge the installed app's hardware attests its key
	// with, for one attestation, one use, expiring in minutes (the same caller
	// rules as StartFrontEndKeySignIn). The proof passed to StartFrontEndKeySignIn
	// names the ask and carries the key's signature over
	// server.InstalledAppSignInStatement for it.
	BeginInstalledAppKey(r *http.Request, callerAsset, assetID string) (server.InstalledAppKeyAsk, error)
	// MakeInstalledAppKeyCredential is the extra step of a TPM's attestation (the
	// other platforms need none): for the ask BeginInstalledAppKey issued, it
	// makes the credential the installed app's TPM must open with
	// TPM2_ActivateCredential to show its attestation key shares a TPM with an
	// endorsement key a manufacturer certified. The credential is keyed by a
	// secret the core keeps and never gives out, so only a TPM can release what
	// is inside; the app's back end passes the credential to the front end and
	// the released value comes back in the evidence. The ask stays open, up to a
	// few credentials; the evidence passed to StartFrontEndKeySignIn spends it.
	// The same caller rules as BeginInstalledAppKey.
	MakeInstalledAppKeyCredential(r *http.Request, callerAsset, assetID, ask string, req server.TPMCredentialRequest) (*secureenclave.TPMCredential, error)
	// AssetStillAdmits is whether the asset's enrolment policy lets in the
	// person known to it as pairwiseAID now, by MEMBERSHIP only: the
	// membership check the sign-in made, asked again, so a person removed
	// since can be signed out. It does not re-check a required credential
	// (RequiredCredSchema), which needs what the person presented.
	AssetStillAdmits(assetID, pairwiseAID string) (bool, error)
	// BrowserKeySpeaksUntil is whether the key with this RFC 7638 thumbprint
	// still speaks for the person (by their identifier at the asset) at the
	// asset, and until when: the same answer a statement the key signs is
	// judged by (trail.CheckAuthor), so a utility app's back end can end the session
	// it holds for the key when the key stops speaking, and say when that is.
	// A zero time with true is an installed app's grant, which speaks until it
	// is ended. An error is a malformed question, not an answer.
	BrowserKeySpeaksUntil(assetID, pairwiseAID, thumbprint string) (until time.Time, speaks bool, err error)
	// BrowserKeySignInResult is how that sign-in stands, given the asset the asker
	// is (siteAID, the asset's own identifier, as the challenge was signed as), and the session and
	// secret StartBrowserKeySignIn returned. "Verified" carries the browser key
	// the person's signed assertion repeated.
	BrowserKeySignInResult(siteAID, session, collector string) (server.BrowserKeySignInResult, error)
	GrantController(g server.ControllerGrant, now time.Time, by Authority) (server.ControllerGrant, error)
	// GrantsHeldBy is the grants this identity issued to an asset, newest first.
	// usableOnly keeps those in force: not withdrawn, and issued in a registry
	// (ADR-045 Amendment 5). To withdraw all an asset holds, ask with false and
	// keep those whose status IsUsableStatus accepts.
	GrantsHeldBy(agentAID string, usableOnly bool) []store.CredentialRecord
	// GrantsHeldByEach is GrantsHeldBy for many identifiers from one read of
	// the credential store, by identifier; one that holds none is absent. An
	// error says the credential store could not be read: then nothing is known
	// about any of them, which is not the same as each holding none.
	GrantsHeldByEach(agentAIDs []string, usableOnly bool) (map[string][]store.CredentialRecord, error)
	HoldTheRecord() (string, bool, bool, func(), error)
	InBackground(fn func(ctx context.Context))
	InitAssetHandler() error
	// ReviveAssetIdentity puts the identity of the asset stored under assetID
	// back in the key engine after a restart, which holds only the owner's own
	// until an asset's is asked for: asset keys are derived, so the same
	// identity (and identifier) returns. The asset is read from the store, never
	// taken from the caller. Call it when the engine has no log for an asset's
	// name, then ask again. An error says why it could not (no such asset, a
	// delegation still waiting for its key's device, an identifier that does not
	// match the one stored).
	ReviveAssetIdentity(assetID string) error
	IsVaultEntry(name string) bool
	IssueAssetCredential(kind *schemas.AssetGrant, holder string, issuer string, claims map[string]interface{}, expiry string, by Authority) (string, error)
	IssueCapabilityGrant(agent *asset.Asset, by Authority) (string, error)
	IssuedUnderFirstVersionTooLate(rec *store.CredentialRecord) bool
	// BackupSealKeyOf is the public key a utility app's backups are sealed to,
	// at an epoch (the app's identifier, never a display name; epochs start at
	// 1 and stop at MaxBackupEpoch): this Identity Agent's own, one per
	// app and epoch, derived in the core. Public only. With no root seed of the
	// identity's own it fails with ErrNoBackupSeed and makes none.
	BackupSealKeyOf(appAID string, epoch uint32) ([]byte, error)
	// BackupSlotOpens says which of a file's v2 slots one of the app's keys (its
	// epoch maxEpoch, or an earlier one) opens, and whether any does. Nothing
	// comes out of the opening. A file has at most 255 slots.
	BackupSlotOpens(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte) (index int, found bool, err error)
	// ResealBackupSlot opens a file's slot under the app's keys and makes a new
	// slot of the content key for the key of toAppAID at toEpoch, bound to the
	// same file. The core derives that destination key itself: the caller names
	// an app and an epoch, never a key, so the content key only ever goes to a
	// key this Identity Agent holds. The content key stays in the core.
	ResealBackupSlot(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte, toAppAID string, toEpoch uint32) ([]byte, error)
	// SealBackupOpenReply opens a file's slot under the app's keys and seals the
	// content key to restoreKey, for the request whose 32-byte digest this is
	// (the reply opens for that request only). It says which slot opened. It
	// refuses a restore key that is one this Identity Agent holds (a person's
	// key, or the app's at any epoch up to maxEpoch). The core protects the
	// seed and the content key; it does not decide who receives a content key
	// it is asked to seal to the restore key, which is the add-on's consent.
	SealBackupOpenReply(appAID string, maxEpoch uint32, fileID []byte, slots [][]byte, restoreKey, digest []byte) (reply []byte, index int, err error)
	// IsOwnBackupSealKey is whether pub is a key this Identity Agent opens
	// backups with: the person's, an owner identity's at any index a restore
	// searches, or the key of an app named in epochs (the
	// app's identifier to the epoch it is at) at that epoch or an earlier one.
	// With no root seed, a key of the wrong length or an epoch past
	// MaxBackupEpoch it answers true, so a check that wants "not ours"
	// fails.
	IsOwnBackupSealKey(pub []byte, epochs map[string]uint32) bool
	// KeepOpen is what let r in, for a handler that goes on after the gate
	// admitted r: a websocket, or an answer it holds back until there is news.
	// Ask Ended before each thing sent or acted on, and at least every
	// server.StreamsArePingedEvery while nothing is; ask it at once when AskNow
	// says so, which it does when a machine is removed. Close it when the
	// handler ends. It refuses a request the gate admitted as neither the
	// owner's, by their signature or at this computer, nor an authorised
	// machine's.
	KeepOpen(r *http.Request) (*KeptOpen, error)
	KeyCanSign() error
	KeyIsElsewhere() bool
	// MessagingKeysOf are the public DIDComm keys of aid, this Identity
	// Agent's own identity or an asset it holds.
	MessagingKeysOf(aid string) (*didcomm.DID, error)
	// PackSignedAs signs m as aid, with aid's DIDComm keys
	// (didcomm.PackSigned). The keys stay in the core.
	PackSignedAs(aid string, m *didcomm.JWM) (*didcomm.Envelope, error)
	// OpenSealedTo opens env, sealed to aid by sender
	// (didcomm.UnpackAuthcrypt). The keys stay in the core.
	OpenSealedTo(aid string, sender *didcomm.DID, env *didcomm.Envelope) (*didcomm.JWM, error)
	NoteRecorded()
	OwnAgentAtArrival(aid string, did *didcomm.DID) (string, error)
	OwnerAuthority() (*server.OwnerAuthority, error)
	// OwnerControlAskResultFor says how an Ask StartOwnerControlAsk made
	// stands, and hands the owner's checked statement over once, to the holder
	// of the collector secret (ADR-077, amendment of 2026-12-13).
	OwnerControlAskResultFor(session, collector string) (server.OwnerControlAskResult, error)
	PartyConversation(convID string, party string) string
	PersonStillStands(p Signer) bool
	// RegisterOwnerConsentAct lets the owner be asked, on the device that
	// holds their key, to approve a request to the route pattern names
	// ("METHOD /api/full/{pattern}", as the gate keys routes) that a
	// controller may not make itself. Call it once, from Prepare. Refused for
	// a route closed to a controller at any score, an act with no wording or
	// no state, and a pattern registered twice.
	RegisterOwnerConsentAct(pattern string, act OwnerConsentAct) error
	// TheOwnerConsentedTo says whether r runs on the owner's approval given
	// that way, and gives the approved Ask's identifier to record with what
	// the handler does.
	TheOwnerConsentedTo(r *http.Request) (askDigest string, ok bool)
	ProvedSender(n store.Notification) (*didcomm.JWM, string, error)
	RecordDeliveryOnce(cc permission.CallerContext, messageID string, host string)
	RequireOwner(w http.ResponseWriter, r *http.Request) bool
	ResolveBearerToken(r *http.Request, token string, cc permission.CallerContext) (permission.CallerContext, bool)
	ResolveCaller(r *http.Request) permission.CallerContext
	// SignerForAsset signs as the asset held here whose identifier is aid,
	// such as an AI agent. The key stays in the core.
	SignerForAsset(aid string) (KeySigner, error)
	// StartOwnerControlAsk asks the owner this Identity Agent's key log names
	// to close or limit a conversation on their own device (Ask action 9).
	// owner names which owner where the log names more than one, and may be
	// empty where it names one. r must be the owner's request or a
	// controller's: no one else may have the owner asked.
	StartOwnerControlAsk(r *http.Request, owner, conversation, kind, words, parties string) (server.OwnerControlAsk, error)
	// LogSigner signs as the identity that signs the governance log, and
	// gives the public half of its next key and its record. The key stays
	// in the core.
	LogSigner() (signer KeySigner, nextPublicKey string, rec LogSignerRecord, err error)
	// SignAsTheIdentity signs message with this Identity Agent's own
	// identity key, as login.SignString does, and returns the signature. The
	// key stays in the core.
	SignAsTheIdentity(message []byte) (string, error)
	// KeyLogIsLevel is the gate's question before it admits a machine: nil
	// where the key log kept here is known to hold what the identity's
	// witnesses hold, and otherwise why it is not known. Ask it before acting
	// on something kept for a machine, and read the machine's authorisation
	// after it: the answer can take in the machine's removal. It may wait while
	// the witnesses are read, so ask it with no lock held, and only for whoever
	// has proved something.
	KeyLogIsLevel() error
	RevokeController(aid string) error
	RowIsItsGrant(g server.ControllerGrant) error
	StoredKelForVerifying(aid string) ([]map[string]interface{}, error)
	TheOwner() (string, bool)
	ThePersonAsking(r *http.Request) (Signer, *ControllerProof, error)
	// TheAppThatAsked is the app whose back end signed r as the app, with its
	// App Body key, after the core checked its credentials and that the route
	// is one an app may use (Addon.AppRoutes). False for any other request.
	TheAppThatAsked(r *http.Request) (AppCaller, bool)
	ThisIdentityAgentsIdentifier() string
	VerifyOwnerSignature(r *http.Request) error
	VerifyRequestEnvelope(r *http.Request, method string, params []byte, caller *permission.CallerContext) error
	WhoThisIdentityAgentIs() (string, error)
	WithdrawControllerGrant(said string) error
	WithdrawCredential(rec *store.CredentialRecord) (bool, string, error)
}

// Helpers are the core's own helpers an add-on uses: writing answers, the
// header names and request forms the core signs and checks, and the like.
type Helpers interface {
	AnchorTick() time.Duration
	ApplyCallerWhy(r *http.Request, cc *permission.CallerContext)
	AwaitingPhrase(pending bool) string
	BearerFrom(r *http.Request) string
	BearerToken(r *http.Request) string
	CanonicalControllerRequest(controllerAID string, target string, method string, path string, timestamp string, authenticated authprovider.Result, body []byte) string
	CanonicalOwnerRequest(target string, method string, path string, timestamp string, body []byte) string
	CanonicalRequestString(method string, path string, timestamp string, body []byte) string
	CapabilityGrantSchemaSAID() string
	CapabilityGrantSchemaSAIDs() []string
	ClampWhy(v string) string
	ControllerLearnsWhoItActsFor() string
	// ControllerMinimumScore and ControllerOwnerOnly are copies of the rules
	// for a controller in force, the core's and every add-on's: changing one
	// changes nothing.
	ControllerMinimumScore() map[string]int
	ControllerOwnerOnly() map[string]string
	CredentialStatusWithdrawing() string
	DenyAuthorization(w http.ResponseWriter, detail string)
	ErrKeyElsewhere() error
	ErrKeyUnavailable() error
	HeaderControllerFor() string
	HeaderOwnerFor() string
	HeaderOwnerSig() string
	HeaderOwnerTimestamp() string
	HeaderSealedFrom() string
	IsUsableStatus(status string) bool
	IssuedAt(c store.CredentialRecord) time.Time
	JSONError(w http.ResponseWriter, message string, status int)
	JSONResponse(w http.ResponseWriter, data interface{})
	KeysOwn() string
	MadeByController(r *http.Request) string
	NonNilConstraints(c map[string]interface{}) map[string]interface{}
	OwnerAuthorityFile() string
	OwnerSigned() string
	ReadInvocationSignerRecord(dataDir string) (LogSignerRecord, bool, error)
	ReadSignedBody(r *http.Request) ([]byte, error)
	RememberSignature(sig string, now time.Time) bool
	RequestCorrelationID(r *http.Request) string
	SameJSONValue(a interface{}, b interface{}) bool
	SealedRemoteAddr() string
	TheGateAdmittedTheOwner(r *http.Request) bool
	UnknownRouteRefusal() string
	WriteError(w http.ResponseWriter, status int, errMsg string, details string)
	WriteJSON(w http.ResponseWriter, v interface{})
	WriteJSONStatus(w http.ResponseWriter, status int, v interface{})
}
