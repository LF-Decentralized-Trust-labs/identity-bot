package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"identity-agent-core/limits"
	"identity-agent-core/measurementlist/anchored"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/asset"
	"identity-agent-core/authprovider"
	"identity-agent-core/avatar"
	"identity-agent-core/backup"
	"identity-agent-core/buildmode"
	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/endpoint"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/keriengine"
	"identity-agent-core/linkverifier"
	"identity-agent-core/lockgate"
	"identity-agent-core/login"
	"identity-agent-core/oidc"
	"identity-agent-core/provider"
	"identity-agent-core/recovery"
	"identity-agent-core/relay"
	"identity-agent-core/schemas"
	"identity-agent-core/secureenclave"
	"identity-agent-core/storage"
	"identity-agent-core/store"
	"identity-agent-core/tunnel"
	"identity-agent-core/update"
	"identity-agent-core/vault"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/internal/jsonreply"
)

type CoreServer struct {
	// personAuthenticator says how sure this Identity Agent is of the person at
	// this device. Nil until a provider is supplied
	// (the_person_is_who_they_say_before_an_approval.go).
	personAuthenticator authprovider.Provider

	// activityLogSigner signs the activity log; it is told to forget its key when the
	// root changes under it.
	activityLogSigner *invocationSigner

	// statementAsks are the statements this Identity Agent has asked a person to sign, as an
	// asker, until they are answered or expire (a_person_signs_a_statement_for_an_app.go).
	statementMu   sync.Mutex
	statementAsks map[string]*statementAsk
	// ownerControlAsks are the Asks of action 9 waiting for an owner to sign a
	// close or limit on their own device (an_owner_ends_a_conversation_from_their_device.go).
	ownerControlMu   sync.Mutex
	ownerControlAsks map[string]*ownerControlAsk
	// keptAsks are the sign-in Asks fetched for a consent screen, kept for the
	// execute that answers it (a_scanned_sign_in_is_fetched_once.go).
	keptAsksMu sync.Mutex
	keptAsks   map[string]keptAsk
	// controllerRequests are the computers that have left a signed offer here
	// to act for this identity, served as an Ask until the offer expires or the
	// owner grants the machine (a_computer_asks_to_act_for_an_identity.go).
	controllerRequestMu       sync.Mutex
	controllerRequests        map[string]*controllerRequest
	controllerRequestsRetired map[string]retiredOffer
	controllerRequestLimiter  *ipRateLimiter
	DataStore                 store.Store
	// kind is the kind of device this core serves as, settled by New from
	// what was declared (the_kind_of_device_is_declared_before_start.go).
	kind devicekind.Kind
	// pairwiseReg is what this core publishes for its pairwise identifiers
	// (pairwise_registry.go).
	pairwiseMu     sync.Mutex
	pairwiseFileMu sync.Mutex
	pairwiseReg    *pairwiseRegistry
	// localOwnerSecret is what a request from this computer must carry to be
	// the owner's (the_owner_at_this_computer.go).
	localOwnerSecret string
	// nonces is the signed-request replay cache (mcp_envelope.go).
	nonces nonceCache
	// seen is the DIDComm replay cache and refusals the record of refusals
	// written, each per server (didcomm_handlers.go,
	// a_received_message_proves_its_sender.go).
	seen     seenMessages
	refusals refusalLog
	// messaging is what is remembered of the peers list and the messaging key
	// file (a_messaging_record_is_read_again_when_it_changes.go).
	messaging messagingRecords
	// tidyMessagingKeys has a restore's messaging keys sealed at once.
	tidyMessagingKeys asked

	// introductions bounds how many strangers are entertained (first_contact.go).
	introductions introductionLimiter
	// ownersAtDoors bounds how often messages have the key log read
	// (whom_this_identity_agent_hears.go).
	ownersAtDoors ownersAtTheDoors
	// addonStates is what each add-on keeps for this server
	// (addon_host.go).
	addonStates addonStates
	// limits, appLimits: the limits apps are held to and the per-app rate
	// (an_apps_reach_into_the_core_is_bounded.go).
	limitsMu  sync.Mutex
	limits    limits.Limits
	appLimits appLimitState
	// Providers is the registry of operators this agent can draw services from.
	// Loaded once at startup; the owner may add to it at runtime.
	Providers     *provider.Registry
	KeriDriver    drivers.KeriEngine
	TunnelManager *tunnel.Manager
	RelayManager  *relay.Manager
	// relayTLS and relayClient override how a relay is reached; nil uses the
	// system's trust store. Tests set them to trust an in-process relay.
	relayTLS    *tls.Config
	relayClient *http.Client
	// grantPushClient, when set, sends grant-ended notices instead of the client that
	// dials public addresses only (a test reaches a relay on this machine).
	grantPushClient *http.Client
	// grantBackoff, when set, is the wait before each notice attempt instead of grantEndedBackoff.
	grantBackoff []time.Duration
	// grantFresh, when set, is how old a notice may be when an attempt starts instead of grantEndedFresh.
	grantFresh time.Duration
	// relayGen counts relay starts. A start that a newer one has overtaken
	// (the settings changed while it was enrolling) installs nothing.
	relayGen int
	// relayCancel ends the current generation's relay start, and
	// relayFailure is why that generation has no relay, if it gave up.
	relayCancel  context.CancelFunc
	relayFailure *relayFailure
	// relayRecordMu orders every read-modify-write of a relay enrolment
	// record, which the relay manager and the owner's routes both change.
	relayRecordMu sync.Mutex
	// relayEnrolMu has one relay start at a time read back or make the
	// enrolment (loadRelayEnrolment).
	relayEnrolMu sync.Mutex
	// recordingCredential makes keeping an issued credential one step with
	// finding whether it is kept (a_credential_is_issued_by_the_device_that_holds_the_key.go).
	recordingCredential sync.Mutex
	// contactSaysMu makes keeping what a contact published of itself one step
	// with checking that the key log it was proved against is still the one held
	// (a_contacts_witness_key_is_its_own_word.go).
	contactSaysMu sync.Mutex

	EndpointService *endpoint.EndpointService
	// Vault is the credential vault: what this Identity Agent keeps for
	// services, sealed under a key derived from the identity's root seed.
	Vault *vault.CredentialVault
	// ActivityLog is the signed record of who did what, under whose
	// authority, and of the governance decisions taken about them.
	ActivityLog *activitylog.Log
	EventHub    *EventHub
	StartTime   time.Time
	Port        int
	DataDir     string
	// registeredKeys answers for identities that published their key here
	// through /_register, each one proved by its key log. See public_didwebs.go.
	registeredKeysOnce sync.Once
	registeredKeys     *keyRegistry
	// DeclaredEntityType is what the build said it serves — see Config.
	DeclaredEntityType string
	// DefaultIngressMode, when set by a product built on the core, is its
	// per-entity default for how an identity is reached until the identity
	// chooses for itself. Unset, every identity defaults to URL Relay.
	DefaultIngressMode func(entityType string) IngressMode
	AppCtx             context.Context
	cancel             context.CancelFunc
	// background is the work started and not waited for inline; Stop
	// cancels it and waits for it before closing the store.
	background backgroundWork
	// lifecycle is held for the whole of Start and of Stop, so neither can
	// begin while the other is under way. Stop cannot hold mu while it waits,
	// because the work it waits for takes mu. Taken before mu, never after
	// it, and never by background work.
	lifecycle sync.Mutex
	listener  net.Listener
	// The http.Servers are held so Stop can shut them down. Serving without a
	// reference leaks the server and its keep-alive connections on every
	// stop/restart — invisible on a desktop that stops once, but it accrues on
	// mobile where the app is suspended and the core restarted over and over.
	httpSrv   *http.Server
	tunnelSrv *http.Server
	router    chi.Router
	// The direct listener (direct_ingress.go): nil unless the operator bound one.
	directLn   net.Listener
	directSrv  *http.Server
	directAIDs *directAllowlist

	// See Config.RequireOwnerAtInception.
	requireOwnerAtInception bool
	// founding is held from the founding gate to the founding being kept,
	// so two foundings committed at once cannot both pass it.
	founding sync.Mutex

	loginHandler *login.Handler
	// verifyParty and organisationsLog stand in for verifying a named
	// party's key log and reading an organisation's, in tests that stand up
	// no log. A test's stand-in makes its party with login.PartyForATest,
	// which works only in a test binary. Nil (always, outside tests) is the
	// real check.
	verifyParty      func(aid, oobi, delegatorOOBI string) (login.VerifiedParty, error)
	organisationsLog func(aid, oobi string) ([]map[string]interface{}, error)
	// redeemedInvites remembers where, and as whom, this agent redeemed an invite,
	// so it can later ask the inviting app what it published for it.
	redeemedInvites redeemedInviteBook
	// foundingRedeemers remembers, for each founding invite this device has
	// agreed to, the identity it redeems as, so a retry of that invite
	// redeems as the same identity and no other invite ever does.
	foundingRedeemers foundingRedeemerBook
	assetHandler      *asset.Handler
	ownerRosterSource func() []asset.Employee // the roster in use when an overlay owns it; see SetOwnerRoster
	// assetsListedBefore are the assets listed as a restore, or its put-back,
	// began to replace files (holdTheLists).
	assetsListedBefore atomic.Pointer[map[string]bool]
	// whyNotPutBack is why the last try to finish a put-back failed.
	whyNotPutBack  atomic.Pointer[string]
	assetStoreErr  error                 // why assetHandler is nil, when a store file could not be read
	inboundDIDComm InboundDIDCommHandler // overlay hook for inbound DIDComm messages; nil = deliver-only

	// Who keeps AI agents' conversations, and what a contact says its AI agents
	// are called (ADR-085). Nil: nothing of either is taken.
	peerMessageKeeper   PeerMessageKeeper
	peerDirectoryKeeper PeerDirectoryKeeper

	// Overlay-registered extra routes, mounted under /api by buildRouter. See
	// MountExtraRoutes / extension.go — inert unless an overlay registers.
	extraRoutes []func(chi.Router)
	// extraOpen are the overlay routes a non-owner may reach; see OpenExtraRoutes.
	extraOpen map[string]string

	// G-052: asset login challenge store (per-session bundles for /i/{token})
	challengeMu       sync.Mutex
	challenges        map[string]login.ChallengeBundle  // keyed by session_token
	challengeStatus   map[string]map[string]interface{} // keyed by session_token; tracks pending/complete
	installedAppAskMu sync.Mutex
	installedAppAsks  map[string]installedAppAsk  // keyed by ask id; one attestation's challenge, until it is used or expires
	installedAppFacts map[string]installedAppFact // keyed by session_token; what the core proved of an installed app's key, until the sign-in settles
	// The secret that COLLECTS a finished login, hashed. Keyed by session_token.
	//
	// The session token cannot do this job: it is in the QR code and in the
	// callback URL, so anybody who photographs a sign-in screen could poll the
	// status and take the identity, the disclosures and the role the moment the
	// person signed in. This is minted per challenge, returned only to the
	// browser that asked for it, never put in the bundle the Identity Agent reads.
	challengeCollector map[string][32]byte

	oidcAdapter    *oidc.Adapter
	WatcherService *watcher.Service
	// stopPruning ends the watcher's retention loop, waiting for a prune under way.
	stopPruning       func()
	WitnessService    *witness.Service
	LinkVerifier      *linkverifier.SDK
	BackupService     *backup.Service
	RecoveryService   *recovery.Service
	UpdateService     *update.Service
	AttestationRunner *secureenclave.Runner
	TrustGate         *secureenclave.TrustGate

	// snpCertificates obtains the certificates that let somebody else check
	// this machine's attestation report. Nil where the machine has no sealed
	// hardware, which is the ordinary case.
	snpCertificates *snpCertificateChain

	// volumeRecovery is injected by tests. Nil means the real one.
	volumeRecovery volumeRecoveryRunner
	// volumeRecoveryAgain is the same for the slot made again when the owners
	// change, and volumeRecoveryMu lets one change of it run at a time.
	volumeRecoveryAgain volumeRecoveryRunner
	volumeRecoveryMu    sync.Mutex

	// transportIdentity is the key this agent is reached over, where it holds
	// one itself rather than being fronted by something that terminates for it.
	// snpVerifier checks an attestation back to AMD's root, on this machine
	// rather than on the machine being checked. Built once and kept, because it
	// caches the certificates it fetches.
	snpVerifier     *secureenclave.AMDKDSVerifier
	snpVerifierOnce sync.Once

	// AcceptedMeasurements is the software this owner will adopt a sealed box
	// for. Empty means no policy, which is refused rather than read as "any" —
	// see acceptableMeasurement.
	AcceptedMeasurements [][]byte
	// MinimumTCB is the firmware level this owner's device accepts beside each
	// measurement, by its lowercase hex, for a restore by approval. Empty means
	// the device's list names none.
	MinimumTCB map[string]secureenclave.ReportedTCB

	// measurementPolicy, when set, decides the policy at the moment of each
	// adoption (see currentMeasurements); AcceptedMeasurements is then unused.
	measurementPolicy func(now time.Time) ([][]byte, string)
	// measurementLists holds the publisher's list as this core last checked it
	// (see measurement_policy.go); it is what measurementPolicy reads.
	measurementLists    *measurementLists
	measurementPolicyMu sync.Mutex

	// snpChainVerifier replaces the AMD chain check. Unexported and never read
	// from configuration: it exists so a test can present a synthetic report,
	// not so a deployment can decline to check one.
	snpChainVerifier func([]byte) error
	// boxIdentity is this machine's own identity where it made one, which is
	// what its attestation vouches for.
	boxIdentity       *boxIdentity
	transportIdentity *TransportIdentity

	// The public attestation endpoint is open by necessity, so it caches its
	// answer and bounds how often one caller may ask.
	attestationMu      sync.Mutex
	attestationCached  *publicAttestation
	attestationExpires time.Time
	attestationLimiter *ipRateLimiter
	// proofLimiter bounds the open proof that this agent holds its keys.
	proofLimiter *ipRateLimiter
	// witnessLimiter bounds the peer-facing witness routes that cost work.
	witnessLimiter *ipRateLimiter
	// endpointRecordMu makes checking a record against the one held and keeping
	// it a single step.
	endpointRecordMu   sync.Mutex
	witnessLimiterOnce sync.Once
	// telAlarm remembers which waiting revocations have been reported.
	telAlarm struct {
		sync.Mutex
		said map[string]bool
	}
	// telPushRetryGap overrides the gap before a failed registry event is
	// tried again (tests); nil is telPushRetryGap.
	telPushRetryGap func(attempts int) time.Duration
	CallerResolver  CallerResolver // resolves endpoint caller identity/scopes; nil = loopback default (delegated-identity injects the real one)
	mu              sync.Mutex
	running         bool
	// anchorStop ends the record's anchoring when the server stops.
	anchorStop chan struct{}
	// lock is the identity lock state (the_lock.go); nil for a core with no data directory.
	lock *theLock
	// anchorStopMu guards anchorStop, which Stop closes while workers read it.
	anchorStopMu sync.Mutex
	// signedElsewhere holds, while a waiting grant is appended, the signature
	// the device holding the identity's key made over its interaction.
	signedElsewhere sync.Map
	// eventSigners holds, by identity, the seed of an identity other than
	// this one whose key log this Identity Agent writes (its record
	// identity's); see signEventFor.
	eventSigners sync.Map
	// contactLogs holds one lock to each of our identifiers with a contact:
	// one writer extends its key log at a time (issueAsWeAreKnownTo).
	contactLogs sync.Map
	// seedWork is the work that needs the identity's key while it is open, and
	// ends when it is locked (the_lock_work.go).
	seedWork seedWorkState
	// copyKeeper writes a new copy on this device when the newest is behind
	// what a copy must hold (a_copy_is_made_when_what_it_must_hold_changes.go).
	copyKeeper theCopyKeeper
	// level is whether the key log kept here holds what its witnesses hold
	// (a_machine_is_admitted_only_on_the_witnessed_log.go).
	level levelWithWitnesses
	// witnessedBeyondFor, when set, stands in for reading what the
	// identity's witnesses hold beyond the log kept here (witnessedBeyond).
	witnessedBeyondFor func(aid string, held []store.EventRecord) ([]map[string]interface{}, error)
	// fetchSignedEvent, when set, stands in for asking the identity's
	// witnesses for an event the device that holds the key signed.
	fetchSignedEvent func(aid string, sn int) []heldEvent
	// grantsMu holds machines' grants still while a credential is issued on
	// one: revoking, re-issuing or replacing a grant takes it exclusively.
	grantsMu sync.RWMutex
	// builtAgain counts, by holder, grants being built again for the device
	// that holds the key, between ending the stale one and asking for the
	// new one, so the holder reads as waiting throughout (waitingStateOf).
	builtAgainMu sync.Mutex
	builtAgain   map[string]int
	// record is the state of the record's anchoring.
	record recordState
	// witnessing is the worker that keeps the witnesses up to date.
	witnessing witnessState
	// ownerLog is the one writer of owner identities' key logs
	// (an_owner_identitys_log_is_extended_in_one_place.go).
	ownerLog ownerLogState
	// edgesSince is when the first credential naming who authorised it was
	// issued here; see issuedUnderFirstVersionTooLate.
	edgesSince atomic.Value
}

type Config struct {
	DataDir string
	Port    int
	// EntityType declares whether this build serves a person or an
	// organization: "individual" or "organization".
	//
	// Declared by the implementation rather than discovered, because the
	// implementation is the only thing that knows. This core is shared: the
	// same binary runs inside an app for people and an app for organizations,
	// and it cannot tell which one it is inside. The app can, absolutely — you
	// cannot found an organization in an app built for individuals — so the app
	// says so, here.
	//
	// It matters because peer witnesses and watchers are restricted to the same
	// kind. An agent that does not know what it is enrols no peers at all,
	// which is safe and useless, so a build that leaves this empty is
	// misconfigured and says so at startup.
	EntityType string

	// RequireOwnerAtInception refuses to found an identity that names no owner.
	//
	// Off by default, because a person's own agent is the common case and a
	// person's identity answers to nobody. Turned on by an agent that exists to
	// serve somebody else -- an organisation, or an identity held for a
	// dependent -- where founding without an owner produces something that can
	// never be given one afterwards.
	//
	// This is a server-side rule on purpose. The refusal already exists in the
	// organisation app's onboarding, but a rule that lives only in a client is a
	// convention: anything else that can reach /api/inception can found an
	// unowned identity, and on a rented instance that is the difference between
	// a property you can attest to and one you hope the client honoured.
	RequireOwnerAtInception bool

	// LocalOwnerSecret is what a request from this computer must carry to be
	// the owner's (the_owner_at_this_computer.go). The app that starts the
	// core sets it; left empty, the core mints one. Either way it is written
	// to DataDir for local tools.
	LocalOwnerSecret string

	// DeviceKind is the kind of device this core runs on: a person's device,
	// a machine that waits to be owned, or a front end only. It is declared
	// by whoever starts the core, before it starts, because it decides what
	// may put a root seed here and the core cannot tell which it is
	// (the_kind_of_device_is_declared_before_start.go). The core's own binary
	// reads it from IDENTITY_AGENT_DEVICE_KIND. Left empty, a core that holds
	// neither a root seed nor an identity is a front end only, and one that
	// holds either does not serve.
	DeviceKind devicekind.Kind

	// ProfileID names the identity this core serves, for its lock (the_lock.go).
	// Left empty it is the data directory's own name.
	ProfileID string
	// GateMode says whether this device holds the root (a phone, the default) or
	// acts as a controller for a root held elsewhere (a desktop), whose log-in
	// must be vouched for by its person's root device (ADR-074 section 2).
	GateMode lockgate.Mode
}

// gateModeFromTheEnvironment lets a development build be made to act as a phone
// or a desktop for a probe on a machine that is neither. It can only add a gate,
// never remove one, and a production build ignores it.
func gateModeFromTheEnvironment() lockgate.Mode {
	if !buildmode.IsDev() {
		return ""
	}
	m := lockgate.Mode(os.Getenv("IDENTITY_AGENT_GATE_MODE"))
	switch {
	case m == lockgate.ModeController:
		return m
	case m == lockgate.ModePhone && runtime.GOOS != "darwin" && runtime.GOOS != "windows":
		// A Mac or Windows computer is never a root: it would score itself.
		return m
	}
	return ""
}

func DefaultConfig() Config {
	dataDir := os.Getenv("AGENT_DATA_DIR")
	if dataDir == "" {
		dataDir = filepath.Join(".", "data")
	}

	port := 5050
	if p := os.Getenv("PORT"); p != "" {
		fmt.Sscanf(p, "%d", &port)
	}

	// Off unless asked for. An agent that needs it sets it in code (the
	// organisation backend does); the variable exists so a deployment can turn
	// it on without a rebuild.
	requireOwner := false
	if v := os.Getenv("REQUIRE_OWNER_AT_INCEPTION"); v == "true" || v == "1" {
		requireOwner = true
	}

	return Config{
		DataDir:                 dataDir,
		Port:                    port,
		EntityType:              os.Getenv("IDENTITY_AGENT_ENTITY_TYPE"),
		RequireOwnerAtInception: requireOwner,
		GateMode:                gateModeFromTheEnvironment(),
		LocalOwnerSecret:        takeLocalOwnerSecretFromEnv(),
		// Taken as it is written: New refuses a value that is not a kind, so
		// a misspelt declaration is never read as none.
		DeviceKind: devicekind.Kind(strings.TrimSpace(os.Getenv(devicekind.EnvVar))),
	}
}

func New(cfg Config) (*CoreServer, error) {
	// The add-ons included are settled now: none joins once a server exists.
	sealAddons()
	ctx, cancel := context.WithCancel(context.Background())

	// On a black box the data directory is a volume of its own, and a full
	// one stops every write, key events included. The storage reserve holds
	// room back there, sized to the volume at each start (so it follows a
	// grow) and given back when the volume is full. Elsewhere the data
	// directory shares the device's disk and no room is held.
	if secureenclave.DataDirIsOnTheSealedVolume(cfg.DataDir) {
		storage.Keep(ctx, cfg.DataDir, log.Printf)
	}

	dataStore, err := store.NewSQLiteStore(cfg.DataDir)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to initialize store: %w", err)
	}

	// The kind of device, before anything else is made or read: a core that
	// holds a root seed or an identity and was told no kind does not serve.
	kind, err := theKindThisCoreServesAs(cfg.DeviceKind, cfg.DataDir, dataStore)
	if err != nil {
		cancel()
		dataStore.Close()
		return nil, err
	}

	// The owner's measurement policy, read before anything can be adopted.
	//
	// A malformed value fails here rather than at adoption. Otherwise the first
	// sign of a mistyped measurement is a box being refused, which reads as
	// "that machine is running something else" and sends somebody to look at
	// the wrong end of the problem.
	//
	// Read once here only to surface a malformed bootstrap at startup; every
	// adoption decision re-reads it (see currentMeasurements).
	if _, err := acceptedMeasurements(cfg.DataDir, cfg.EntityType, time.Now()); err != nil {
		cancel()
		dataStore.Close()
		return nil, err
	}
	lists := &measurementLists{dataDir: cfg.DataDir}
	policyAt := func(now time.Time) ([][]byte, string) {
		accepted, why, err := lists.policy(cfg.EntityType, now)
		if err != nil {
			return nil, err.Error()
		}
		if buildmode.IsDev() {
			// A development build also adopts a box launched at the development
			// measurement, which a development box carries. Production's allowlist
			// never includes it, so a production owner will not adopt a development box.
			accepted = append(accepted, secureenclave.DevMeasurement())
		}
		return accepted, why
	}
	if buildmode.IsDev() {
		log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** accepting the development launch measurement for adoption")
	}

	// Whoever started this process may have handed the secret over in the
	// environment; it goes no further than here.
	_ = os.Unsetenv(LocalOwnerSecretEnv)
	localOwnerSecret, err := establishLocalOwnerSecret(cfg.DataDir, cfg.LocalOwnerSecret)
	if err != nil {
		cancel()
		dataStore.Close()
		return nil, err
	}

	endpointSvc := endpoint.New(dataStore, cfg.Port)

	eventHub := NewEventHub()
	go eventHub.Run()

	s := &CoreServer{
		measurementPolicy: policyAt,
		measurementLists:  lists,
		DataStore:         dataStore,
		// Loaded eagerly: an agent that cannot name an operator cannot become
		// reachable, so failing here is better found at startup than at first use.
		Providers:          provider.Load(cfg.DataDir),
		EndpointService:    endpointSvc,
		EventHub:           eventHub,
		StartTime:          time.Now(),
		Port:               cfg.Port,
		DataDir:            cfg.DataDir,
		DeclaredEntityType: cfg.EntityType,
		localOwnerSecret:   localOwnerSecret,
		AppCtx:             ctx,
		cancel:             cancel,
		kind:               kind,
	}
	s.logTheKind(cfg.DeviceKind)
	s.loadServedOrigin()
	// Every establishment event added to this core's own identity's key log
	// is held to its seed where it is saved, whichever route it comes by.
	dataStore.HoldOwnEstablishmentEventsTo(s.whatAnEventOfThisIdentityMustPass)
	s.checkEntityTypeDeclared()
	s.settleTheLock(cfg)
	if err := s.loadChallengeState(cfg.DataDir); err != nil {
		cancel()
		return nil, fmt.Errorf("load login challenges: %w", err)
	}

	ws := watcher.NewService(watcher.NewSQLiteStore(dataStore.DB()))
	ws.SignDigest = s.signWitnessReceipt
	ws.OnEvent = func(eventType string, payload map[string]interface{}) {
		// Written as well as broadcast: a person who was not connected when
		// it happened still finds it in the Activity list.
		s.recordWatcherFinding(eventType, payload)
		s.EventHub.Broadcast(AgentEvent{Type: eventType, Payload: payload})
	}
	s.WatcherService = ws
	s.stopPruning = watcher.StartPruneLoop(ws, 24*time.Hour)

	backendType := witness.BackendDesktop
	if os.Getenv("IA_BACKEND_TYPE") != "" {
		backendType = os.Getenv("IA_BACKEND_TYPE")
	}
	wsvc := witness.NewService(witness.NewSQLiteStore(dataStore.DB()), dataStore, nil, backendType)
	wsvc.OurAID = func() string {
		id, _ := dataStore.GetIdentity()
		if id != nil {
			return id.AID
		}
		return ""
	}
	wsvc.OurOOBI = func() string {
		id, _ := dataStore.GetIdentity()
		if id == nil {
			return ""
		}
		return fmt.Sprintf("http://127.0.0.1:%d/public/oobi/%s", s.Port, id.AID)
	}
	// What kind of entity this agent belongs to, which decides which peers may
	// witness for it. Read live rather than captured, because the profile is
	// set during onboarding and this service is built before that happens.
	wsvc.OurEntityType = func() witness.EntityType {
		return witness.NormaliseEntityType(s.ourEntityType())
	}
	wsvc.IsOfficialService = func(aidOrURL string) bool {
		return s.Providers.IsOfficialService(provider.CapabilityWitness, aidOrURL)
	}
	wsvc.KeyLogOf = s.keyLogOf
	// Events stored before their threshold came from their own log are settled
	// again, now that the log can be read, in the background: it reads key
	// logs, which must not hold up starting.
	wsvc.StartSettlingUnfinalized()
	// The bootstrap witnesses come from the provider registry, so there is one
	// list of operators rather than one here and another in the witness engine.
	if installRegistryWitnesses {
		witness.BootstrapWitnesses, witness.LookupWitnesses = s.registryWitnesses()
	}

	// Peers to cross-check with, drawn from contacts and registered services.
	ws.PeerWatchers = s.peerWatchers
	ws.SignRequest = s.signRequestToContact
	ws.VerifyRequester = s.verifyContactRequest
	// A peer's address is held to the address dialled; a local one is reached
	// only where the owner recorded that contact.
	ws.L3.AllowLocal = func(peerBaseURL string) bool { return s.oobiMayBeLocal(peerBaseURL, "") }

	// The same boundary governs watching. A registered watcher service is
	// exempt; a contact is a peer and must be of the same kind.
	ws.PeerAllowed = func(peerURL string) bool {
		if s.Providers.IsOfficialService(provider.CapabilityWatcher, peerURL) {
			return true
		}
		ours := witness.NormaliseEntityType(s.ourEntityType())
		theirs := witness.NormaliseEntityType(s.entityTypeOfPeerURL(peerURL))
		return witness.PeerAllowedAcross(ours, theirs)
	}
	wsvc.OnEvent = func(eventType string, payload map[string]interface{}) {
		s.EventHub.Broadcast(AgentEvent{Type: eventType, Payload: payload})
	}
	wsvc.SignReceipt = s.signWitnessReceipt
	wsvc.SignEventReceipt = s.signWitnessEventReceipt
	// An Identity Agent that anchors its record through a delegated record
	// identity asks its witnesses to witness that identity too.
	wsvc.AskToCoverDelegates = s.anchorsItsRecord
	wsvc.SignAsRequester = func(statement string) (string, error) {
		seed, err := s.identitySigningSeed()
		if err != nil {
			return "", err
		}
		return login.SignString(statement, seed)
	}
	wsvc.OurWitnessAID = func() (string, error) {
		_, aid, err := s.witnessSigningKey()
		return aid, err
	}
	s.WitnessService = wsvc
	lists.asker = func() anchored.TipAsker {
		if s.WitnessService == nil {
			return nil // a nil *Service inside the interface would not be nil
		}
		return s.WitnessService
	}
	lists.peers = func() anchored.PeerTipAsker {
		if s.WatcherService == nil {
			return nil
		}
		return peerTipsOf{s.WatcherService}
	}
	s.inBackground(func(ctx context.Context) { witness.StartHeartbeatLoop(wsvc, ctx.Done()) })

	// Start the KERI engine.
	//
	// There is one engine, keri-go, and it runs in-process on every platform.
	// A desktop once spawned a Python subprocess instead, which needed a Python
	// runtime to found an identity and could not run on a phone at all — so
	// every mobile KERI call site took its "not available" branch and a phone
	// could perform no KERI operation through the core. The in-process engine
	// removed both problems, and it is now the only implementation.
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	if err := s.KeriDriver.Start(); err != nil {
		cancel()
		dataStore.Close()
		return nil, fmt.Errorf("failed to start the KERI engine: %w", err)
	}
	// Seed the engine from what was persisted, so issuing and anchoring work
	// after a restart without a fresh inception. Both implementations start
	// empty, so both need this.
	s.prepareKeyLogs()

	if s.WitnessService != nil {
		s.WitnessService.Driver = s.KeriDriver
	}

	s.LinkVerifier = linkverifier.New(s.KeriDriver, linkverifier.Config{
		ContactLookup: func(aid string) (bool, string) {
			c, err := dataStore.GetContact(aid)
			if err != nil || c == nil {
				return false, ""
			}
			return c.Status == "accepted", c.Alias
		},
	})

	// The credential vault stays encrypted at rest and unlocks lazily, once
	// the identity's root seed is there to derive its key from.
	s.Vault = vault.NewCredentialVault(cfg.DataDir)
	s.Vault.SetKeyProvider(func() ([]byte, error) {
		rootSeed, rerr := secureenclave.LoadRootSeed(cfg.DataDir)
		if rerr != nil {
			return nil, rerr
		}
		return backup.DeriveVaultKEK(rootSeed)
	})
	// The activity log, signed by this agent's log signer. Opened before
	// anything that writes to it.
	if al, err := activitylog.Open(cfg.DataDir); err != nil {
		log.Printf("[identity-agent-core] Activity log init failed (non-fatal): %v", err)
	} else {
		s.ActivityLog = al
		s.activityLogSigner = &invocationSigner{s: s}
		s.ActivityLog.SetEventSigner(s.activityLogSigner)
		// A log signed before where its chain begins was kept outside the
		// database gets that start now, once, from the first signed row.
		if err := s.ActivityLog.EnsureChainStart(); err != nil {
			log.Printf("[identity-agent-core] could not record where the log's signed chain begins: %v", err)
		}
	}
	s.allowlistOrNone()
	if err := s.initLoginHandler(); err != nil {
		log.Printf("[identity-agent-core] login handler init failed (non-fatal): %v", err)
	}
	if err := s.initAssetHandler(); errors.Is(err, asset.ErrSecretsNotMigrated) {
		// Clear secrets would stay on disk: do not run.
		return nil, err
	} else if err != nil {
		log.Printf("[identity-agent-core] ERROR: assets are unavailable until this is fixed; a file the asset store needs could not be read, and nothing was changed: %v", err)
	}
	// The engine holds nothing after a restart: every asset's identity is
	// handed back to it now, after the owner's log it may be approved in.
	s.reviveAssetIdentities()
	// A ceremony record from an earlier version held its invite codes in the
	// clear: carried to digests now, and the server does not start if it cannot be.
	if err := s.migrateCeremony(); err != nil {
		return nil, err
	}
	// What each add-on readies once the core's stores, vault and asset
	// handler are made.
	s.prepareAddons()
	if err := s.initOIDCHandler(); err != nil {
		log.Printf("[identity-agent-core] OIDC adapter init failed (non-fatal): %v", err)
	}

	updCfg := update.DefaultConfig(cfg.DataDir)
	updCfg.HealthCheckURL = fmt.Sprintf("http://127.0.0.1:%d/api/health", cfg.Port)
	if updSvc, err := update.NewService(updCfg); err != nil {
		log.Printf("[identity-agent-core] update service init failed (non-fatal): %v", err)
	} else {
		s.UpdateService = updSvc
	}

	s.AttestationRunner = s.newAttestationRunner(cfg.DataDir, nil)
	if s.UpdateService != nil {
		s.TrustGate = secureenclave.NewTrustGate(s.AttestationRunner, s.UpdateService.Attestation())
	} else {
		s.TrustGate = secureenclave.NewTrustGate(s.AttestationRunner, nil)
	}

	// Only where there is sealed hardware to attest. Elsewhere there is no
	// report, so there is nothing for a certificate to vouch for.
	if secureenclave.SNPAvailable() {
		s.snpCertificates = newSNPCertificateChain(os.Getenv("SNP_PRODUCT"), cfg.DataDir)
	}
	s.attestationLimiter = newIPRateLimiter(60, time.Minute)
	s.proofLimiter = newIPRateLimiter(60, time.Minute)

	// Defer router construction to Start() so overlays can register routes
	// (MountExtraRoutes) after New() returns but before serving. Building here
	// would consume an empty extraRoutes slice, silently dropping overlay routes.
	s.requireOwnerAtInception = cfg.RequireOwnerAtInception

	// Checked as the server is made, before anything is served: no route is
	// mounted twice; every add-on serves only under the path prefixes it
	// owns, which overlap neither another add-on's nor any path a core route
	// can match; and an add-on makes no public or scoped entry for a route
	// that is not its own. A server breaking any of these is not made. The
	// routes an overlay adds later are checked by Start.
	if err := s.addonsOpeningOthersRoutes(s.buildRouter(), nil); err != nil {
		panic("server.New: " + err.Error())
	}
	return s, nil
}

func (s *CoreServer) Start() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.IsRunning() {
		return fmt.Errorf("server already running")
	}
	s.removeStaleTemporaries()
	// What a copy or a restore was working on when the process stopped part
	// way: unencrypted copies of its databases. Nothing of this start has
	// begun a copy or a restore yet, so every one there is abandoned, however
	// recent (backup.SweepUpEveryAbandoned). Before the put-back below, which
	// may need the room.
	if s.DataDir != "" {
		backup.SweepUpEveryAbandoned(s.DataDir)
	}
	// Whatever a stop left of a restore that does not go on is put back next,
	// without the lock below, which a put-back takes, and before anything here
	// reads what a restore writes.
	carryOnARestore := s.endRestoreExchangesLeftByARestart()
	s.mu.Lock()
	defer s.mu.Unlock()

	if buildmode.IsDev() {
		log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** — not a production build; it trusts development signing keys only and must never be used in production")
	}

	// A picture kept from before a picture was a small thumbnail is not kept
	// any longer (store.KeepOnlySmallPictures).
	if err := store.KeepOnlySmallPictures(s.DataStore); err != nil {
		log.Printf("[identity-agent-core] the kept pictures could not be checked: %v", err)
	}

	// A root seed stored unwrapped before the hardware rule is wrapped now,
	// while the hardware can be used. Until it is, an Android production build
	// answers every use of it with the root-seed refusal (secureenclave.LoadRootSeed),
	// and the app can read why from the key-protection state; the core stays up
	// so it can be told.
	if err := secureenclave.ProtectExistingSeed(s.DataDir); err != nil {
		log.Printf("[identity-agent-core] the root seed is stored unwrapped and cannot be wrapped yet, so nothing is derived from it: %v", err)
	}

	// A record that has both an anchor and the status of a received credential
	// is settled by what the logs show.
	s.settleTheCredentials()

	// An act that stored a seed and stopped before recording where it came
	// from is finished from what the seed's own envelope says.
	if err := secureenclave.FinishRecordingWhereTheSeedCameFrom(s.DataDir); err != nil {
		log.Printf("[identity-agent-core] where this Identity Agent's root seed came from could not be recorded: %v", err)
	}
	// A person's device an earlier version left holding its 24 words, and a
	// seed recorded only as a phrase's, is shown to be a 24-word phrase's by
	// the words it already holds, so its backups go on after the update.
	s.theWordsAlreadyHeldShowTheSeedIsATwentyFourWordPhrases()
	// A restore that replaced this machine's seed and was stopped part-way
	// (the process ended) is settled before anything reads the seed or the
	// relay enrolment.
	s.settleWhatARestoreSetAside()
	// An ownership change made just before this machine stopped has the keys
	// its backups are sealed to follow it now.
	s.finishGivingTheBackupsToTheOwners()
	// A sealed machine whose volume has lost its owners' recovery slot, or
	// whose slot is for other owners than it has now, is given it again
	// (theOwnersKeepAWayIntoTheVolume).
	go s.theOwnersKeepAWayIntoTheVolume()
	// State from before this key design is not supported: an Identity Agent
	// that holds any says so and does not start (ADR-089 Amendment 1).
	if err := s.stateFromBeforeThisKeyDesign(); err != nil {
		return err
	}
	// A machine that waits to be owned makes its own root seed the first time
	// it starts. Nothing else, and no other kind of device, makes one.
	if err := s.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		log.Printf("[identity-agent-core] this machine has no root seed and could not make one, so it "+
			"offers no key and enrols at no relay until it can: %v", err)
	}

	// Build the router now that all overlay routes (MountExtraRoutes) are
	// registered. Idempotent-safe: Start guards against double-run above.
	if s.router == nil {
		s.router = s.buildRouter()
	}
	// Checked again with every route an overlay added since New: a prefix
	// an add-on opens must not cover one of the overlay's either.
	if err := s.addonsOpeningOthersRoutes(s.router, s.extraRoutes); err != nil {
		return err
	}
	if bad := s.extraOpenNotMounted(); len(bad) > 0 {
		return fmt.Errorf("OpenExtraRoutes names routes no overlay mounts, or gives no reason: %v", bad)
	}

	// Try the configured port first, then fallback to 5051–5059. Port 0
	// asks the system for a free port, so there is nothing to fall back to:
	// the port it gave is read back, and is what .port and the log report.
	requestedPort := s.Port
	var bindErr error
	if requestedPort == 0 {
		if s.listener, bindErr = net.Listen("tcp4", rootListenAddr(0)); bindErr == nil {
			s.Port = s.listener.Addr().(*net.TCPAddr).Port
		}
	} else {
		for attempt := 0; attempt < 10; attempt++ {
			tryPort := requestedPort + attempt
			addr := rootListenAddr(tryPort)
			s.listener, bindErr = net.Listen("tcp4", addr)
			if bindErr == nil {
				if tryPort != requestedPort {
					log.Printf("[identity-agent-core] Port %d in use — using fallback port %d", requestedPort, tryPort)
				}
				s.Port = tryPort
				break
			}
			log.Printf("[identity-agent-core] Port %d unavailable: %v", tryPort, bindErr)
		}
	}
	if s.listener == nil {
		if requestedPort == 0 {
			return fmt.Errorf("failed to bind on a port the system assigns: %w", bindErr)
		}
		return fmt.Errorf("failed to bind on ports %d–%d: %w", requestedPort, requestedPort+9, bindErr)
	}

	// The direct listener, if one was asked for, beside the loopback root.
	if err := s.bindDirectListener(); err != nil {
		s.listener.Close()
		s.listener = nil
		return err
	}

	// The key this agent is reached over. Loaded before anything publishes an
	// address, because its fingerprint is what an attestation binds to and what
	// a client checks against the connection it is on.
	//
	// A failure is loud but not fatal: an agent that cannot hold its own key
	// still works behind something that terminates for it, which is what every
	// agent does today. Refusing to start would turn a downgrade into an
	// outage.
	if id, err := LoadOrCreateTransportIdentity(s.DataDir); err != nil {
		log.Printf("[identity-agent-core] WARNING: no transport key of this agent's own (%v) — "+
			"traffic is protected only by whatever terminates in front of it, which on rented "+
			"hardware is the machine's operator", err)
	} else {
		s.transportIdentity = id
	}

	// This machine's own identity, where it has made one.
	//
	// Read back rather than remade: it is what the owner signed and what
	// counterparties encrypt to, so a machine that produced a fresh one after a
	// restart would be a different machine wearing the same address. A file
	// that will not parse is reported rather than replaced, for the same reason.
	if box, err := s.loadBoxIdentity(); err != nil {
		log.Printf("[identity-agent-core] WARNING: this machine has an identity it cannot read (%v) "+
			"— it will not answer as itself until that is resolved, and it must not be given a new one", err)
	} else if box != nil {
		s.boxIdentity = box
		log.Printf("[identity-agent-core] this machine's identity: %s", box.AID)
	}

	// Update endpoint service with actual port (may differ from configured)
	s.EndpointService.SetPort(s.Port)

	// Write actual port to .port file so Flutter UI can discover it
	portFilePath := filepath.Join(s.DataDir, ".port")
	if err := os.MkdirAll(s.DataDir, 0755); err != nil {
		log.Printf("[identity-agent-core] Warning: could not create data dir for .port file: %v", err)
	} else if err := os.WriteFile(portFilePath, []byte(fmt.Sprintf("%d", s.Port)), 0644); err != nil {
		log.Printf("[identity-agent-core] Warning: could not write .port file: %v", err)
	}
	// The process id, beside .port, so an app that did not start this core can
	// still end it by its data directory (after the core has proved it holds the
	// owner secret). Owner-only: it names a process to be signalled.
	if err := os.WriteFile(filepath.Join(s.DataDir, ".pid"), []byte(fmt.Sprintf("%d", os.Getpid())), 0600); err != nil {
		log.Printf("[identity-agent-core] Warning: could not write .pid file: %v", err)
	}

	s.retireTunnelHubSettings()
	s.noticeMissingPublicName()
	tunnelCfg := s.loadTunnelConfig()
	s.TunnelManager = tunnel.NewManager(tunnelCfg, s.Port)
	s.EndpointService.SetTunnelManager(s.TunnelManager)
	s.EndpointService.Refresh()

	// Put back the pairing identity this agent published before it was last
	// stopped, so an agent that restarts before anybody has claimed it keeps
	// offering the address they were given rather than minting a new one.
	//
	// After the endpoint refresh above, because the OOBI is composed from where
	// this agent is currently reachable.
	s.restorePairingOffer()
	s.restoreMintedPairwise()
	// A founding prepared before this start is loaded only if it checks out,
	// a commit that stopped partway is finished, and a prepared founding is
	// ended at its expiry from here on.
	s.resumeFoundingExchange()
	carryOnARestore()

	if s.UpdateService != nil {
		healthURL := fmt.Sprintf("http://127.0.0.1:%d/api/health", s.Port)
		s.UpdateService.SetHealthCheck(func() error {
			resp, err := http.Get(healthURL)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("health status %d", resp.StatusCode)
			}
			return nil
		})
		s.UpdateService.Start(s.AppCtx)
	}
	if s.AttestationRunner != nil {
		s.AttestationRunner.Start(s.AppCtx)
	}
	if s.loginHandler != nil && s.TrustGate != nil {
		s.loginHandler.TrustGate = s.TrustGate
	}

	s.running = true

	addr := rootListenAddr(s.Port)
	log.Printf("[identity-agent-core] Server listening on %s", addr)
	log.Printf("[identity-agent-core] Endpoint URL: %s (source: %s)", s.EndpointService.CurrentURL(), s.EndpointService.Source())
	if s.KeriDriver != nil {
		if st, err := s.KeriDriver.GetStatus(); err == nil {
			log.Printf("[identity-agent-core] KERI engine: %s (%s)", st.Driver, st.KeriLibrary)
		} else {
			log.Printf("[identity-agent-core] KERI engine: present, status unavailable: %v", err)
		}
	} else {
		log.Printf("[identity-agent-core] KERI engine: none configured — KERI operations will be refused")
	}

	s.inBackground(func(ctx context.Context) {
		if tunnelCfg.Provider == tunnel.ProviderNone {
			log.Println("[identity-agent-core] No tunnel configured.")
			s.EndpointService.Refresh()
			return
		}
		if err := s.TunnelManager.Start(s.AppCtx); err != nil {
			log.Printf("[identity-agent-core] Tunnel failed (non-fatal): %v", err)
			s.EndpointService.Refresh()
			return
		}
		s.EndpointService.Refresh()
		if s.TunnelManager.URL() != "" {
			log.Printf("[identity-agent-core] OOBI public URL: %s", s.EndpointService.CurrentURL())
			provider := s.TunnelManager.Provider()
			if provider != nil && provider.Listener() != nil && ctx.Err() == nil {
				srv := s.httpServer()
				// Only while running: a server Stop has already taken the
				// servers from would never shut this one down.
				s.mu.Lock()
				if !s.running {
					s.mu.Unlock()
					return
				}
				s.tunnelSrv = srv
				s.mu.Unlock()
				go func() {
					if err := srv.Serve(provider.Listener()); err != nil {
						log.Printf("[identity-agent-core] Tunnel server stopped: %v", err)
					}
				}()
			}
		}
	})

	s.anchorStopMu.Lock()
	s.anchorStop = make(chan struct{})
	s.anchorStopMu.Unlock()
	// What needs the identity's seed starts now if the identity is open, and
	// on unlock if it is locked (the_lock.go).
	s.startWhatNeedsTheIdentityIfOpen()

	// Taken into locals before the goroutine starts: Stop clears the fields
	// under mu, and one that ran before this goroutine did would leave it
	// serving nil.
	httpSrv, listener := s.httpServer(), s.listener
	s.httpSrv = httpSrv
	go func() {
		if err := httpSrv.Serve(listener); err != nil {
			log.Printf("[identity-agent-core] Server stopped: %v", err)
		}
	}()

	return nil
}

func (s *CoreServer) Stop() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	// Only the claim to stop is made under mu. The work below waits for
	// background work, some of which takes mu itself, so waiting while
	// holding it would hold up the stop until every wait timed out.
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	if s.lock != nil {
		s.lock.mu.Lock()
		s.lock.workStarted = false
		s.lock.mu.Unlock()
	}
	httpSrv, tunnelSrv, listener := s.httpSrv, s.tunnelSrv, s.listener
	s.httpSrv, s.tunnelSrv, s.listener = nil, nil, nil
	directSrv, directLn := s.directSrv, s.directLn
	s.directSrv, s.directLn = nil, nil
	// Read here as well: a relay start still running replaces it under mu.
	relayManager := s.RelayManager
	s.mu.Unlock()

	log.Println("[identity-agent-core] Shutting down...")

	// Clean up .port file
	portFilePath := filepath.Join(s.DataDir, ".port")
	os.Remove(portFilePath)
	os.Remove(filepath.Join(s.DataDir, ".pid"))

	// What this core published about identities it minted is this core's, and
	// does not outlive it: the embedded core is stopped and started against
	// another identity's data in the same process, and a later core must not
	// answer /public/{aid}/did.json or an OOBI for the earlier one.
	s.forgetPublishedPairwise()

	// Tell everything that runs on its own to stop, before anything waits,
	// and start no more background work: a request finishing while the
	// servers drain below would otherwise start work after this point.
	s.closeBackground()
	if s.cancel != nil {
		s.cancel()
	}
	s.endSeedWork()
	s.anchorStopMu.Lock()
	if s.anchorStop != nil {
		close(s.anchorStop)
		s.anchorStop = nil
	}
	s.anchorStopMu.Unlock()
	if s.BackupService != nil && s.BackupService.Scheduler != nil {
		s.BackupService.Scheduler.Stop()
	}

	if s.UpdateService != nil {
		s.UpdateService.Stop()
	}

	// What add-ons started when the server was made ends here, before the
	// activity log they write to closes.
	s.stopAddons()
	// Refuse new witness work now, so none starts while the servers drain;
	// what was started is waited for below, before the stores close.
	if s.WitnessService != nil {
		s.WitnessService.Stop()
	}

	if s.TunnelManager != nil {
		s.TunnelManager.Disconnect()
	}

	if relayManager != nil {
		relayManager.Stop()
	}

	// Stop taking requests, and let those under way finish, since a request
	// is as likely as anything else to be writing. Closing alone ends the
	// connections without waiting for their handlers. Serving without holding
	// a reference stranded the server and its connection goroutines on every
	// restart — harmless on a desktop that stops once, but it accrued on
	// mobile where the core is restarted on each resume. The bare listener
	// close stays for the case where Serve was never reached (bind succeeded,
	// goroutine not yet scheduled).
	for _, srv := range []*http.Server{httpSrv, tunnelSrv, directSrv} {
		if srv == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
		cancel()
	}
	if listener != nil {
		listener.Close()
	}
	if directLn != nil {
		directLn.Close()
	}

	// Wait for what was started and is still writing to the data directory,
	// before the store closes under it and before whoever stopped the server
	// moves or removes that directory.
	s.waitForBackground(backgroundStopWait)
	if s.AttestationRunner != nil {
		waitWithin(s.AttestationRunner.Wait, backgroundStopWait, "self-attestation")
	}
	if s.UpdateService != nil {
		waitWithin(s.UpdateService.Wait, backgroundStopWait, "the update check")
	}
	if s.BackupService != nil && s.BackupService.Scheduler != nil {
		waitWithin(s.BackupService.Scheduler.Wait, backgroundStopWait, "a backup")
	}

	if s.WitnessService != nil {
		waitWithin(s.WitnessService.Wait, backgroundStopWait, "witness sends")
	}
	if s.stopPruning != nil {
		waitWithin(s.stopPruning, backgroundStopWait, "the watcher prune")
	}

	if s.KeriDriver != nil {
		s.KeriDriver.Stop()
	}

	// The stores close last, after every writer above has stopped or been
	// given its time. The activity log used to close before the servers
	// drained, so a request finishing in that window wrote to a closed log.
	if s.ActivityLog != nil {
		s.ActivityLog.Close()
	}
	if s.DataStore != nil {
		s.DataStore.Close()
	}

	log.Println("[identity-agent-core] Shutdown complete")
}

func (s *CoreServer) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// corsPolicy is the router's cross-origin policy, in one place so a test can
// exercise the same value the router uses rather than a copy of it.
func corsPolicy() func(http.Handler) http.Handler {
	deny := cors.Handler(cors.Options{
		AllowOriginFunc: func(*http.Request, string) bool { return false },
		AllowedMethods:  []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{
			"Accept", "Authorization", "Content-Type", "X-CSRF-Token",
			headerOwnerSig, headerOwnerTimestamp, headerOwnerAID, headerOwnerFor, headerBodyDigest,
		},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: false,
		MaxAge:           300,
	})
	return func(next http.Handler) http.Handler {
		denied := deny(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The library answers every preflight itself, so a route that
			// grants cross-origin access next to its handler (corsPreflight)
			// would never be reached and a browser's sign-in from a website
			// would be refused. Those routes' preflights go to their own
			// handler; every other route stays denied.
			if r.Method == http.MethodOptions && grantsCrossOriginItself(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			denied.ServeHTTP(w, r)
		})
	}
}

// grantsCrossOriginItself names the routes that set their own cross-origin
// headers beside their handlers (corsHeaders): the sign-in widget's session
// routes and the page key route a page with only the SDK calls.
func grantsCrossOriginItself(path string) bool {
	return strings.HasPrefix(path, "/api/login/session/") || path == "/public/login/key" || grantsAPageAWitnessRead(path)
}

// grantsAPageAWitnessRead is a witness's key-log read and its tip, whose
// preflight a page's browser sends before presenting a log's inception
// (witness.HeaderInception): handleWitnessKelPreflight answers it, the same for
// every identifier. The read of one event is not for a page.
func grantsAPageAWitnessRead(path string) bool {
	i := strings.Index(path, "/witness/kel/")
	if i < 0 {
		return false
	}
	rest := strings.Split(strings.TrimPrefix(path[i:], "/witness/kel/"), "/")
	return len(rest) == 1 || len(rest) == 2 && rest[1] == "tip"
}

func (s *CoreServer) buildRouter() chi.Router {
	return s.buildRouterOf(registeredAddons(), s.extraRoutes)
}

// buildRouterOf is the router with only addons' routes and only the overlay
// routes extras, for telling whose a route is (add_ons.go).
func (s *CoreServer) buildRouterOf(addons []Addon, extras []func(chi.Router)) chi.Router {
	r := chi.NewRouter()

	r.Use(logRequests)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	// Before anything else looks at the request: note where it arrived, if a
	// proxy in front said so and this agent has been told to believe it.
	// Otherwise the agent publishes an address only it can reach.
	r.Use(s.learnAddressFromProxy)
	// No cross-origin access by default.
	//
	// This allowed every origin, with credentials, across the whole API. The
	// pages that legitimately need cross-origin access are the sign-in widget
	// routes, and they set their own headers next to their own handlers where
	// the grant is visible — see corsHeaders in login_widget_adapter.go.
	//
	// The denial is a function rather than an empty AllowedOrigins list, and
	// that is not a style choice: in this library an empty list means allow
	// ALL origins (cors.go, "Default is all origins"). An empty slice here
	// would read as a denial and behave as a wildcard.
	r.Use(corsPolicy())

	// Everything below is owner-only unless api_auth.go names it otherwise.
	// Registered here, before any route, so no route can be added outside it.
	// Before authorisation, because "this core has no business answering" does
	// not depend on who is asking, and the caller should get the same clear
	// answer either way.
	// A locked identity answers only the lock routes, before anything else
	// looks at the request (the_lock.go).
	r.Use(s.refuseWhileLocked)
	// A machine restoring an identity answers nothing as it until the
	// restore goes live (an_approved_restore_goes_live.go).
	r.Use(s.refuseWhileRestoring)
	r.Use(s.refuseWhatBelongsToTheAgent(r))
	r.Use(s.authorize(r))
	// After a request that may have changed what a copy must hold, the copy
	// on this device is compared, and made again when it is behind.
	r.Use(s.compareTheCopyAfterAChange)

	// G-052: public endpoint for IA to fetch signed login challenge bundle (QR pointer)
	r.Get("/i/{token}", s.handleChallengeBundleServe)

	// Public inbound DIDComm endpoint — encrypted IA-to-IA envelopes land here.
	r.Post("/didcomm", s.handleDIDCommInbound)

	// An ordinary request, carried where nothing in the middle can read it.
	r.Post("/api/sealed", s.handleSealedTransport)
	// The sending half, for this device's own app. Owner-only by default: it is
	// under /api and named in neither the public nor the scoped list.
	r.Post("/api/sealed/send", s.handleSealedSend)

	r.Route("/api", func(r chi.Router) {
		r.Get("/health", s.handleHealth)
		s.mountLockRoutes(r)
		s.conversationHeadRoutes(r)
		s.conversationListRoutes(r)
		// The core proves it holds the local owner secret before an app sends
		// it (the_owner_at_this_computer.go).
		r.Get("/local-owner/proof", s.handleLocalOwnerProof)
		r.Get("/info", s.handleInfo)
		// The owner's say over whether this agent's watcher discusses an identity.
		r.Get("/watcher/opt-out", s.handleWatcherOptOutGet)
		r.Put("/watcher/opt-out", s.handleWatcherOptOutSet)
		// Which contacts it cross-checks with. Any controller may read; PUT is owner-only.
		r.Get("/watcher/peers", s.handleWatcherPeersGet)
		r.Put("/watcher/peers", s.handleWatcherPeersSet)
		// What the watcher found, for the owner to read and act on
		// (watcher_owner_handlers.go).
		s.mountWatcherOwnerRoutes(r)
		r.Get("/identity", s.handleIdentity)
		r.Get("/security/enclave", s.handleSecurityEnclave)
		// A shell calls this when its app returns to the foreground, so a
		// device that slept renews its self-attestation at once
		// (self_attestation_stays_fresh.go).
		r.Post("/security/attestation/refresh", s.handleRefreshSelfAttestation)
		// Everything this agent's trust rests on, assembled into one answer for
		// the screen that shows it. Owner-only: it carries what the owner knows
		// and a stranger should not.
		r.Get("/security/lineage", s.handleAttestationLineage)
		r.Get("/attestation", s.handlePublicAttestation)
		r.Get("/identity/proof", s.handleIdentityProof)
		r.Get("/keri/selftest", s.handleKeriSelfTest)

		// What THIS computer would offer if it were to act for an identity.
		// Read by the app on this machine so it can show the person what they
		// are approving.
		r.Get("/controller/this-machine", s.handleThisMachineAsAController)
		// The signed offer this machine leaves at the Identity Agent it asks to
		// act for — the same thing as this-machine but bound to that Identity
		// Agent and a moment and signed, so a captured offer cannot be replayed
		// or repointed.
		r.Post("/controller/offer", s.handleControllerOffer)
		// Called on the OWNER's device to check a scanned offer before anybody
		// is asked to approve it. The sole authentication of an offer; a bad one
		// is refused here and no machine is shown to approve.
		r.Post("/controller/verify-offer", s.handleVerifyControllerOffer)
		// A computer leaves its signed offer here, at the Identity Agent it asks
		// to act for, and shows the short pointer this returns. Public, bounded,
		// and never a grant (a_computer_asks_to_act_for_an_identity.go).
		r.Post("/controller/requests", s.handleLeaveAControllerRequest)
		// Signing a request as THIS machine, for the app on it to send to the
		// agent it is pointed at. The only work a controller's own computer
		// does, and it is about the controller rather than the identity.
		r.Post("/controller/sign", s.handleSignAsThisController)

		// What an authorised machine asks once it has been approved: which
		// identity this is, and what it was approved as. The controller has no
		// other way to learn the ceremony finished — it asks, rather than being
		// told, which needs no channel back to a machine never spoken to.
		r.Get("/controller/agent", s.handleWhoThisAgentIs)

		// Which half this installation is running. Written by the app on this
		// computer when it is pointed at an agent elsewhere, and read back so a
		// screen can say so. Local-only, like everything else about this
		// machine rather than about an identity.
		r.Get("/controller/front-end-for", s.handleReadFrontEndFor)
		r.Post("/controller/front-end-for", s.handleBeAFrontEndFor)
		r.Delete("/controller/front-end-for", s.handleStopBeingAFrontEnd)

		// Checking that an identity somewhere else is the one it says it is.
		// Runs on the asking computer's own core, because that is the only
		// party with an engine it controls — asking the agent to verify itself
		// would be asking the thing under question to answer for itself.
		r.Post("/verify/identity-elsewhere", s.handleVerifyAnIdentityElsewhere)

		// Which machines may act for this identity. Unlisted, so the public and
		// capability holders cannot reach them; granting and removing a machine
		// are owner-only for a controller too (controllerOwnerOnly), and listing
		// passes the one check (ADR-050).
		r.Post("/controllers", s.handleGrantController)
		r.Get("/controllers", s.handleListControllers)
		r.Delete("/controllers/{aid}", s.handleRevokeController)
		r.Get("/grants/awaiting-approval", s.handleGrantsAwaitingApproval)
		r.Post("/grants/withdrawing/{said}/ask", s.handleAskAgainToWithdraw)
		r.Post("/key-log/unsigned-events/discard", s.handleDiscardUnsignedEvents)

		r.Post("/keystore/root-seed", s.handleSetRootSeed)
		r.Get("/keystore/root-seed", s.handleRootSeedStatus)

		r.Put("/keystore/recovery-phrase", s.handleHoldRecoveryPhrase)
		r.Get("/keystore/recovery-phrase", s.handleRecoveryPhraseStatus)
		r.Post("/keystore/recovery-phrase/open", s.handleOpenRecoveryPhrase)
		r.Delete("/keystore/recovery-phrase", s.handleForgetRecoveryPhrase)

		// The second phrase held while an identity moves to a new phrase
		// (ADR-061 section 10): held exactly as the phrase in force is.
		r.Put("/keystore/recovery-phrase/moving-to", s.handleHoldPhraseMovingTo)
		r.Get("/keystore/recovery-phrase/moving-to", s.handlePhraseMovingToStatus)
		r.Post("/keystore/recovery-phrase/moving-to/open", s.handleOpenPhraseMovingTo)
		r.Delete("/keystore/recovery-phrase/moving-to", s.handleForgetPhraseMovingTo)

		r.Post("/inception", s.handleInception)
		r.Post("/hybrid-inception", s.handleHybridInception)
		r.Post("/rotation", s.handleRotation)
		r.Post("/interact", s.handleInteract)
		r.Post("/sign", s.handleSign)
		r.Get("/kel", s.handleKel)
		r.Post("/verify", s.handleVerify)

		r.Post("/cesr/encode", s.handleCesrEncode)

		r.Post("/format-credential", s.handleFormatCredential)
		r.Post("/resolve-oobi", s.handleResolveOobi)
		r.Post("/generate-multisig-event", s.handleGenerateMultisigEvent)

		r.Post("/credential/issue", s.handleIssueCredential)
		r.Post("/credential/prepare", s.handlePrepareCredential)
		r.Post("/credential/record", s.handleRecordCredential)
		r.Get("/credentials", s.handleGetCredentials)
		r.Get("/credentials/{said}", s.handleGetCredential)
		r.Post("/credentials/receive", s.handleReceiveCredential)
		r.Post("/credentials/{said}/accept", s.handleAcceptCredential)
		r.Post("/credentials/{said}/reject", s.handleRejectCredential)
		r.Post("/credentials/{said}/revoke", s.handleRevokeCredential)
		r.Delete("/credentials/{said}", s.handleDeleteCredential)
		r.Post("/credential/present", s.handlePresentCredential)
		r.Get("/presentations", s.handleGetPresentations)
		r.Post("/credential/verify", s.handleVerifyCredential)
		r.Post("/credentials/verify", s.handleVerifyCredentialChain)
		r.Get("/credential-schemas", s.handleGetCredentialSchemas)
		r.Post("/credential-schemas/fetch", s.handleFetchCredentialSchema)
		r.Get("/schemas", s.handleListBuiltinSchemas)
		r.Get("/schemas/{said}", s.handleGetBuiltinSchema)

		r.Post("/receipt/submit", s.handleSubmitReceipt)
		r.Get("/kerl", s.handleGetKERL)

		r.Get("/oobi", s.handleOobiGenerate)

		// How a freshly provisioned instance offers itself for pairing, before
		// it has an identity or an owner. See provisioning_pairing.go for why
		// this one endpoint is reachable without authorisation.
		r.Get("/provisioning/pairing", s.handleProvisioningPairing)
		r.Post("/provisioning/expect", s.handleProvisioningExpect)
		// A computer in front of you issues its own claim code, because nothing
		// provisions a laptop. Safe because a claim must prove control — see
		// claim_proves_control.go — not because of where this is called from.
		r.Post("/pairing/offer-this-computer", s.handleOfferThisComputer)
		// What this computer is showing, and who has said they will claim it.
		// Local-only: it reports on a secret displayed on its own screen.
		r.Get("/pairing/this-computer", s.handleThisComputersPairingState)
		// The machine's side of a founding: offer, prepare, commit, what
		// became of an exchange, and cancel. See
		// a_machine_founds_by_prepare_and_commit.go.
		r.Post("/pairing/begin", s.handlePairingBegin)
		r.Post("/pairing/prepare", s.handlePairingPrepare)
		// A machine lost with no backup, replaced through its owners: see
		// a_machine_with_no_backup_is_replaced_through_its_owners.go.
		r.Post("/pairing/replace", s.handleReplaceAMachine)
		r.Post("/pairing/complete", s.handlePairingComplete)
		r.Get("/pairing/exchanges/{id}", s.handleFoundingStatus)
		r.Get("/pairing/owner-logs", s.handleFoundingOwnerLogs)
		r.Post("/pairing/cancel", s.handleCancelFounding)
		r.Post("/pairing/cancel-on-this-computer", s.handleCancelFoundingHere)
		// The owner's side: found a machine, as a job resumed from what it
		// kept. Owner-only by default. See
		// an_owners_device_founds_a_machine_by_anchoring_it.go.
		r.Post("/pairing/adopt", s.handlePairingAdopt)
		r.Get("/pairing/attempts", s.handleListFoundingAttempts)
		r.Post("/pairing/attempts/{id}/resume", s.handleResumeFoundingAttempt)
		r.Post("/pairing/attempts/{id}/abandon", s.handleAbandonFoundingAttempt)
		// The owner's side of replacing an organisation's lost machine with
		// one waiting to be owned. Owner-only by default. See
		// an_owners_device_asks_a_machine_to_replace_a_lost_one.go.
		r.Post("/organisations/{aid}/replace-machine", s.handleAskToReplaceAMachine)
		// The list of software an owner will adopt a box for: an app hands the
		// core a candidate bundle and the core checks it with the publisher's
		// witnesses. See measurement_list_route.go.
		r.Post("/measurement-list", s.handleMeasurementList)
		// The identity a machine will answer to, minted before the machine is
		// asked for. Owner-only: it is this device's own key material.
		r.Post("/machines/owner-identity", s.handleMintMachineOwner)
		// The short code of a machine's key, for a screen to show; the one function
		// behind it is authorisation.KeyFingerprint. A controller may reach it too,
		// by design: it hashes the public key it is sent and reveals nothing.
		r.Post("/machines/key-short-code", s.handleAKeysShortCode)
		// Signing a request to a machine as the identity that owns it. Owner-only
		// for the same reason as the line above, and closed to a controller: a
		// machine acting for somebody must never be able to obtain the owner's
		// own signature, which would make the controller gate decorative.
		r.Post("/machines/owner/sign", s.handleSignAsAMachineOwner)
		// What this identity owns. Owner-only by default, which is right: a
		// list of somebody's machines is a map of their infrastructure.
		r.Get("/agents", s.handleListAdoptedAgents)
		r.Delete("/agents/{aid}", s.handleForgetAdoptedAgent)
		r.Post("/agents/{aid}/label", s.handleRenameAdoptedAgent)

		r.Get("/contacts", s.handleGetContacts)
		r.Post("/contacts/resolve", s.handleResolveOobiContact)
		r.Post("/contacts", s.handleAddContact)
		r.Get("/contacts/{aid}", s.handleGetContact)
		r.Get("/contacts/{aid}/kel", s.handleGetContactKEL)
		r.Delete("/contacts/{aid}", s.handleDeleteContact)
		r.Put("/contacts/{aid}", s.handleUpdateContact)
		r.Post("/contacts/{aid}/accept", s.handleAcceptContact)
		r.Post("/contacts/{aid}/reject", s.handleRejectContact)
		r.Get("/alerts", s.handleGetAlerts)
		// Notifications: what another agent has told this one. Separate from
		// /alerts, which is a read-only view — these can be marked read.
		r.Get("/notifications", s.handleGetNotifications)
		r.Post("/notifications/status", s.handleSetNotificationStatus)

		r.Get("/tasks", s.handleGetTasks)

		// Inter-agent witness protocol (server-to-server, fully automated)
		r.Post("/witness/request", s.handleWitnessRequest)
		r.Post("/witness/accept", s.handleWitnessAccept)

		r.Get("/profile", s.handleGetProfile)
		r.Put("/profile", s.handlePutProfile)
		r.Post("/profile/avatar/generate", s.handleGenerateAvatar)
		r.Post("/profile/avatar/stylize", s.handleStylizeAvatar)

		r.Get("/settings/tunnel", s.handleGetTunnelSettings)
		r.Put("/settings/tunnel", s.handlePutTunnelSettings)
		r.Get("/settings/reachability", s.handleGetReachabilitySettings)
		r.Put("/settings/reachability", s.handlePutReachabilitySettings)
		r.Get("/settings/reachability/relay", s.handleRelayStatus)
		r.Get("/settings/reachability/direct-aids", s.handleListDirectAIDs)
		r.Put("/settings/reachability/direct-aids/{aid}", s.handleAllowDirectAID)
		r.Delete("/settings/reachability/direct-aids/{aid}", s.handleRemoveDirectAID)
		r.Post("/settings/reachability/name/release", s.handleReleaseRelayName)
		r.Get("/settings/reachability/domains", s.handleListRelayDomains)
		r.Post("/settings/reachability/domains", s.handleRequestRelayDomain)
		r.Post("/settings/reachability/domains/verify", s.handleVerifyRelayDomain)
		r.Get("/tunnel/status", s.handleTunnelStatus)
		r.Post("/tunnel/restart", s.handleTunnelRestart)

		r.Get("/endpoint", s.handleGetEndpoint)
		r.Get("/actions", s.handleGetActions)
		r.Get("/share-actions", s.handleGetShareActions)
		r.Post("/share-actions", s.handleCreateShareAction)
		r.Put("/share-actions/{id}", s.handleUpdateShareAction)
		r.Delete("/share-actions/{id}", s.handleDeleteShareAction)

		r.Post("/messaging-keys/prepare", s.handlePrepareMessagingKeys)
		r.Post("/store/event", s.handleStoreEvent)
		r.Post("/events/signature", s.handleAttachEventSignature)
		r.Post("/identity/restore", s.handleRestoreIdentity)
		r.Post("/keystore/messaging-seed", s.handleMessagingSeed)
		r.Post("/events/prepare", s.handlePrepareEvent)
		r.Post("/events/commit", s.handleCommitEvent)
		r.Get("/events/witnesses-for-a-founding", s.handleWitnessesForAFounding)
		r.Get("/events/{s}/receipts", s.handleEventReceipts)
		r.Post("/store/receipt", s.handleStoreReceipt)
		r.Get("/store/receipts", s.handleGetStoreReceipts)

		r.Delete("/pending-requests/{aid}", s.handleDeletePendingRequest)
		r.Post("/reset", s.handleReset)

		s.mountVaultRoutes(r)
		s.mountDIDCommRoutes(r)
		s.guardianshipRoutes(r)
		s.serviceProviderRoutes(r)
		s.mountBackupRoutes(r)
		s.mountRecoveryRoutes(r)
		s.mountRestoreRoutes(r)
		s.mountRestoreDeviceRoutes(r)
		r.Get("/ws/events", s.handleWebSocketEvents)

		s.mountLoginRoutes(r)
		s.mountAssetRoutes(r)
		// An extension may provide its own /employees routes. When it opts in via
		// OVERLAY_OWNS_ORG_ROUTES=1 the core skips its built-in ones so the
		// extension's MountExtraRoutes can own them without a chi double-mount.
		//
		// The /signer invitation routes go with them; where an owner's device
		// reads and signs a change does not (mountOwnerCeremonyRoutes).
		// Redeeming a founding-signer invite writes a ROSTER ENTRY, so whoever owns the roster has to own the route that
		// writes to it — otherwise an organisation's founder is recorded in one
		// roster while the roster everything else reads stays empty, and founding
		// cannot complete. Both halves succeed, so nothing reports an error.
		if os.Getenv("OVERLAY_OWNS_ORG_ROUTES") != "1" {
			s.mountEmployeeRoutes(r)
			s.mountSignerRoutes(r)
		}
		s.mountOwnerCeremonyRoutes(r)
		s.mountVerificationRoutes(r)
		s.mountWitnessRoutes(r)
		s.mountEndpointRoutes(r)
		s.mountProviderRoutes(r)
		s.mountSigningRequestRoutes(r)
		s.mountUpdateRoutes(r)
		// The activity log is the core's: every build serves it.
		s.auditRoutes(r)

		// Add-ons' routes, then overlay-registered routes (MountExtraRoutes)
		// mount last, under /api.
		s.mountAddonRoutes(r, addons)
		for _, fn := range extras {
			fn(r)
		}
	})

	// Add-ons' routes outside /api.
	s.mountAddonRootRoutes(r, addons)

	// /public/oobi/{aid} — public namespace: KERI OOBI endpoint shared with external agents.
	r.Get("/public/oobi/{aid}", s.handleOobiServe)
	s.mountDidWebsPublicRoutes(r)
	s.mountOIDCRoutes(r)
	s.mountWatcherPublicRoutes(r)

	// /public/credential/{said} — public credential delivery endpoint for sharing issued credentials.
	r.Get("/public/credential/{said}", s.handlePublicCredentialServe)

	// /public/schemas/{said} — the schema document itself, so a verifier can
	// confirm what a credential issued here claims.
	r.Get("/public/schemas/{said}", s.handlePublicSchemaServe)

	// Serve did.json for owned/registered AIDs at /public/{aid}/did.json (before the SPA), so
	// login site keys and minted pairwise signer keys resolve.
	s.mountPublicDidWebsRoutes(r)
	// Dumb-router scan gate: forward a scanned Ask pointer here; Go decodes + dispatches by t.
	s.mountScanRoutes(r)
	// Ask the app that issued an invite this agent redeemed what it published for it.
	s.mountRedeemedInviteRoutes(r)
	s.mountCeremonySigningRoutes(r)
	// Mint IA-originated Asks (e.g. an add-contact "add me" QR) hosted at /i/{token}.
	s.mountAskCreateRoute(r)
	// login-web SignInButton-compatible endpoints (drop-in widget → an Identity Agent, no per-site backend).
	s.mountLoginWidgetRoutes(r)

	return r
}

type HealthResponse struct {
	Status    string `json:"status"`
	Agent     string `json:"agent"`
	Version   string `json:"version"`
	Uptime    string `json:"uptime"`
	Timestamp string `json:"timestamp"`
	Mode      string `json:"mode"`
	BuildMode string `json:"build_mode"`
	TunnelURL string `json:"tunnel_url,omitempty"`
}

type CoreInfoResponse struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Version      string   `json:"version"`
	Phase        string   `json:"phase"`
	Capabilities []string `json:"capabilities"`
	// AddOns are the IDs of the add-ons this Identity Agent includes
	// (Addon.ID), so an app shows only what is there.
	AddOns  []string    `json:"add_ons"`
	Backend BackendInfo `json:"backend"`
	Driver  DriverInfo  `json:"driver,omitempty"`
}

type BackendInfo struct {
	Mode      string `json:"mode"`
	Storage   string `json:"storage"`
	Port      int    `json:"port"`
	StartedAt string `json:"started_at"`
}

type DriverInfo struct {
	Status  string `json:"status"`
	Library string `json:"library"`
	URL     string `json:"url"`
}

type InceptionRequest struct {
	PublicKey     string `json:"public_key"`
	NextPublicKey string `json:"next_public_key"`
	// CesrSignature is accepted and ignored: this route founds only with keys
	// this agent holds and signs the founding itself. A signature made on a
	// device goes to the commit route, which checks it.
	CesrSignature string `json:"cesr_signature,omitempty"`
	// OwnerAID names who this identity answers to, and is written into the
	// inception event itself.
	//
	// An identity founded as its own root must supply it. If the software
	// running such an identity held the only key to it, there would be nobody
	// it ultimately answers to. Putting the owner in the event rather than in a
	// record written afterwards means it cannot be rewritten by whoever can
	// write the file, and can be verified by anybody who can read the log.
	//
	// A person's own agent leaves it empty. Its identity is delegated, so its
	// delegator is already named in the event.
	OwnerAID string `json:"owner_aid,omitempty"`
}

type InceptionResponse struct {
	AID            string                 `json:"aid"`
	InceptionEvent map[string]interface{} `json:"inception_event"`
	// RawBytesB64: base64 of the serialized event body. The app signs these
	// bytes with the Ed25519 key and writes the signature itself (keymath).
	// POST /api/cesr/encode remains for callers outside this repository.
	RawBytesB64 string `json:"raw_bytes_b64"`
	PublicKey   string `json:"public_key"`
	Created     string `json:"created"`
	// PostQuantumCommitted reports whether the founding event actually carries a
	// commitment to a post-quantum key.
	//
	// Reported rather than assumed because the commitment is best-effort: an
	// agent with no root seed to derive from founds the identity anyway, with
	// the single classical commitment. Anything downstream that tells somebody
	// their identity is ready for a post-quantum key has to read this rather
	// than take it on faith, or it will eventually say so when it is not true.
	PostQuantumCommitted bool `json:"post_quantum_committed"`
}

type HybridInceptionRequest struct {
	// Synthetic is refused when true. It once founded the identity on fixed
	// material whose private half anyone can rebuild from a public seed.
	Synthetic bool   `json:"synthetic,omitempty"`
	Name      string `json:"name,omitempty"`
}

type HybridInceptionResponse struct {
	AID            string                 `json:"aid"`
	SAID           string                 `json:"said"`
	InceptionEvent map[string]interface{} `json:"inception_event"`
	RawBytesB64    string                 `json:"raw_bytes_b64"`
	CipherSuite    string                 `json:"cipher_suite"`
	PublicKey      string                 `json:"public_key"`
	NextKeyDigest  string                 `json:"next_key_digest"`
	Created        string                 `json:"created,omitempty"`
}

type IdentityResponse struct {
	Initialized   bool   `json:"initialized"`
	AID           string `json:"aid,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	NextKeyDigest string `json:"next_key_digest,omitempty"`
	Created       string `json:"created,omitempty"`
	EventCount    int    `json:"event_count,omitempty"`
	// NoLongerListed is the digest of the witnessed establishment event that
	// lists no key of this machine: the organisation's owners named another
	// machine, or none, and this one no longer signs as it (ADR-087
	// Amendment 6, rule 10).
	NoLongerListed string `json:"no_longer_listed,omitempty"`
	// RotatedElsewhere is the digest of an establishment event of this
	// identity that this device did not make and that stops it signing as
	// the identity: a recovery rotation a witness showed, or the newest
	// event taken up from the witnesses since. Somebody else holds the
	// identity's next keys
	// (a_recovery_rotation_a_witness_holds_is_recorded_and_followed.go).
	RotatedElsewhere string `json:"rotated_elsewhere,omitempty"`
}

type ErrorResponse struct {
	Error   string `json:"error"`
	Details string `json:"details,omitempty"`
	// Code is a machine-readable name for the kind of answer, for the few
	// answers a client must tell apart from others that share a status. A
	// root-seed refusal is 412 and so are a rotation-required recovery, a front
	// end arm and a guardianship refusal, so the status alone cannot name it.
	Code string `json:"code,omitempty"`
}

func (s *CoreServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	uptime := time.Since(s.StartTime).Round(time.Second)

	mode := "primary_active"
	if s.KeriDriver != nil {
		engineStatus := "unknown"
		status, err := s.KeriDriver.GetStatus()
		if err == nil {
			engineStatus = status.Status
		}
		mode = fmt.Sprintf("primary_active (engine: %s)", engineStatus)
	}

	tunnelURL := s.EndpointService.CurrentURL()

	resp := HealthResponse{
		Status:    "active",
		Agent:     "keri-go",
		Version:   "0.1.0",
		Uptime:    uptime.String(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Mode:      mode,
		BuildMode: buildmode.Mode(),
		TunnelURL: tunnelURL,
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	identity, _ := s.DataStore.GetIdentity()
	phase := "Phase 2: Inception"
	if identity != nil {
		phase = "Phase 2: Inception (Identity Active)"
	}

	// The KERI engine is compiled in and started in the constructor, so it is
	// always present here. Report its live status rather than a placeholder.
	driverInfo := DriverInfo{
		Status:  "active",
		Library: "keri-go",
		URL:     "in-process",
	}
	if status, err := s.KeriDriver.GetStatus(); err == nil {
		driverInfo.Status = status.Status
		driverInfo.Library = status.KeriLibrary
		// An in-process engine has no address. Reporting one would invite a
		// reader to go looking for a service that is not there.
		driverInfo.URL = status.ScriptPath
		if driverInfo.URL == "" {
			driverInfo.URL = "in-process"
		}
	} else {
		driverInfo.Status = "unknown"
		driverInfo.Library = "unknown"
	}

	resp := CoreInfoResponse{
		Name:        "Identity Agent Core",
		Description: "User-controlled identity runtime powered by KERI",
		Version:     "0.1.0",
		Phase:       phase,
		Capabilities: []string{
			"health_check",
			"inception",
			"kel_storage",
			"contacts",
			"oobi",
			"tunneling",
			"pairwise_aids",
			// Transaction hash receipts (pointer/stub) — primitives (secureenclave + blake3) reused when built
			// Governance policy config (pointer/stub) — LLM egress structurally denied until the governance gateway strip-gate
		},
		AddOns: addonIDs(),
		Backend: BackendInfo{
			Mode:      "primary_active",
			Storage:   "file-based (badgerdb pending)",
			Port:      s.Port,
			StartedAt: s.StartTime.UTC().Format(time.RFC3339),
		},
		Driver: driverInfo,
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handleIdentity(w http.ResponseWriter, r *http.Request) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read identity", err.Error())
		return
	}

	if identity == nil {
		resp := IdentityResponse{Initialized: false}
		jsonreply.Write(w, http.StatusOK, resp)
		return
	}

	resp := IdentityResponse{
		Initialized:   true,
		AID:           identity.AID,
		PublicKey:     identity.PublicKey,
		NextKeyDigest: identity.NextKeyDigest,
		Created:       identity.Created,
		EventCount:    identity.EventCount,
	}
	if said, ok := s.theMachineIsNoLongerListed(); ok {
		resp.NoLongerListed = said
	}
	here, err := s.theIdentityAsItStands()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read identity", err.Error())
		return
	}
	if here.identity != nil && !here.identity.HandedOver {
		if said, stopped := here.rotatedElsewhere(); stopped {
			resp.RotatedElsewhere = said
		}
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handleInception(w http.ResponseWriter, r *http.Request) {
	if s.refuseWhileBeingFounded(w) {
		return
	}
	if s.refuseAFoundingOutsideTheExchange(w) {
		return
	}
	// WHERE, BEFORE ANYTHING ELSE. Founding is the one act that cannot be
	// undone: an identity's owner is fixed in the event that creates it, so one
	// founded on a machine that cannot prove its software can never be moved to
	// a machine that can. Everything below this line is detail by comparison.
	//
	// Refused first, and refused before the request is even read, so a machine
	// that may not found never gets as far as producing key material.
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	// One founding at a time, through this route or the commit route.
	s.founding.Lock()
	defer s.founding.Unlock()
	// Then whether there is an engine to found with, before anything is read
	// or derived for a founding that cannot happen.
	if s.KeriDriver == nil {
		writeError(w, http.StatusServiceUnavailable, "No KERI engine is running", "an identity cannot be founded without one")
		return
	}

	existing, _ := s.DataStore.GetIdentity()
	if existing != nil {
		writeError(w, http.StatusConflict, "Identity already exists", "AID: "+existing.AID)
		return
	}

	var req InceptionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.PublicKey == "" || req.NextPublicKey == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "public_key and next_public_key are required")
		return
	}

	// Checked here rather than trusted to the caller. An owner can only be
	// written into the event that founds the identity; there is no later event
	// that can add one. So an agent configured to serve somebody else refuses
	// the request outright instead of producing an identity that is permanently
	// unownable and looks perfectly healthy.
	if s.requireOwnerAtInception && req.OwnerAID == "" {
		writeError(w, http.StatusBadRequest, "This agent will not found an identity that names no owner",
			"owner_aid is required. An owner is written into the founding event and cannot be added afterwards, "+
				"so an identity founded without one could never be given one.")
		return
	}

	// Refused before any key is derived: this route founds only with the keys
	// this agent holds (ADR-061 sections 2 and 3).
	if !s.foundingKeyIsOurs(req.PublicKey, req.NextPublicKey) {
		writeKeyNotHeldHere(w)
		return
	}

	// The identity commits to the keys people will encrypt to it with, in the
	// event it is derived from.
	//
	// Without this, "which keys belong to this identifier?" is a question only
	// the agent can answer, so a counterparty has to ask the agent and believe
	// the reply — and anything in the middle can answer instead. Anchored, the
	// answer is inside the identifier: changing the keys changes the event,
	// which changes the identifier, so there is nothing to intercept because
	// there is nothing to fetch.
	//
	// Minted before the identity exists because the identifier depends on it.
	// The keyset carries the AID only as a label, so it is generated unlabelled
	// and filed under the identifier once the identifier is known.
	// Derived from the agent's root seed, never drawn at random: the recovery
	// phrase has to be able to bring these back, or restoring an identity
	// produces one that can prove who it is and can never be sent anything.
	//
	// A key this agent does not derive is founded by the app that holds it,
	// through the prepare and commit routes, with its own signature on the
	// founding. Nothing enters a key log unsigned, and this route has no
	// signature to give for a key it does not hold (ADR-061). So the messaging
	// keys and the post-quantum commitment below, which come from the root seed
	// held here, are always the identity's own.
	messagingKeys, keyIndex, err := s.deriveMessagingKeys("")
	if err != nil {
		writeError(w, statusForUnreadable(err, http.StatusInternalServerError), "Could not derive this identity's messaging keys", err.Error())
		return
	}
	keyAnchor, err := messagingKeys.Anchor()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not commit to this identity's messaging keys", err.Error())
		return
	}
	anchors := []map[string]interface{}{keyAnchor}

	// Designate witnesses in the event that founds the identity.
	//
	// The only moment this can be done without a rotation, and the moment it
	// matters most: an identity founded with no observer has nothing to
	// contradict a second, equally well-formed history invented later.
	//
	// What goes in are witness KEYS, each confirmed against the service
	// answering at that address before it is written into an event that cannot
	// be amended.
	var (
		witnesses []string
		toad      int
	)
	if s.WitnessService != nil {
		witnesses, toad = s.WitnessService.WitnessesForNewIdentity(witness.AidKindRoot, "")
		if len(witnesses) == 0 {
			log.Printf("[identity-agent-core] INCEPTION: no designatable witnesses, so this " +
				"identity is founded unwitnessed")
		}
	}

	// Commit, at founding, to a post-quantum key this identity may rotate to.
	//
	// The signing key is classical because it has to be: CESR has no assigned
	// code for a post-quantum key, so putting one in `k` produces an identity
	// every other KERI implementation refuses outright. The commitment is not
	// blocked by that, because `n` holds DIGESTS — a digest of a 1952-byte
	// ML-DSA key is 44 characters like any other, and nothing is encoded until
	// the key is revealed at a rotation.
	//
	// Founding is the EARLIEST moment, not the only one. A rotation sets a new
	// next-key set freely, so an identity founded without this can add the
	// commitment whenever it next rotates — that was checked against a real
	// validator rather than assumed, because the opposite was believed here
	// first and stated as fact.
	//
	// What doing it at founding buys is that an identity which never rotates
	// still carries the commitment, and one that does rotate reaches a hybrid
	// key set in a single rotation rather than two — one to add the commitment,
	// another to reveal it.
	//
	// The corollary is that it has to be RENEWED at every rotation, and today it
	// is not: KERI replaces the whole next-key set at each event, and the
	// ordinary rotation path commits a single classical successor, dropping this
	// the first time an identity rotates for any reason. That is a gap in the
	// rotation paths rather than in this one, and it is logged as such.
	//
	// Best-effort on purpose. If this fails the identity is founded exactly as
	// it was before, with one commitment, rather than not founded at all: the
	// post-quantum rotation is a future option, and losing a future option is
	// not a reason to refuse somebody an identity today.
	nextDigests, pq := s.postQuantumPreRotation(req.NextPublicKey)

	result, err := s.KeriDriver.Incept(drivers.InceptionRequest{
		PublicKey:      req.PublicKey,
		NextPublicKey:  req.NextPublicKey,
		OwnerAID:       req.OwnerAID,
		AnchorData:     anchors,
		Witnesses:      witnesses,
		Toad:           toad,
		NextKeyDigests: nextDigests,
		// One, not two. Sent explicitly rather than relied upon: the engine's
		// default for two commitments is also one, so this states the intent
		// rather than changing the event, and the two are byte-identical.
		//
		// The reasoning for one over two is what matters here.
		//
		// Two would mean both committed keys must sign the rotation that reveals
		// them. The post-quantum half is a bet on a CESR code that is not final,
		// so if the assigned code differs from the one committed to, no key we
		// hold satisfies that digest — and at a threshold of two the identity
		// could then never rotate at all, which in KERI means never recovering
		// from anything. Verified against a real validator rather than reasoned
		// about: at two, a rotation revealing only the classical key is refused
		// with "Failure satisfying prior nsith".
		//
		// At one, the same rotation is accepted, so a spent commitment costs the
		// post-quantum option and nothing else. Both-must-sign is not given up,
		// only deferred to where it belongs — the rotation that reveals the pair
		// declares kt=2 itself, and that is enforced from then on.
		NextThreshold: "1",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to create inception event", err.Error())
		return
	}

	// Filed before anything else is persisted. An identifier that commits to
	// keys the agent then failed to keep is worse than one with no keys at all:
	// it advertises a keyset nobody holds the private half of, permanently, and
	// no later event can take the commitment back.
	if messagingKeys != nil {
		if err := s.storeKeySetFor(result.AID, messagingKeys); err != nil {
			writeError(w, statusForUnreadable(err, http.StatusInternalServerError),
				"The identity's messaging keys could not be saved", err.Error())
			return
		}
		// Now that the identifier exists, record which identity the branch belongs
		// to. Restoring needs the branch; knowing whose it is makes a mismatch
		// visible instead of quietly producing the wrong keys.
		if err := s.recordMessagingKeyIndex(result.AID, keyIndex); err != nil {
			log.Printf("[identity-agent-core] INCEPTION: %v", err)
		}
	}
	if pq != nil {
		if err := s.recordPostQuantumCommitment(pq); err != nil {
			log.Printf("[identity-agent-core] INCEPTION: %v", err)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if len(result.Signatures) == 0 {
		writeError(w, http.StatusInternalServerError, "Failed to create inception event",
			"the engine returned a founding with no signature, which is not kept")
		return
	}
	eventJSON, _ := json.Marshal(result.InceptionEvent)
	eventRecord := store.EventRecord{
		AID:            result.AID,
		SequenceNumber: 0,
		EventType:      "icp",
		EventJSON:      string(eventJSON),
		PublicKey:      result.PublicKey,
		NextKeyDigest:  result.NextKeyDigest,
		Timestamp:      now,
		RawBytesB64:    result.RawBytesB64,
		// Only what the engine signed and judged; req.CesrSignature is never
		// stored, since nobody here checked it.
		Signatures:    result.Signatures,
		CesrSignature: result.Signatures[0],
	}
	identityState := store.IdentityState{
		AID:           result.AID,
		PublicKey:     result.PublicKey,
		NextKeyDigest: result.NextKeyDigest,
		Created:       now,
		EventCount:    1,
	}
	// The founding and the identity's first record, in one write, behind the
	// proof that this Identity Agent's root seed makes the founding's key.
	if err := s.recordAFounding(eventRecord, identityState, deviceFoundingPath); err != nil {
		if refuseIfTheSeedDoesNotMakeTheKey(w, err) || refuseIfTheWordsHeldAreNotAPhrase(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to persist the founding", err.Error())
		return
	}

	log.Printf("[identity-agent-core] INCEPTION: New identity created - AID: %s", result.AID)

	// Every identity gets a face from the moment it exists, generated here on
	// the device. It costs the user nothing and removes the "no picture" case
	// from every screen and every introduction downstream.
	if created, aerr := s.ensureAvatar(); aerr != nil {
		log.Printf("[identity-agent-core] INCEPTION: could not generate an avatar: %v", aerr)
	} else if created {
		log.Printf("[identity-agent-core] INCEPTION: generated a starting avatar")
	}

	resp := InceptionResponse{
		AID:            result.AID,
		InceptionEvent: result.InceptionEvent,
		RawBytesB64:    result.RawBytesB64,
		PublicKey:      result.PublicKey,
		Created:        now,
		// Taken from what was actually committed, not from whether the attempt
		// was made.
		PostQuantumCommitted: pq != nil,
	}

	jsonreply.Write(w, http.StatusCreated, resp)
}

func (s *CoreServer) handleHybridInception(w http.ResponseWriter, r *http.Request) {
	// Real key material and a real inception event, so the same rule applies as
	// to founding through any other door. The secrets are discarded afterwards,
	// which makes this the weakest of the ways in and not a permitted one.
	if s.refuseAFoundingOutsideTheExchange(w) {
		return
	}
	if s.refuseIfThisComputerMayNotFound(w) {
		return
	}
	// A post-quantum key is published under no code CESR has assigned, so a
	// build that cannot read one founds nothing here (ADR-061).
	if !keri.PostQuantumTestCodes() {
		writeError(w, http.StatusNotImplemented, "No identity is founded on a post-quantum key in this build",
			iacrypto.ErrNoPostQuantumCodes.Error())
		return
	}

	var req HybridInceptionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	// Fixed material is for test vectors, never for an identity: its private
	// half can be rebuilt by anyone from its seed. A request that asks for it
	// is refused rather than quietly given real keys, so the caller learns
	// what it asked for is gone.
	if req.Synthetic {
		writeError(w, http.StatusBadRequest, "synthetic is not taken",
			"fixed key material has a private half anyone can rebuild, so an identity founded on it would belong to everyone")
		return
	}

	// Real material is generated in-process, and the post-quantum halves are
	// genuine keypairs rather than random bytes of the right length — which
	// is what the other implementations of this path produced, and which
	// yields an identity whose post-quantum key can never be used.
	material, secrets, err := iacrypto.GenerateHybridKeyMaterial()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate hybrid key material", err.Error())
		return
	}
	// The secrets are deliberately NOT returned. The response is an
	// inception event, which is published; a private key that travelled
	// beside it would eventually be logged, cached or forwarded by
	// something that had no idea what it was holding. Persisting them
	// belongs with the keystore, and until that is wired a caller cannot
	// use this identity to sign — which is a smaller problem than handing
	// out keys.
	_ = secrets

	result, err := iacrypto.BuildHybridInception(material)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to create hybrid inception event", err.Error())
		return
	}

	resp := HybridInceptionResponse{
		AID:            result.AID,
		SAID:           result.SAID,
		InceptionEvent: result.InceptionEvent,
		RawBytesB64:    result.RawBytesB64,
		CipherSuite:    result.CipherSuite,
		PublicKey:      result.PublicKey,
		NextKeyDigest:  result.NextKeyDigest,
		Created:        time.Now().UTC().Format(time.RFC3339),
	}

	jsonreply.Write(w, http.StatusCreated, resp)
}

func (s *CoreServer) handleStoreEvent(w http.ResponseWriter, r *http.Request) {
	var req store.EventRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.AID == "" || req.EventType == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "aid and event_type are required")
		return
	}
	// An owner identity's log is extended in one place, its writer, which
	// keeps only signed events at places reserved first. A row written here
	// would sit in that log unverified.
	if _, minted, err := s.DataStore.MachineOwnerIdentity(req.AID); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the owner identities", err.Error())
		return
	} else if minted {
		writeError(w, http.StatusConflict, "That is an owner identity's key log",
			"an owner identity's key log is extended only by its own writer, never stored here")
		return
	}

	// AN INCEPTION EVENT IS A FOUNDING, whatever route it arrives by. This one
	// writes it into this machine's key event log AND publishes it to the
	// witnesses, so it is the more consequential half of the pair — and it was
	// missed because storage endpoints read as plumbing rather than as a way an
	// identity begins.
	//
	// Guarded on the event type rather than closed, for the same reason the
	// pairing route is guarded on the flag: rotations, interactions and receipts
	// on an identity that already exists have to keep working, and refusing
	// those would stop an identity living rather than stop one starting.
	if req.EventType == "icp" || req.EventType == "dip" {
		if s.refuseIfThisComputerMayNotFound(w) {
			return
		}
	}

	if s.refuseAnEstablishmentOfAnIdentityNotHeld(w, req) {
		return
	}

	if req.Timestamp == "" {
		req.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	// An event of the identity kept here may anchor that a machine's grant is
	// revoked, and is not looked at again once it is kept.
	if own, err := s.DataStore.GetIdentity(); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the identity", err.Error())
		return
	} else if own != nil && own.AID == req.AID && !s.alreadyKept(req) {
		raw := []byte(req.EventJSON)
		if b, err := base64.StdEncoding.DecodeString(req.RawBytesB64); err == nil && len(b) > 0 {
			raw = b
		}
		if json.Valid(raw) {
			if err := s.recordWhatAnEventRevokes(own.AID, raw); err != nil {
				writeError(w, http.StatusInternalServerError, "Failed to record what the event revokes", err.Error())
				return
			}
		}
	}

	if err := s.recoveryService().KeepAKeyChange(func() error { return s.DataStore.SaveEvent(req) }); err != nil {
		if refuseIfTheSeedDoesNotMakeTheKey(w, err) || refuseWhileARecoveryIsPutBack(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to persist event", err.Error())
		return
	}

	log.Printf("[identity-agent-core] STORE: Event saved - AID: %s type: %s sn: %d", req.AID, req.EventType, req.SequenceNumber)
	if req.EventType == "icp" || req.EventType == "dip" {
		warnIfIdentityCommitsToNothing(req.AID, req.EventJSON)
	}
	s.broadcastWitnessEvent(req)

	jsonreply.Write(w, http.StatusCreated, map[string]string{"status": "saved", "aid": req.AID, "event_type": req.EventType})
}

// notTheIdentityHeldCode is the code of an establishment event this route
// refuses because it is not of the identity this device holds.
const notTheIdentityHeldCode = "not_the_identity_held"

// refuseAnEstablishmentOfAnIdentityNotHeld refuses, with 409 and
// not_the_identity_held, an establishment event of any identifier but the
// one this device holds, read from the event's bytes whatever type the
// request says. On a device that holds no identity, any identity's event is
// refused: whichever identity it comes to hold, its log is the one its proof
// checks, and a row stored here first would only be removed then. Nothing
// else stores another identity's key log through this route: a contact's log
// is kept with the contact, an owner identity's by its own writer, and a
// record identity's by the core that makes it. Events that change no keys
// (interactions, receipts) are stored as before.
func (s *CoreServer) refuseAnEstablishmentOfAnIdentityNotHeld(w http.ResponseWriter, req store.EventRecord) bool {
	establishes, err := store.EstablishesKeys(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The event cannot be read", err.Error())
		return true
	}
	if !establishes {
		return false
	}
	own, err := s.DataStore.GetIdentity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read this Identity Agent's identity", err.Error())
		return true
	}
	if own != nil && own.AID != "" && own.AID == req.AID {
		return false
	}
	held := "no identity"
	if own != nil && own.AID != "" {
		held = own.AID
	}
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error:   "That is not the identity this Identity Agent holds",
		Details: fmt.Sprintf("this Identity Agent holds %s, and stores no establishment event of %s", held, req.AID),
		Code:    notTheIdentityHeldCode})
	return true
}

func (s *CoreServer) handleRotation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name             string `json:"name"`
		NewPublicKey     string `json:"new_public_key"`
		NewNextPublicKey string `json:"new_next_public_key"`
		CesrSignature    string `json:"cesr_signature,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.Name == "" || req.NewPublicKey == "" || req.NewNextPublicKey == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "name, new_public_key, and new_next_public_key are required")
		return
	}
	if s.refuseAnIdentityNotOurOwn(w, req.Name) {
		return
	}

	// Carry the post-quantum commitment across the rotation.
	//
	// A rotation replaces the whole next-key set, so the commitment made at
	// founding does not survive one on its own — it has to be made again in
	// every event or it lapses at the first rotation, for any reason at all.
	// The likely one is not exotic: somebody loses a device and rotates, which
	// is exactly the right response, and silently spends the option to ever go
	// post-quantum.
	//
	// It is also the recovery path for the commitment being wrong. The digest
	// assumes a CESR code that is not yet assigned, so if the assigned code
	// differs, every rotation re-commits under whatever the code is by then.
	// A commitment made once at founding would have no such second chance.
	result, err := s.rotateCarryingTheCommitment(req.Name, req.NewPublicKey, req.NewNextPublicKey)
	if errors.Is(err, errKeyElsewhere) {
		writeKeyNotHeldHere(w)
		return
	}
	if errors.Is(err, errTheOwnersNameTheMachinesKey) {
		writeTheOwnersNameTheMachinesKey(w)
		return
	}
	if refuseIfTheSeedDoesNotMakeTheKey(w, err) {
		return
	}
	if err != nil {
		// Let in just before a put-back began, it was not signed.
		if unfinished := s.thePutBackUnfinished(); unfinished != nil && refuseWhileARecoveryIsPutBack(w, unfinished) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Rotation failed", err.Error())
		return
	}

	if err := s.recordOwnRotation(result); err != nil {
		if refuseIfTheSeedDoesNotMakeTheKey(w, err) || refuseWhileARecoveryIsPutBack(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Rotation failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

// recordOwnRotation stores a rotation this Identity Agent made of its own
// identity, with the signatures the engine added it with, moves the identity's
// record on, and brings its witnesses up to date.
//
// Where the store does not keep the rotation, the engine is put back to what
// the store holds and the error is answered: a rotation the engine added and
// the store refused would otherwise be signed from and served until a restart.
func (s *CoreServer) recordOwnRotation(result *drivers.DriverRotationResponse) error {
	now := time.Now().UTC().Format(time.RFC3339)
	eventJSON, _ := json.Marshal(result.RotationEvent)
	eventRecord := store.EventRecord{
		AID:            result.AID,
		SequenceNumber: result.SequenceNumber,
		EventType:      "rot",
		EventJSON:      string(eventJSON),
		PublicKey:      result.NewPublicKey,
		NextKeyDigest:  result.NewNextKeyDigest,
		Timestamp:      now,
		RawBytesB64:    result.RawBytesB64,
		// What the engine added it with: a rotation is added only signed by
		// the key it reveals, so whatever a caller sent beside it is not it.
		Signatures: result.Signatures,
	}
	if len(result.Signatures) > 0 {
		eventRecord.CesrSignature = result.Signatures[0]
	}
	if err := s.recoveryService().KeepAKeyChange(func() error {
		return s.keepOwnRotation(result, eventRecord)
	}); err != nil {
		log.Printf("[identity-agent-core] the rotation was not kept, so it is not in force: %v", err)
		if rerr := s.reloadIdentityIntoDriver(); rerr != nil {
			log.Printf("[identity-agent-core] the engine could not be put back to the stored key log: %v", rerr)
		}
		return fmt.Errorf("the rotation was not kept: %w", err)
	}

	log.Printf("[identity-agent-core] ROTATION: Key rotated for AID: %s (sn: %d)", result.AID, result.SequenceNumber)
	s.broadcastWitnessEvent(eventRecord)
	s.notifyBackupEvent(backup.EventKeyRotation)
	return nil
}

// keepOwnRotation stores the event of a rotation this Identity Agent made and
// moves the identity's record on.
func (s *CoreServer) keepOwnRotation(result *drivers.DriverRotationResponse, eventRecord store.EventRecord) error {
	if err := s.DataStore.SaveEvent(eventRecord); err != nil {
		return err
	}
	identity, _ := s.DataStore.GetIdentity()
	if identity != nil {
		// The generation the key in force is at, read before the record
		// moves on, so the next signature and rotation derive from it.
		// Without this the record still named the founding generation, and
		// after one rotation this Identity Agent took its own key for one
		// held elsewhere and refused to sign or rotate again.
		_, gen, genErr := s.ownKeyAt(result.NewPublicKey)
		identity.PublicKey = result.NewPublicKey
		identity.NextKeyDigest = result.NewNextKeyDigest
		identity.EventCount = result.SequenceNumber + 1
		if genErr == nil {
			identity.KeyGeneration = gen
		}
		s.DataStore.SaveIdentity(*identity)
	}
	return nil
}

// refuseAnIdentityNotOurOwn answers, and returns true, where name is not how
// the engine holds this Identity Agent's own identity: its identifier, or
// the name the engine holds it under.
//
// The routes that have the engine build a key event by name (/rotation,
// /interact and a recovery's rotation) extend this Identity Agent's own log
// and nothing else, as /events/prepare and /events/commit do. The engine
// also holds logs that are not this identity's, an owner identity's among
// them, and those are extended only where they are kept: an owner
// identity's by its one writer, after its witnesses are asked.
func (s *CoreServer) refuseAnIdentityNotOurOwn(w http.ResponseWriter, name string) bool {
	own, err := s.DataStore.GetIdentity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read this Identity Agent's identity", err.Error())
		return true
	}
	if own == nil {
		writeError(w, http.StatusConflict, "There is no identity here to extend", "found one first")
		return true
	}
	if name == own.AID {
		return false
	}
	if kel, err := s.KeriDriver.GetKel(name); err == nil && kel != nil && kel.AID == own.AID {
		return false
	}
	writeError(w, http.StatusBadRequest, "That is not this Identity Agent's identity",
		fmt.Sprintf("this Identity Agent keeps the log of %s, and extends no other here", own.AID))
	return true
}

func (s *CoreServer) handleInteract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string        `json:"name"`
		Data          []interface{} `json:"data"`
		CesrSignature string        `json:"cesr_signature,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "Missing required field", "name is required")
		return
	}
	if s.refuseAnIdentityNotOurOwn(w, req.Name) {
		return
	}

	result, err := s.interactAndKeep(req.Name, req.Data, req.CesrSignature)
	if refuseWhileARecoveryIsPutBack(w, err) {
		return
	}
	if errors.Is(err, errKeyElsewhere) {
		writeKeyNotHeldHere(w)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "IXN event failed", err.Error())
		return
	}

	identity, _ := s.DataStore.GetIdentity()
	if identity != nil {
		identity.EventCount = result.SequenceNumber + 1
		s.DataStore.SaveIdentity(*identity)
	}

	log.Printf("[identity-agent-core] IXN: Interaction event for AID: %s (sn: %d, said: %s)",
		result.AID, result.SequenceNumber, result.Said)

	jsonreply.Write(w, http.StatusCreated, result)
}

func (s *CoreServer) handleSign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Data string `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.Name == "" || req.Data == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "name and data (base64) are required")
		return
	}

	result, err := s.KeriDriver.SignPayload(req.Name, req.Data)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Signing failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleKel(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "Missing required parameter", "name query parameter is required")
		return
	}

	result, err := s.KeriDriver.GetKel(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to retrieve KEL", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, kelWithSignatures{DriverKelResponse: result, Signed: s.whichEventsAreSigned(result)})
}

// kelWithSignatures is a key log with, beside each event, whether this Identity
// Agent holds a signature over it.
//
// A device that holds the identity's key signs each event after it is added.
// If that second step never happened (the device lost its connection between
// the two, say) the event sits unsigned, every counterparty refuses the log
// from there on, and nothing else says so. With this the device can see which
// events are still waiting for it and sign them.
type kelWithSignatures struct {
	*drivers.DriverKelResponse
	// Signed[i] says whether KEL[i] carries a signature. Absent where this
	// Identity Agent keeps no record of the log's events.
	Signed []bool `json:"signed,omitempty"`
}

// whichEventsAreSigned is, for each event of kel, whether it is signed as far
// as this Identity Agent knows: false only for an event it stores without a
// signature. An event it does not store is not reported unsigned, because a
// device that tried to sign it would be refused (there is nothing here to
// attach the signature to) and would stop signing anything. Nil where none of
// the log's events are stored here.
func (s *CoreServer) whichEventsAreSigned(kel *drivers.DriverKelResponse) []bool {
	if s.DataStore == nil || kel == nil || kel.AID == "" {
		return nil
	}
	stored, err := s.DataStore.GetEvents(kel.AID)
	if err != nil || len(stored) == 0 {
		return nil
	}
	signedAt := map[int]bool{}
	for _, ev := range stored {
		signedAt[ev.SequenceNumber] = ev.CesrSignature != ""
	}
	out := make([]bool, len(kel.KEL))
	for i, ev := range kel.KEL {
		out[i] = true
		if sn, err := witnessproto.SequenceNumber(ev); err == nil {
			if signed, stored := signedAt[sn]; stored {
				out[i] = signed
			}
		}
	}
	return out
}

func (s *CoreServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Data      string `json:"data"`
		Signature string `json:"signature"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.Data == "" || req.Signature == "" || req.PublicKey == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "data, signature, and public_key are required")
		return
	}

	result, err := s.KeriDriver.VerifySignature(req.Data, req.Signature, req.PublicKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Verification failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleCesrEncode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawSigB64 string `json:"raw_sig_b64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.RawSigB64 == "" {
		writeError(w, http.StatusBadRequest, "Missing required field", "raw_sig_b64 is required")
		return
	}

	result, err := s.KeriDriver.CesrEncode(req.RawSigB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CESR encoding failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleFormatCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Claims     map[string]interface{} `json:"claims"`
		SchemaSaid string                 `json:"schema_said"`
		IssuerAid  string                 `json:"issuer_aid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if len(req.Claims) == 0 || req.SchemaSaid == "" || req.IssuerAid == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "claims, schema_said, and issuer_aid are required")
		return
	}

	result, err := s.KeriDriver.FormatCredential(req.Claims, req.SchemaSaid, req.IssuerAid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Format credential failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleIssueCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Claims        map[string]interface{} `json:"claims"`
		SchemaSaid    string                 `json:"schema_said"`
		HolderAid     string                 `json:"holder_aid"`
		CesrSignature string                 `json:"cesr_signature,omitempty"`
		// Edges: optional ACDC edge block for credential chaining.
		// Structure: {"<label>": {"n": "<parent-SAID>", "s": "<schema-SAID>"}}
		Edges map[string]interface{} `json:"edges,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if len(req.Claims) == 0 || req.SchemaSaid == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "claims and schema_said are required")
		return
	}
	// A placeholder identifier proves nothing about what a credential claims.
	// Credentials already issued under one are still honoured; no new one is issued.
	if current := schemas.Legacy(req.SchemaSaid); current != nil {
		writeError(w, http.StatusBadRequest, "Retired schema identifier",
			fmt.Sprintf("%s is a placeholder, not the digest of a schema. Issue %q under %s.", req.SchemaSaid, current.Name, current.SAID))
		return
	}

	// A claims block the schema would refuse in a strict verifier is not issued.
	// A schema this core does not carry is the caller's to get right.
	if built := schemas.Get(req.SchemaSaid); built != nil {
		if err := built.CheckClaims(req.Claims); err != nil {
			writeError(w, http.StatusBadRequest, "Claims do not match the schema", err.Error())
			return
		}
	}

	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusBadRequest, "No identity found", "Create an identity before issuing credentials")
		return
	}

	// Use our per-contact relationship (pairwise) AID as the issuer for this issuance, not root.
	// Lookup contact by the presented holder AID (their side of the relationship).
	issuerAID := identity.AID
	var contact *store.ContactRecord
	if req.HolderAid != "" {
		if c, cerr := s.DataStore.GetContact(req.HolderAid); cerr == nil && c != nil && c.RelationshipAID != "" {
			contact, issuerAID = c, c.RelationshipAID
		}
	}

	// Chain-of-trust: if the holder is a known dependent with an active guardianship
	// credential, auto-build a proper ACDC edges block referencing that credential.
	// The caller may also supply edges explicitly; explicit edges take precedence.
	if req.Edges == nil && req.HolderAid != "" {
		if gr, err2 := s.DataStore.GetGuardianshipByDependentAID(req.HolderAid); err2 == nil && gr != nil && gr.CredentialSAID != "" {
			req.Edges = map[string]interface{}{
				"guardianship": map[string]interface{}{
					"n": gr.CredentialSAID,
					"s": schemas.Guardianship.SAID,
				},
			}
			log.Printf("[identity-agent-core] CREDENTIAL: Auto-built guardianship edges block (SAID %s) for dependent %s", gr.CredentialSAID, req.HolderAid)
		}
	}

	var result *drivers.DriverIssueCredentialResponse
	if contact != nil {
		// Signed and kept here, whatever signature the caller sent: only this
		// Identity Agent holds the key of our identifier with a contact.
		result, req.CesrSignature, err = s.issueAsWeAreKnownTo(*contact, req.Claims, req.SchemaSaid, req.Edges)
	} else {
		result, err = s.issueAndKeep(issuerAID, req.Claims, req.SchemaSaid, req.HolderAid, req.Edges, req.CesrSignature)
	}
	if refuseWhileARecoveryIsPutBack(w, err) {
		return
	}
	if errors.Is(err, errKeyElsewhere) {
		writeKeyNotHeldHere(w)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Credential issuance failed", err.Error())
		return
	}

	record := s.issuedCredentialRecord(result.AcdcSaid, issuerAID, req.HolderAid, req.SchemaSaid,
		result.AcdcJsonB64, result.IxnSaid, req.CesrSignature)
	_ = s.keepIssuedCredential(record) // logged there; the credential is issued all the same

	log.Printf("[identity-agent-core] CREDENTIAL: Issued %s for holder %s (IXN sn=%d)", result.AcdcSaid, req.HolderAid, result.SequenceNumber)

	jsonreply.Write(w, http.StatusCreated, map[string]interface{}{
		"acdc_said":         result.AcdcSaid,
		"acdc_json_b64":     result.AcdcJsonB64,
		"ixn_raw_bytes_b64": result.IxnRawBytesB64,
		"ixn_said":          result.IxnSaid,
		"sequence_number":   result.SequenceNumber,
		"status":            "issued",
	})
}

func (s *CoreServer) handleGetCredentials(w http.ResponseWriter, r *http.Request) {
	role := r.URL.Query().Get("role")     // "holder" | "issuer" | ""
	status := r.URL.Query().Get("status") // "valid" | "expired" | ""

	creds, err := s.DataStore.GetCredentialsFiltered(role, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read credentials", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"credentials": creds,
		"count":       len(creds),
	})
}

func (s *CoreServer) handleGetCredential(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	cred, err := s.DataStore.GetCredential(said)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read credential", err.Error())
		return
	}
	if cred == nil {
		writeError(w, http.StatusNotFound, "Credential not found", said)
		return
	}
	jsonreply.Write(w, http.StatusOK, cred)
}

// detectCredentialFormat implements server-side format auto-detection so the
// caller cannot lie about "format". Mirrors the client heuristic but is authoritative here.
func detectCredentialFormat(acdcJSON, rawJSON string) string {
	for _, j := range []string{acdcJSON, rawJSON} {
		if j == "" {
			continue
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(j), &m) == nil {
			if v, ok := m["v"].(string); ok && strings.HasPrefix(v, "ACDC") {
				return "acdc"
			}
			if _, ok := m["@context"]; ok {
				return "w3c_vc"
			}
		}
	}
	return "acdc"
}

func (s *CoreServer) handleReceiveCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AcdcJson string `json:"acdc_json"`
		RawJson  string `json:"raw_json"`
		Format   string `json:"format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	req.AcdcJson = strings.TrimSpace(req.AcdcJson)
	// Server-side format detection (do not trust caller-supplied format).
	req.Format = detectCredentialFormat(req.AcdcJson, req.RawJson)

	// Determine SAID: for ACDC parse from JSON, for others use raw_json hash placeholder
	said := ""
	sourceJson := req.AcdcJson
	if req.Format != "acdc" && req.RawJson != "" {
		sourceJson = req.AcdcJson // ACDC wrapper (caller must provide)
	}

	// Extract SAID from ACDC JSON "d" field
	var acdcMap map[string]interface{}
	if err := json.Unmarshal([]byte(sourceJson), &acdcMap); err == nil {
		if d, ok := acdcMap["d"].(string); ok && d != "" {
			said = d
		}
	}
	if said == "" {
		writeError(w, http.StatusBadRequest, "Cannot extract SAID from credential", "Ensure the ACDC JSON contains a 'd' field")
		return
	}

	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusBadRequest, "No identity found", "Create an identity before receiving credentials")
		return
	}

	issuerAID := ""
	if v, ok := acdcMap["i"].(string); ok {
		issuerAID = v
	}
	// Use pairwise subject if present in the ACDC (A1: credentials issued to P-AID not Root)
	holderAID := identity.AID
	if subj, ok := acdcMap["a"].(string); ok && subj != "" {
		holderAID = subj
	} else if h, ok := acdcMap["holder"].(string); ok && h != "" {
		holderAID = h
	}

	record := store.CredentialRecord{
		SAID:      said,
		HolderAID: holderAID,
		IssuerAID: issuerAID,
		AcdcJson:  req.AcdcJson,
		RawJson:   req.RawJson,
		Format:    req.Format,
		IssuedAt:  time.Now().UTC().Format(time.RFC3339),
		Status:    store.CredentialReceived,
	}
	written, err := s.DataStore.ReceiveCredential(record)
	if err != nil {
		writeCredentialRefused(w, "Failed to save credential", err)
		return
	}
	if written {
		s.notifyBackupEvent(backup.EventCredential)
	}
	// One held already keeps the status it had.
	held, err := s.DataStore.GetCredential(said)
	if err == nil && held == nil {
		err = store.ErrCredentialNotHeld
	}
	if err != nil {
		writeCredentialRefused(w, "Failed to read credential", err)
		return
	}

	log.Printf("[identity-agent-core] CREDENTIAL: Received %s (format=%s) for holder %s", said, req.Format, identity.AID)
	jsonreply.Write(w, http.StatusCreated, map[string]interface{}{"said": said, "status": held.Status})
}

// writeCredentialRefused answers a request about a credential the store
// refused, or could not carry out.
func writeCredentialRefused(w http.ResponseWriter, title string, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrNotItsIdentifier):
		code = http.StatusBadRequest
	case errors.Is(err, store.ErrCredentialNotHeld):
		code = http.StatusNotFound
	case errors.Is(err, store.ErrAnotherCredentialHeld), errors.Is(err, store.ErrCredentialNotWaiting),
		errors.Is(err, store.ErrCredentialRecordStays), errors.Is(err, store.ErrCredentialNotIssuedHere),
		errors.Is(err, store.ErrNotInItsIssuersLog), errors.Is(err, store.ErrIssuersLogNotRead):
		code = http.StatusConflict
	}
	log.Printf("[credential] %s: %v", title, err)
	writeError(w, code, title, whyACredentialIsRefused(err))
}

// whyACredentialIsRefused is a refusal of the store in words for the person who
// asked: what holds, and what they can do. An error that is no refusal is given
// as it is.
func whyACredentialIsRefused(err error) string {
	for _, refusal := range []struct {
		is  error
		say string
	}{
		{store.ErrWithdrawnRecordStays, "This credential is withdrawn. Its record can't be deleted, because it is what says so."},
		{store.ErrCredentialRecordStays, "You issued this credential, so it can't be deleted. Withdraw it instead."},
		{store.ErrCredentialNotIssuedHere, "Somebody else issued this credential. You can delete it, not withdraw it."},
		{store.ErrCredentialNotWaiting, "This credential isn't waiting for you to accept it, so nothing was changed."},
		{store.ErrIssuersLogNotRead, "Whether this credential was withdrawn can't be read here, so nothing was changed."},
		{store.ErrNotInItsIssuersLog, "This credential names you as its issuer, and your key log doesn't show that you issued it, so it wasn't taken in."},
		{store.ErrAnotherCredentialHeld, "Another credential is kept under this identifier, so this one wasn't taken in."},
		{store.ErrNotItsIdentifier, "This credential's contents don't match its identifier, so it wasn't taken in. Ask whoever issued it to send it again."},
		{store.ErrCredentialNotHeld, "There is no such credential here."},
	} {
		if errors.Is(err, refusal.is) {
			return refusal.say
		}
	}
	return err.Error()
}

// handleDeleteCredential removes the record of a credential that came from
// somebody else. One issued here is withdrawn instead
// (POST /credentials/{said}/revoke), and its record is kept.
func (s *CoreServer) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	if err := s.DataStore.DeleteCredential(said); err != nil {
		writeCredentialRefused(w, "Failed to delete credential", err)
		return
	}
	log.Printf("[identity-agent-core] CREDENTIAL: Deleted %s", said)
	w.WriteHeader(http.StatusNoContent)
}

// handleAcceptCredential moves a pending_inbound credential to accepted
// (status=received). One accepted already is answered the same.
func (s *CoreServer) handleAcceptCredential(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	if err := s.DataStore.AcceptCredential(said); err != nil {
		writeCredentialRefused(w, "Failed to accept credential", err)
		return
	}
	s.EventHub.Broadcast(AgentEvent{
		Type:    "credential_accepted",
		Payload: map[string]interface{}{"said": said},
	})
	log.Printf("[identity-agent-core] CREDENTIAL: Accepted %s", said)
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"said": said, "status": store.CredentialReceived})
}

// handleRejectCredential deletes a pending_inbound credential.
func (s *CoreServer) handleRejectCredential(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	if err := s.DataStore.RejectCredential(said); err != nil {
		writeCredentialRefused(w, "Failed to reject credential", err)
		return
	}
	log.Printf("[identity-agent-core] CREDENTIAL: Rejected and deleted %s", said)
	w.WriteHeader(http.StatusNoContent)
}

// deliverCredentialToContact pushes an issued credential directly to a known contact's agent.
// Called as a goroutine — failures are logged but do not affect the issue response.
// deliverCredentialToContact hands a credential to its holder.
//
// Now inside an envelope. It used to POST plain JSON to the holder's REST
// endpoint, naming the issuer in the body — an endpoint that is owner-only, so a
// remote issuer was refused before the handler ran, by a caller that logged the
// status without reading it. Every cross-agent delivery had been failing
// silently, and the fix is not to open that endpoint but to send the thing the
// way anything between two agents should be sent.
func (s *CoreServer) deliverCredentialToContact(contact *store.ContactRecord, cred store.CredentialRecord) {
	if contact == nil || contact.AID == "" {
		return
	}
	from := cred.IssuerAID
	if from == "" {
		if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
			from = identity.AID
		}
	}
	if err := s.SendCredential(from, contact.AID, cred); err != nil {
		log.Printf("[credential] %s was not delivered to %s: %v", cred.SAID, contact.AID, err)
		return
	}
	log.Printf("[credential] delivered %s to %s", cred.SAID, contact.AID)
}
func (s *CoreServer) handleListBuiltinSchemas(w http.ResponseWriter, r *http.Request) {
	list := schemas.List()
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"schemas": list,
		"count":   len(list),
	})
}

func (s *CoreServer) handleGetBuiltinSchema(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	schema := schemas.Get(said)
	if schema == nil {
		writeError(w, http.StatusNotFound, "Schema not found", said)
		return
	}
	jsonreply.Write(w, http.StatusOK, schema)
}

func (s *CoreServer) handleGetCredentialSchemas(w http.ResponseWriter, r *http.Request) {
	stored, err := s.DataStore.GetCredentialSchemas()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read credential schemas", err.Error())
		return
	}
	// Only an entry that digests to the identifier it is stored under is listed;
	// one cached before that was checked is ignored, and fetched again on demand.
	schemas := stored[:0:0]
	for _, c := range stored {
		if got, verr := keri.VerifySchema([]byte(c.SchemaJson)); verr == nil && got == c.SAID {
			schemas = append(schemas, c)
		}
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"schemas": schemas,
		"count":   len(schemas),
	})
}

func (s *CoreServer) handleFetchCredentialSchema(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SAID string `json:"said"`
		URL  string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.SAID == "" && req.URL == "" {
		writeError(w, http.StatusBadRequest, "Either said or url is required", "")
		return
	}

	// Check cache first. A cached document is served only if it still digests
	// to the identifier it is cached under; one stored before that was checked
	// is fetched again.
	if req.SAID != "" {
		if cached, _ := s.DataStore.GetCredentialSchema(req.SAID); cached != nil {
			if got, verr := keri.VerifySchema([]byte(cached.SchemaJson)); verr == nil && got == req.SAID {
				jsonreply.Write(w, http.StatusOK, cached)
				return
			}
		}
	}

	// Fetch from URL or GLEIF ACDC schema registry
	fetchURL := req.URL
	if fetchURL == "" {
		fetchURL = "https://schema.gleif.org/acdc/" + req.SAID
	}

	resp, err := s.chosenAddressClient(10*time.Second, fetchURL).Get(fetchURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Failed to fetch schema", err.Error())
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, "Schema fetch returned non-200", fmt.Sprintf("status %d from %s", resp.StatusCode, fetchURL))
		return
	}

	schemaBytes, err := boundedread.All(resp.Body, boundedread.Document)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Failed to read schema response", err.Error())
		return
	}

	// A schema is trusted only for the identifier it digests to. Without this a
	// server could answer a request for one schema with a widened one that
	// accepts a forgery, and the credential would still name the original.
	said, verr := keri.VerifySchema(schemaBytes)
	if verr != nil {
		writeError(w, http.StatusBadGateway, "Fetched schema does not match its own identifier", verr.Error())
		return
	}
	if req.SAID != "" && said != req.SAID {
		writeError(w, http.StatusBadGateway, "Fetched schema is not the one asked for",
			fmt.Sprintf("asked for %s, the document digests to %s", req.SAID, said))
		return
	}

	record := store.CredentialSchemaRecord{
		SAID:       said,
		SchemaJson: string(schemaBytes),
		FetchedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.DataStore.SaveCredentialSchema(record); err != nil {
		log.Printf("[identity-agent-core] SCHEMA: Failed to cache schema %s: %v", said, err)
	}

	jsonreply.Write(w, http.StatusOK, record)
}

func (s *CoreServer) handlePresentCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AcdcSaid      string `json:"acdc_said"`
		HolderAid     string `json:"holder_aid"`
		IssuerAid     string `json:"issuer_aid,omitempty"`
		SchemaSaid    string `json:"schema_said,omitempty"`
		CesrSignature string `json:"cesr_signature,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.AcdcSaid == "" || req.HolderAid == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "acdc_said and holder_aid are required")
		return
	}

	// Use our relationship (pairwise) AID for this presentation context, not root or arbitrary caller value.
	holderToUse := req.HolderAid
	if req.HolderAid != "" {
		if c, cerr := s.DataStore.GetContact(req.HolderAid); cerr == nil && c != nil && c.RelationshipAID != "" {
			holderToUse = c.RelationshipAID
		}
	}

	result, err := s.KeriDriver.PresentCredential(req.AcdcSaid, holderToUse, req.IssuerAid, req.SchemaSaid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Credential presentation failed", err.Error())
		return
	}

	record := store.PresentationRecord{
		SAID:                result.PresentationSaid,
		CredentialSAID:      req.AcdcSaid,
		HolderAID:           holderToUse,
		IssuerAID:           req.IssuerAid,
		PresentationJsonB64: result.PresentationJsonB64,
		CesrSignature:       req.CesrSignature,
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
		Status:              "created",
	}
	if err := s.DataStore.SavePresentation(record); err != nil {
		log.Printf("[identity-agent-core] PRESENTATION: Failed to persist %s: %v", result.PresentationSaid, err)
	}

	log.Printf("[identity-agent-core] PRESENTATION: Created %s for credential %s", result.PresentationSaid, req.AcdcSaid)

	jsonreply.Write(w, http.StatusCreated, map[string]interface{}{
		"presentation_said":     result.PresentationSaid,
		"presentation_json_b64": result.PresentationJsonB64,
		// pres_said_b64: base64 of pres_said.encode(); Dart signs these bytes with holder key
		"pres_said_b64": result.PresSaidB64,
		"status":        "created",
	})
}

func (s *CoreServer) handleGetPresentations(w http.ResponseWriter, r *http.Request) {
	pres, err := s.DataStore.GetPresentations()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read presentations", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"presentations": pres,
		"count":         len(pres),
	})
}

func (s *CoreServer) handleVerifyCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AcdcJson           string   `json:"acdc_json"`
		HolderAid          string   `json:"holder_aid"`
		PresentationSaid   string   `json:"presentation_said"`
		CesrSignature      string   `json:"cesr_signature"`
		HolderPublicKey    string   `json:"holder_public_key"`
		TrustedSchemaSaids []string `json:"trusted_schema_saids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.AcdcJson == "" {
		writeError(w, http.StatusBadRequest, "Missing acdc_json", "")
		return
	}

	// The credential is read once, as the engine reads it; the issuer and the
	// registry both come from that. A body the server cannot read is refused.
	cred, err := readCredentialHere(req.AcdcJson)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The credential cannot be read", err.Error())
		return
	}
	var issuerKelEvents []map[string]interface{}
	if cred.Issuer != "" {
		issuerKelEvents = s.issuerLogForVerification(cred.Issuer)
	}
	// The watcher looks at the issuer's log first, so what is verified below is
	// judged against the latest key state, and a log that forks is refused
	// before anything is.
	if issuerKelEvents != nil && cred.Issuer != "" {
		var wRes *watcher.VerifyKelResult
		issuerKelEvents, wRes = s.watchedLog(r.Context(), cred.Issuer, issuerKelEvents, watcher.SourceCredential, "", nil)
		if wRes != nil && wRes.Stopped() {
			if wRes.Duplicity() {
				writeError(w, http.StatusConflict, "Issuer KEL duplicity detected", wRes.Reason)
			} else {
				writeError(w, http.StatusConflict, "Issuer KEL could not be checked", wRes.Reason)
			}
			return
		}
	}

	issuance := s.issuanceLogForVerification(cred, issuerKelEvents)
	issuerKelEvents = issuance.issuerKel

	// Revocation is read from the registry's transaction log where this agent
	// holds the registry state itself (see verifyCredentialHere).
	driverReq := &drivers.DriverVerifyCredentialRequest{
		AcdcJson:           req.AcdcJson,
		IssuerKelEvents:    issuerKelEvents,
		HolderAid:          req.HolderAid,
		PresentationSaid:   req.PresentationSaid,
		CesrSignature:      req.CesrSignature,
		HolderPublicKey:    req.HolderPublicKey,
		TrustedSchemaSaids: req.TrustedSchemaSaids,
	}

	result, err := s.verifyCredentialHere(driverReq, cred, issuance)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Credential verification failed", err.Error())
		return
	}

	reply := struct {
		verifyReply
		IssuerStatus string `json:"issuer_status"`
	}{result, issuerVerdict(result.DriverVerifyCredentialResponse, issuerKelEvents != nil)}

	jsonreply.Write(w, http.StatusOK, reply)
}

// handleVerifyCredentialChain accepts a SAID or ACDC JSON, verifies the credential,
// then walks the 'e' (edges) block to recursively verify each parent credential in the chain.
// Returns {valid, chain: [{...}], warnings, errors} where each chain step includes
// the credential SAID, schema, checks map, and overall step validity.
func (s *CoreServer) handleVerifyCredentialChain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// AcdcSaid: look up a credential by SAID from the local store.
		AcdcSaid string `json:"acdc_said"`
		// AcdcJsonB64: raw base64-encoded ACDC JSON for external credentials not in local store.
		AcdcJsonB64 string `json:"acdc_json_b64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.AcdcSaid == "" && req.AcdcJsonB64 == "" {
		writeError(w, http.StatusBadRequest, "acdc_said or acdc_json_b64 required", "")
		return
	}

	// Resolve ACDC JSON: from local store (by SAID) or from request body directly.
	acdcJsonB64 := req.AcdcJsonB64
	if acdcJsonB64 == "" {
		cred, err := s.DataStore.GetCredential(req.AcdcSaid)
		if err != nil || cred == nil {
			writeError(w, http.StatusNotFound, "Credential not found", req.AcdcSaid)
			return
		}
		acdcJsonB64 = cred.AcdcJson
	}

	type ChainStep struct {
		Said       string                 `json:"said"`
		SchemaSaid string                 `json:"schema_said"`
		IssuerAid  string                 `json:"issuer_aid"`
		Checks     map[string]interface{} `json:"checks"`
		Errors     []string               `json:"errors"`
		Valid      bool                   `json:"valid"`
		EdgeLabel  string                 `json:"edge_label,omitempty"` // label used in parent's edges block
		// IssuerStatus is "checked", or "not checked: why" when the issuer's
		// key log is not held; such a step is never valid.
		IssuerStatus string `json:"issuer_status,omitempty"`
		// RevocationStatus and RevocationReason are as credential/verify reports them.
		RevocationStatus string `json:"revocation_status,omitempty"`
		RevocationReason string `json:"revocation_reason,omitempty"`
	}

	var chain []ChainStep
	var allErrors []string
	warnings := []string{}

	// verifyOne: call the driver to verify a single ACDC, add a ChainStep, return the parsed credential.
	verifyOne := func(jsonB64, edgeLabel string) (*keri.Credential, bool) {
		step := ChainStep{EdgeLabel: edgeLabel, Errors: []string{}}
		cred, err := readCredentialHere(jsonB64)
		if err != nil {
			// A body the server cannot read is refused, not verified on a guess.
			step.Errors = append(step.Errors, err.Error())
			allErrors = append(allErrors, err.Error())
			chain = append(chain, step)
			return nil, false
		}

		var issuerKelEvents []map[string]interface{}
		issuerAid := cred.Issuer
		if issuerAid != "" {
			issuerKelEvents = s.issuerLogForVerification(issuerAid)
			if issuerKelEvents == nil {
				warnings = append(warnings, "No KEL found for issuer "+issuerAid+"; issuer checks skipped")
			}
		}

		issuance := s.issuanceLogForVerification(cred, issuerKelEvents)
		issuerKelEvents = issuance.issuerKel
		driverReq := &drivers.DriverVerifyCredentialRequest{
			AcdcJson:        jsonB64,
			IssuerKelEvents: issuerKelEvents,
		}
		result, err := s.verifyCredentialHere(driverReq, cred, issuance)

		step.IssuerAid = issuerAid
		step.Said = cred.SAID
		step.SchemaSaid = cred.SchemaSAID
		if err != nil {
			step.Valid = false
			step.Errors = append(step.Errors, err.Error())
			allErrors = append(allErrors, err.Error())
		} else {
			if issuerAid != "" {
				step.IssuerStatus = issuerVerdict(result.DriverVerifyCredentialResponse, issuerKelEvents != nil)
			}
			step.Valid = result.Verified
			step.Checks = result.Checks
			step.Errors = result.Errors
			step.RevocationStatus = result.RevocationStatus
			step.RevocationReason = result.RevocationReason
			if !result.Verified {
				allErrors = append(allErrors, result.Errors...)
			}
		}
		chain = append(chain, step)
		return cred, step.Valid
	}

	// Verify the top-level credential.
	top, _ := verifyOne(acdcJsonB64, "")

	// Walk the 'e' edges block to verify parent credentials.
	if top != nil && len(top.Edges) > 0 {
		var edgesRaw interface{}
		if json.Unmarshal(top.Edges, &edgesRaw) == nil {
			if edgesMap, ok := edgesRaw.(map[string]interface{}); ok {
				for label, edgeRaw := range edgesMap {
					if label == "d" {
						continue // skip the edges block SAID itself
					}
					edgeEntry, ok := edgeRaw.(map[string]interface{})
					if !ok {
						continue
					}
					parentSAID, _ := edgeEntry["n"].(string)
					if parentSAID == "" {
						continue
					}
					// Look up parent credential from local store.
					parentCred, err := s.DataStore.GetCredential(parentSAID)
					if err != nil || parentCred == nil || parentCred.AcdcJson == "" {
						warnings = append(warnings, "Parent credential "+parentSAID+" (edge '"+label+"') not found in local store; cannot verify chain")
						// Add a placeholder step.
						chain = append(chain, ChainStep{
							Said:      parentSAID,
							EdgeLabel: label,
							Valid:     false,
							Errors:    []string{"Parent credential not in local store"},
						})
						allErrors = append(allErrors, "Chain broken: parent credential "+parentSAID+" not found")
						continue
					}
					verifyOne(parentCred.AcdcJson, label)
				}
			}
		}
	}

	// Overall validity: all steps must be valid.
	valid := len(allErrors) == 0
	for _, step := range chain {
		if !step.Valid {
			valid = false
			break
		}
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"valid":    valid,
		"chain":    chain,
		"warnings": warnings,
		"errors":   allErrors,
	})
}

// handleSubmitReceipt keeps a witness receipt for an event in a key log this
// Identity Agent keeps (logOfEvent), and reports how far that event is now
// witnessed.
//
// Owner only: a witness hands its receipt back in its answer to this Identity Agent's
// own request, so nobody else has a receipt to deliver here. Nothing the
// caller says about keys, trusted witnesses or thresholds is used. The
// verifying key is the witness identifier itself, which is non-transferable,
// and who was designated and how many receipts are needed are read from the
// key log of the identity the event belongs to.
func (s *CoreServer) handleSubmitReceipt(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EventSAID     string `json:"event_said"`
		WitnessAID    string `json:"witness_aid"`
		CesrSignature string `json:"cesr_signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.EventSAID == "" || req.WitnessAID == "" || req.CesrSignature == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "event_said, witness_aid, cesr_signature are required")
		return
	}
	in, ok := s.logOfEvent(req.EventSAID)
	if !ok {
		writeError(w, http.StatusNotFound, "Not an event of a key log kept here",
			"a receipt is kept here only for an event in a key log this Identity Agent keeps")
		return
	}
	// The event bytes the receipt is of, from the log it belongs to, and the
	// witness list in force at that event, which the receipt's index is a place
	// in. When the log cannot be read as far as that event the list is not known,
	// and a receipt is not kept against a list nobody could read.
	rawEvent, designated, ok := eventAndWitnessesIn(in, req.EventSAID)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "The receipt cannot be checked",
			"the witness list in force at this event cannot be read from its key log")
		return
	}
	if !drivers.Designates(designated, req.WitnessAID) {
		// The same rule the witness service keeps a receipt by (Service.receive).
		writeError(w, http.StatusUnprocessableEntity, "The receipt is not from a designated witness",
			"the key log does not designate this witness at this event")
		return
	}
	if err := drivers.VerifyEventReceipt(req.WitnessAID, rawEvent, req.EventSAID, req.CesrSignature, designated); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "The receipt does not verify", err.Error())
		return
	}
	if err := s.DataStore.SaveWitnessReceipt(store.WitnessReceiptRecord{
		EventSAID:     req.EventSAID,
		WitnessAID:    req.WitnessAID,
		CesrSignature: req.CesrSignature,
		Event:         rawEvent,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to store receipt", err.Error())
		return
	}
	s.recountReceipts(req.EventSAID)
	held, _ := s.DataStore.GetWitnessReceipts(req.EventSAID)
	in.Receipts = map[string][]drivers.WitnessReceipt{}
	for _, h := range held {
		in.Receipts[req.EventSAID] = append(in.Receipts[req.EventSAID],
			drivers.WitnessReceipt{WitnessAID: h.WitnessAID, CesrSignature: h.CesrSignature})
	}
	resp := drivers.DriverSubmitReceiptResponse{Accepted: true, Errors: []string{}}
	if row, found := drivers.WitnessingOf(in, req.EventSAID); found {
		resp.ReceiptCount = row.Verified
		resp.ThresholdMet = row.Met
	}
	jsonreply.Write(w, http.StatusOK, resp)
}

// eventAndWitnessesIn is the bytes of the event with eventSAID and the witness
// list in force at it, read from the key log it is in by the one rule for both
// (drivers.WitnessingOf). False when the log does not hold the event or cannot
// be read as far as it.
func eventAndWitnessesIn(in drivers.ValidateKELInput, eventSAID string) ([]byte, []string, bool) {
	row, found := drivers.WitnessingOf(in, eventSAID)
	if !found || !row.Known {
		return nil, nil, false
	}
	for _, raw := range in.RawEvents {
		if ev, err := keri.ParseEvent(raw); err == nil && ev.SAID == eventSAID {
			// An event that designates nobody has an empty list, not no list:
			// nil means the list is not known and its index is not checked.
			designated := row.Designated
			if designated == nil {
				designated = []string{}
			}
			return raw, designated, true
		}
	}
	return nil, nil, false
}

// recountReceipts brings the finalization of an event, if it has one, in line
// with the receipts kept for it, for a receipt kept by a route that does not
// pass through the witness service. The event is counted against the witness
// list in force at its own place in its log, which is not the list as it stands
// now once the log has rotated past it.
func (s *CoreServer) recountReceipts(eventSAID string) {
	if s.WitnessService != nil {
		s.WitnessService.RecountReceipts(eventSAID)
	}
}

// logOfEvent is the stored key log of the identity eventSAID belongs to, as
// published, wherever this Identity Agent keeps one: its own, its record
// identity's, or another it holds. An event is judged against the log it is
// in, since that log alone says who its witnesses are and how many it needs.
//
// An identity's log claims the event only where one of its stored rows holds
// published bytes that parse to an event with that identifier and with that
// identity's own prefix. A row whose recorded JSON merely names the
// identifier, or whose bytes say it is another identity's, claims nothing.
// An event no log claims, or that two claim, is not found. Nor is one of our
// own identifier with a contact (isOursWithAContact).
//
// It fails closed, for that identity alone: if any of its stored events lacks
// the bytes it was published as, its log cannot be walked, so none of its
// events can be judged. Other identities' logs are unaffected.
//
// The log is judged as stored, not validated again here: the routes that
// write key log rows are the owner's alone, and validating a log is the key
// log check's job.
func (s *CoreServer) logOfEvent(eventSAID string) (drivers.ValidateKELInput, bool) {
	candidates, err := s.DataStore.AIDsOfEvent(eventSAID)
	if err != nil {
		return drivers.ValidateKELInput{}, false
	}
	var claimant string
	var claimed [][]byte
	for _, aid := range candidates {
		if s.isOursWithAContact(aid) {
			continue
		}
		events, err := s.DataStore.GetEvents(aid)
		if err != nil {
			return drivers.ValidateKELInput{}, false
		}
		// Each stored event is decoded once, here, and the bytes are what the
		// claim is judged on and what is returned.
		raws, err := rawEventsOf(events)
		if err != nil {
			if !slices.ContainsFunc(events, func(ev store.EventRecord) bool { return claimsEvent(ev, aid, eventSAID) }) {
				continue // an unreadable log that does not hold the event is nobody's
			}
			return drivers.ValidateKELInput{}, false
		}
		if !slices.ContainsFunc(raws, func(raw []byte) bool { return claimsRaw(raw, aid, eventSAID) }) {
			continue
		}
		if claimant != "" {
			return drivers.ValidateKELInput{}, false // claimed by two
		}
		claimant, claimed = aid, raws
	}
	if claimant == "" {
		return drivers.ValidateKELInput{}, false
	}
	return drivers.ValidateKELInput{AID: claimant, RawEvents: claimed}, true
}

// claimsEvent reports whether a stored row of aid's log holds the event said:
// its published bytes parse to an event with that identifier and that prefix.
func claimsEvent(ev store.EventRecord, aid, said string) bool {
	raw, err := drivers.DecodeRawBytes(ev.RawBytesB64)
	return err == nil && claimsRaw(raw, aid, said)
}

// claimsRaw is claimsEvent for bytes already decoded.
func claimsRaw(raw []byte, aid, said string) bool {
	if len(raw) == 0 {
		return false
	}
	parsed, err := keri.ParseEvent(raw)
	return err == nil && parsed.SAID == said && parsed.Identifier == aid
}

func (s *CoreServer) handleGetKERL(w http.ResponseWriter, r *http.Request) {
	eventSAID := r.URL.Query().Get("event_said")
	if eventSAID == "" {
		writeError(w, http.StatusBadRequest, "Missing event_said query parameter", "")
		return
	}
	threshold := 0
	if t := r.URL.Query().Get("threshold"); t != "" {
		fmt.Sscanf(t, "%d", &threshold)
	}

	// Load receipts from the durable store (always available, independent of the KERI engine).
	receipts, err := s.DataStore.GetWitnessReceipts(eventSAID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read witness receipts", err.Error())
		return
	}

	counted, thresholdMet := s.receiptsAgainstItsLog(eventSAID, receipts, threshold)

	type receiptEntry struct {
		WitnessAID    string `json:"witness_aid"`
		CesrSignature string `json:"cesr_signature"`
		ReceivedAt    string `json:"received_at"`
	}
	entries := make([]receiptEntry, 0, len(receipts))
	for _, r := range receipts {
		entries = append(entries, receiptEntry{
			WitnessAID:    r.WitnessAID,
			CesrSignature: r.CesrSignature,
			ReceivedAt:    r.ReceivedAt,
		})
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"event_said":    eventSAID,
		"receipts":      entries,
		"receipt_count": counted,
		"threshold_met": thresholdMet,
	})
}

func (s *CoreServer) handleResolveOobi(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.URL == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "url is required")
		return
	}

	result, err := s.KeriDriver.ResolveOobi(req.URL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "OOBI resolution failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleGenerateMultisigEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AIDs        []string `json:"aids"`
		Threshold   int      `json:"threshold"`
		CurrentKeys []string `json:"current_keys"`
		NextKeys    []string `json:"next_keys"`
		EventType   string   `json:"event_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if len(req.AIDs) == 0 || len(req.CurrentKeys) == 0 {
		writeError(w, http.StatusBadRequest, "Missing required fields", "aids and current_keys are required")
		return
	}

	if req.EventType == "" {
		req.EventType = "inception"
	}

	// This builds inceptions. Anything else is refused here rather than passed
	// down, so the answer is a 400 that says where rotation lives instead of a
	// 500 from the driver.
	//
	// It matters because of what the driver used to do with the other cases: it
	// returned a digest of {type, aids, threshold, keys} under the field names
	// "said" and "pre", in the same response shape as a real inception. A caller
	// could not tell an event from an object we made up. Rotation was never
	// missing — RotateToMultisig builds a genuine rot event and the ownership
	// ceremony uses it — so this was a second path under the name that reads
	// like the primary API.
	if req.EventType != "inception" {
		writeError(w, http.StatusBadRequest, "This builds inception events only",
			"a rotation is built by the ownership ceremony, which carries the current key "+
				"set and the next-key digests a rotation must have; asking for one here "+
				"used to return a digest of an invented object that no verifier would accept")
		return
	}

	// An inception with no next keys produces an identity that can never
	// rotate. For an owned identity that is a dead end rather than a
	// limitation: a compromised signer could never be replaced, and
	// transferring ownership is itself a rotation. Refused rather than quietly
	// produced, because the consequence only becomes visible on the day
	// somebody needs to rotate and finds they cannot.
	if len(req.NextKeys) == 0 {
		writeError(w, http.StatusBadRequest, "next_keys required for a multisig inception",
			"without them this identity could never rotate its keys or change hands")
		return
	}

	result, err := s.KeriDriver.GenerateMultisigEvent(req.AIDs, req.Threshold, req.CurrentKeys, req.NextKeys, req.EventType)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Multisig event generation failed", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, result)
}

// ownAddress is where this agent knows itself to be reached: through the relay
// it came by, or the endpoint it has been given. Never what the request says it
// was addressed to, which anybody can write; "" when this agent knows no
// address of its own.
func (es *CoreServer) ownAddress(r *http.Request) string {
	if url, ok := es.relayedAddress(r); ok {
		return url
	}
	if es.EndpointService != nil {
		return es.EndpointService.CurrentURL()
	}
	return ""
}

func (es *CoreServer) getPublicURL(r *http.Request) string {
	// An agent that has not wired its endpoint service yet still has to be able
	// to answer. This is reached before onboarding on a freshly installed
	// machine — the one asking is the screen offering the computer for pairing
	// — and dereferencing a service that does not exist yet turns "I do not
	// know my address" into a crash.
	// A request that came through a relay is answered with the address it
	// came to, which for a private address is a path at the relay.
	if url, ok := es.relayedAddress(r); ok {
		return url
	}
	if es.EndpointService != nil {
		if url := es.EndpointService.CurrentURL(); url != "" {
			return url
		}
	}

	scheme := "https"
	if r.TLS == nil {
		if fwdProto := r.Header.Get("X-Forwarded-Proto"); fwdProto != "" {
			scheme = fwdProto
		}
	}

	host := r.Host
	if fwdHost := r.Header.Get("X-Forwarded-Host"); fwdHost != "" {
		host = fwdHost
	}

	return fmt.Sprintf("%s://%s", scheme, host)
}

func (s *CoreServer) handleGetEndpoint(w http.ResponseWriter, r *http.Request) {
	state := s.EndpointService.State()
	jsonreply.Write(w, http.StatusOK, state)
}

// handleGetActions returns the list of available agent actions/endpoints.
// The Flutter Endpoints screen fetches this to display a live, searchable list.
func (s *CoreServer) handleGetActions(w http.ResponseWriter, r *http.Request) {
	type ActionEndpoint struct {
		Name        string   `json:"name"`
		Endpoint    string   `json:"endpoint"`
		Method      string   `json:"method"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	}
	actions := []ActionEndpoint{
		{Name: "Add Contact", Endpoint: "/api/contacts/resolve", Method: "POST",
			Description: "Resolve an OOBI URL and add the identity as a trusted contact.",
			Tags:        []string{"contacts", "identity"}},
		{Name: "Get Contacts", Endpoint: "/api/contacts", Method: "GET",
			Description: "List all verified contacts in your network.",
			Tags:        []string{"contacts"}},
		{Name: "Accept Contact", Endpoint: "/api/contacts/{aid}/accept", Method: "POST",
			Description: "Accept an incoming contact request.",
			Tags:        []string{"contacts"}},
		{Name: "Get OOBI", Endpoint: "/api/oobi", Method: "GET",
			Description: "Generate your OOBI URL for sharing with contacts.",
			Tags:        []string{"identity", "sharing"}},
		{Name: "Get Identity", Endpoint: "/api/identity", Method: "GET",
			Description: "Get the current identity AID and status.",
			Tags:        []string{"identity"}},
		{Name: "Key Rotation", Endpoint: "/api/rotation", Method: "POST",
			Description: "Rotate signing keys. Your AID remains unchanged.",
			Tags:        []string{"identity", "security"}},
		{Name: "Get Key Event Log", Endpoint: "/api/kel", Method: "GET",
			Description: "Retrieve the Key Event Log for an AID.",
			Tags:        []string{"identity", "keri"}},
		{Name: "Sign Data", Endpoint: "/api/sign", Method: "POST",
			Description: "Cryptographically sign arbitrary data with your current keys.",
			Tags:        []string{"crypto", "signing"}},
		{Name: "Verify Signature", Endpoint: "/api/verify", Method: "POST",
			Description: "Verify a signature against a known AID.",
			Tags:        []string{"crypto", "verification"}},
		{Name: "Issue Credential", Endpoint: "/api/credential/issue", Method: "POST",
			Description: "Issue a verifiable credential (ACDC) to a contact.",
			Tags:        []string{"credentials"}},
		{Name: "Get Credentials", Endpoint: "/api/credentials", Method: "GET",
			Description: "List all credentials held by this agent.",
			Tags:        []string{"credentials"}},
		{Name: "Get Health", Endpoint: "/api/health", Method: "GET",
			Description: "Check agent health and status.",
			Tags:        []string{"system"}},
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"actions": actions})
}

// ── Share Actions ─────────────────────────────────────────────────────────────

func (s *CoreServer) handleGetShareActions(w http.ResponseWriter, r *http.Request) {
	actions, err := s.DataStore.GetShareActions()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read share actions", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"actions": actions, "count": len(actions)})
}

func (s *CoreServer) handleCreateShareAction(w http.ResponseWriter, r *http.Request) {
	var action store.ShareAction
	if err := json.NewDecoder(r.Body).Decode(&action); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if action.ID == "" {
		action.ID = fmt.Sprintf("sa-%s", strings.ReplaceAll(action.ActionKey, "_", "-"))
	}
	if err := s.DataStore.UpsertShareAction(action); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save share action", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusCreated, action)
}

func (s *CoreServer) handleUpdateShareAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var action store.ShareAction
	if err := json.NewDecoder(r.Body).Decode(&action); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	action.ID = id
	if err := s.DataStore.UpsertShareAction(action); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update share action", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, action)
}

func (s *CoreServer) handleDeleteShareAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.DataStore.DeleteShareAction(id); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete share action", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *CoreServer) handleOobiGenerate(w http.ResponseWriter, r *http.Request) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read identity", err.Error())
		return
	}
	if identity == nil {
		writeError(w, http.StatusNotFound, "No identity created", "Create an identity first using /api/inception")
		return
	}

	baseURL := s.getPublicURL(r)
	oobiURL := fmt.Sprintf("%s/public/oobi/%s", baseURL, identity.AID)
	// Embed action type in OOBI URL if requested (e.g. ?action=add_contact)
	if action := r.URL.Query().Get("action"); action != "" {
		oobiURL = fmt.Sprintf("%s?action=%s", oobiURL, action)
	}

	tunnelActive := false
	tunnelProvider := ""
	tunnelError := ""
	if s.TunnelManager != nil {
		status := s.TunnelManager.GetStatus()
		tunnelActive = status.Active
		tunnelProvider = string(status.Provider)
		tunnelError = status.Error
	}

	resp := map[string]interface{}{
		"oobi_url":        oobiURL,
		"aid":             identity.AID,
		"public_key":      identity.PublicKey,
		"base_url":        baseURL,
		"tunnel_active":   tunnelActive,
		"tunnel_provider": tunnelProvider,
		"tunnel_error":    tunnelError,
		"endpoint_url":    s.EndpointService.CurrentURL(),
		"endpoint_source": s.EndpointService.Source(),
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handleOobiServe(w http.ResponseWriter, r *http.Request) {
	requestedAID := chi.URLParam(r, "aid")
	if requestedAID == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read identity", err.Error())
		return
	}
	// A private address is made for one relationship and must not be tied to
	// the identity behind it, so there the root identity is not known: the
	// answer is the one any unknown identifier gets (ADR-048 §6).
	if identity != nil && identity.AID == requestedAID && s.reachedAtPrivateAddress(r) {
		writeError(w, http.StatusNotFound, "AID not found", fmt.Sprintf("No identity found for AID: %s", requestedAID))
		return
	}
	if identity == nil || identity.AID != requestedAID {
		// check asset store for a matching pairwise AID (G-049: serve asset AIDs for login verify)
		if s.assetHandler != nil {
			assets, err := s.assetHandler.Store.ListAssets()
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Asset store unreadable", err.Error())
				return
			}
			for _, a := range assets {
				if a.PairwiseAID == requestedAID {
					// serve a minimal OOBI response for the asset AID
					kelResp, err := s.KeriDriver.GetKel(a.DisplayName)
					if err != nil {
						// The KERI driver's state is in-memory: after a restart the
						// asset's KEL is gone. Asset keys are HD-derived, so the same
						// inception (same AID) regenerates deterministically — revive
						// it and retry, keeping asset OOBIs (and the scanner's
						// delegation verification) valid across restarts.
						if rerr := s.reviveAssetIdentity(a); rerr == nil {
							kelResp, err = s.KeriDriver.GetKel(a.DisplayName)
						} else {
							log.Printf("[identity-agent-core] asset identity revive failed for %s: %v", a.DisplayName, rerr)
						}
					}
					if err != nil {
						writeError(w, http.StatusInternalServerError, "KEL unavailable", err.Error())
						return
					}
					// The log is found by name. Before it is signed with this
					// asset's key and published as this asset's, it must be this
					// asset's: a log held under the same name by another identity
					// would otherwise go out signed as this one.
					if kelResp.AID != a.PairwiseAID {
						writeError(w, http.StatusInternalServerError, "KEL unavailable",
							fmt.Sprintf("the log held under %q is %s's, not this asset's", a.DisplayName, kelResp.AID))
						return
					}
					publicURL := s.getPublicURL(r)
					oobiURL := oobiLink(r, publicURL, a.PairwiseAID)
					rawEvents, signatures := asset.PublishedLog(s.DataDir, a, kelResp.RawEventsB64)
					jsonreply.Write(w, http.StatusOK, map[string]interface{}{
						"aid":             a.PairwiseAID,
						"oobi":            oobiURL,
						"kel":             kelResp.KEL,
						"raw_events_b64":  rawEvents,
						"cesr_signatures": signatures,
						"type":            "asset",
						"asset_id":        a.ID,
						"display_name":    a.DisplayName,
						"delegator_aid":   a.DelegatorAID,
						// Which realm this agent runs in, so a resolver keeps a
						// development peer and a production peer apart.
						"realm": buildmode.Mode(),
					})
					return
				}
			}
		}
		// Minted pairwise AID (e.g. an add-contact Ask signer): serve its OOBI from the
		// registered KEL so a peer can resolve + add it.
		kel, ok, err := s.publishedPairwiseKEL(requestedAID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to read KEL", err.Error())
			return
		}
		if ok {
			publicURL := s.getPublicURL(r)
			doc := map[string]interface{}{
				"aid":  requestedAID,
				"oobi": oobiLink(r, publicURL, requestedAID),
				"kel":  kel,
				"type": "pairwise",
				// Which realm this agent runs in, so a resolver keeps a
				// development peer and a production peer apart.
				"realm": buildmode.Mode(),
			}
			// The bytes each event was signed over and the signatures, so a
			// peer can prove this log derives this identifier and was
			// authorised by its key. Without them the log can be read and not
			// verified, and anything that checks a signature by it refuses.
			if raws, sigs, ok := s.fullySignedLogOf(requestedAID); ok {
				doc["raw_events_b64"] = raws
				doc["cesr_signatures"] = sigs
			}
			jsonreply.Write(w, http.StatusOK, doc)
			return
		}
		// A machine replacing an organisation's serves the log it follows,
		// so each owner's device reads it where the organisation is served
		// from, and checks it with the witnesses the log names.
		if kel, ok := s.theLogBeingReplaced(requestedAID); ok {
			jsonreply.Write(w, http.StatusOK, map[string]interface{}{"aid": requestedAID, "kel": kel,
				"type": "being_replaced", "realm": buildmode.Mode()})
			return
		}
		writeError(w, http.StatusNotFound, "AID not found", fmt.Sprintf("No identity found for AID: %s", requestedAID))
		return
	}

	events, err := s.DataStore.GetEvents(requestedAID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read KEL", err.Error())
		return
	}

	// An OOBI is a discovery record: it exists so a counterparty can find and
	// cryptographically verify this AID. It is served UNAUTHENTICATED to anyone
	// who knows the AID, and the whole router is reachable while a tunnel is up —
	// so nothing personal may ride along by default.
	//
	// Previously this attached the full jCard (name, family/given name, org,
	// title, EMAIL, TELEPHONE, note, UID) and the profile photo to every
	// response, disclosing all of it to any unauthenticated caller with no
	// consent surface anywhere in the path. Personal data is now opt-in per
	// consented relationship and is not served here.
	//
	// The alias stays a truncated AID rather than the profile's real name for
	// the same reason: it is a display convenience, not a place to leak identity.
	alias := identity.AID[:12] + "..."

	// Browser landing page: when a browser (not the Identity Agent app) opens an OOBI link,
	// return a human-readable HTML page with download instructions and the OOBI URL.
	// Never through a relay: an address there carries the protocol, not
	// pages, and a browser that loads one is shown the relay's own page.
	acceptHeader := r.Header.Get("Accept")
	if strings.Contains(acceptHeader, "text/html") && !arrivedByRelay(r) {
		action := r.URL.Query().Get("action")
		actionLabel := "connect with you on Identity Agent"
		if action == "add_contact" {
			actionLabel = "add you as a contact on Identity Agent"
		}
		publicURL := s.getPublicURL(r)
		rawOobiURL := oobiLink(r, publicURL, identity.AID)
		if action != "" {
			rawOobiURL = fmt.Sprintf("%s?action=%s", rawOobiURL, url.QueryEscape(action))
		}
		htmlPage := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Connect with %s — Identity Agent</title>
  <style>
    body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0a0e1a;color:#e2e8f0;max-width:480px;margin:60px auto;padding:24px}
    h1{font-size:22px;font-weight:700;margin-bottom:8px}
    p{color:#94a3b8;line-height:1.6}
    .card{background:#1e2433;border:1px solid #2d3748;border-radius:12px;padding:20px;margin:24px 0}
    .oobi{font-family:monospace;font-size:11px;color:#67e8f9;word-break:break-all}
    .step{display:flex;gap:12px;margin:12px 0}
    .num{background:#3b82f6;color:white;border-radius:50%%;width:24px;height:24px;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;flex-shrink:0}
  </style>
</head>
<body>
  <h1>%s wants to %s</h1>
  <p>You need the Identity Agent app to accept this request.</p>
  <div class="card">
    <div class="step"><div class="num">1</div><div>Download and install Identity Agent</div></div>
    <div class="step"><div class="num">2</div><div>Open the app and create or import your identity</div></div>
    <div class="step"><div class="num">3</div><div>Scan or paste the link below to complete the request</div></div>
  </div>
  <p style="font-size:13px;margin-bottom:4px;">Your connection link (save this):</p>
  <div class="card"><span class="oobi">%s</span></div>
  <p style="font-size:12px;color:#64748b;">This link only works while the sender's Identity Agent is running.</p>
</body>
</html>`, alias, alias, actionLabel, html.EscapeString(rawOobiURL))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, htmlPage)
		return
	}

	// The receipts this identity has collected travel with its log.
	//
	// Without them a counterparty can check that the log is sound and cannot
	// check that anybody else ever saw it — and the second is what makes a
	// forged history detectable, since a forger can produce a perfectly signed
	// log of their own but not other people's receipts over it.
	// The bytes each event was published as, and the controller's signature
	// over them, travel with the log.
	//
	// Without them an introduction can be read and cannot be verified. The
	// parsed form in "kel" is not the event: a KERI event is ordered, its
	// version string comes first and declares the length, and putting it
	// through a map sorts the keys and moves that string to the end. Anyone
	// re-serialising it gets different bytes, so the identifier does not
	// re-derive and no signature over it checks out. A resolver handed only
	// that has to take the sender's word for who the log belongs to, which is
	// the one thing an introduction from a stranger must never require.
	//
	// Both were already being kept for exactly this purpose and simply were
	// not served, so every resolved introduction was structurally sound and
	// unauthenticated.
	rawEvents := make([]string, len(events))
	signatures := make([]string, len(events))
	for i, ev := range events {
		rawEvents[i] = ev.RawBytesB64
		// Every signature of an event several keys signed, as one entry.
		signatures[i] = drivers.OneEntryForAnEvent(ev.ControllerSignatures())
	}

	resp := map[string]interface{}{
		"aid":             identity.AID,
		"public_key":      identity.PublicKey,
		"alias":           alias,
		"kel":             events,
		"raw_events_b64":  rawEvents,
		"cesr_signatures": signatures,
		"receipts":        s.receiptsForEvents(events),
		// Whether this agent belongs to a person or an organization. Published
		// because a peer has to know before it can decide whether the two of us
		// may witness for each other — the two kinds are kept apart.
		"entity_type": s.ourEntityType(),
		// Which realm this agent runs in. A resolver refuses a cross-realm
		// contact, so a development agent and a production agent do not form a
		// relationship by accident; absent on agents built before the tag, which
		// a resolver reads as production.
		"realm":       buildmode.Mode(),
		"event_count": identity.EventCount,
		"created":     identity.Created,
	}
	// jcard and photo are deliberately NOT served here — see the note above.
	// A counterparty receives personal data through a consented exchange
	// (an introduction the user approved), never by fetching a public OOBI.
	if s.WatcherService != nil {
		// Empty where they cannot be read: the rest of the answer still holds.
		resp["watchers"], _ = s.WatcherService.WatcherHints()
	} else {
		resp["watchers"] = []string{}
	}
	if s.WitnessService != nil {
		for k, v := range s.WitnessService.OOBIExtensions() {
			resp[k] = v
		}
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

// broadcastWitnessEvent sends an event to this identity's witnesses.
//
// Takes the record rather than a JSON string, because a witness needs the bytes
// the event was published as and the controller's signature over them, and the
// record is where both live. Reconstructing them from the readable form is not
// possible: re-encoding sorts the fields, producing a different digest.
func (s *CoreServer) broadcastWitnessEvent(record store.EventRecord) {
	if s.WitnessService == nil {
		return
	}
	if record.RawBytesB64 == "" {
		// Written before canonical bytes were kept, or by a path that has not
		// been updated to keep them. Said out loud rather than passed silently:
		// the event simply will not be witnessed, and a silent skip is
		// indistinguishable from having no witnesses at all.
		log.Printf("[witness] not broadcasting %s sn=%d: the event was stored without the "+
			"bytes it was published as, so no witness could verify it",
			record.AID, record.SequenceNumber)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(record.RawBytesB64)
	if err != nil {
		log.Printf("[witness] not broadcasting %s sn=%d: stored bytes unreadable: %v",
			record.AID, record.SequenceNumber, err)
		return
	}
	s.triggerWitnessBroadcast(record.AID, raw, record.ControllerSignatures()...)
}

func (s *CoreServer) handlePublicCredentialServe(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	if said == "" {
		writeError(w, http.StatusBadRequest, "Missing SAID", "SAID parameter is required")
		return
	}

	cred, err := s.DataStore.GetCredential(said)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read credential", err.Error())
		return
	}
	if cred == nil {
		writeError(w, http.StatusNotFound, "Credential not found", fmt.Sprintf("No credential found for SAID: %s", said))
		return
	}

	acceptHeader := r.Header.Get("Accept")
	if strings.Contains(acceptHeader, "text/html") && !arrivedByRelay(r) {
		typeName := cred.CredentialType
		if typeName == "" {
			typeName = "Credential"
		}
		issuerDisplay := cred.IssuerName
		if issuerDisplay == "" {
			issuerDisplay = cred.IssuerAID
			if len(issuerDisplay) > 20 {
				issuerDisplay = issuerDisplay[:12] + "..."
			}
		}
		publicURL := s.getPublicURL(r)
		credURL := fmt.Sprintf("%s/public/credential/%s", publicURL, said)
		htmlPage := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — Identity Agent</title>
  <style>
    body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0a0e1a;color:#e2e8f0;max-width:480px;margin:60px auto;padding:24px}
    h1{font-size:22px;font-weight:700;margin-bottom:8px}
    p{color:#94a3b8;line-height:1.6}
    .card{background:#1e2433;border:1px solid #2d3748;border-radius:12px;padding:20px;margin:24px 0}
    .url{font-family:monospace;font-size:11px;color:#67e8f9;word-break:break-all}
    .step{display:flex;gap:12px;margin:12px 0}
    .num{background:#3b82f6;color:white;border-radius:50%%;width:24px;height:24px;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;flex-shrink:0}
  </style>
</head>
<body>
  <h1>%s has sent you a credential</h1>
  <p>You've been issued a <strong>%s</strong> credential. Open Identity Agent to accept it.</p>
  <div class="card">
    <div class="step"><div class="num">1</div><div>Download and install Identity Agent</div></div>
    <div class="step"><div class="num">2</div><div>Open the app and create or import your identity</div></div>
    <div class="step"><div class="num">3</div><div>Go to Credentials → Receive, then paste this link:</div></div>
    <div style="margin-top:12px"><div class="url">%s</div></div>
  </div>
  <p style="font-size:12px;color:#64748b;">This link only works while the issuer's Identity Agent is running.</p>
</body>
</html>`, typeName, issuerDisplay, typeName, credURL)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, htmlPage)
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"said":            cred.SAID,
		"acdc_json":       cred.AcdcJson,
		"format":          cred.Format,
		"credential_type": cred.CredentialType,
		"issuer_name":     cred.IssuerName,
		"issuer_aid":      cred.IssuerAID,
		"schema_said":     cred.SchemaSAID,
		"issued_at":       cred.IssuedAt,
	})
}

func (s *CoreServer) handleGetContacts(w http.ResponseWriter, r *http.Request) {
	contacts, err := s.DataStore.GetContacts()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read contacts", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"contacts": s.viewsOfContacts(contacts),
		"count":    len(contacts),
	})
}

func (s *CoreServer) handleGetContact(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	contact, err := s.DataStore.GetContact(aid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read contact", err.Error())
		return
	}
	if contact == nil {
		writeError(w, http.StatusNotFound, "Contact not found", fmt.Sprintf("No contact found for AID: %s", aid))
		return
	}

	jsonreply.Write(w, http.StatusOK, s.viewOfContact(*contact))
}

func (s *CoreServer) handleGetContactKEL(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "aid path parameter is required")
		return
	}

	kelRecord, err := s.DataStore.GetContactKEL(aid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read contact KEL", err.Error())
		return
	}
	if kelRecord == nil {
		writeError(w, http.StatusNotFound, "No KEL found", fmt.Sprintf("No validated KEL stored for AID: %s", aid))
		return
	}

	jsonreply.Write(w, http.StatusOK, kelRecord)
}

func (s *CoreServer) handleResolveOobiContact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OobiURL string `json:"oobi_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}
	if req.OobiURL == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "oobi_url is required")
		return
	}

	identity, _ := s.DataStore.GetIdentity()
	if identity != nil && strings.Contains(req.OobiURL, identity.AID) {
		writeError(w, http.StatusBadRequest, "Cannot add yourself", "The OOBI URL points to your own identity")
		return
	}

	log.Printf("[identity-agent-core] OOBI-RESOLVE: Resolving OOBI at %s", req.OobiURL)

	client := s.chosenAddressClient(15*time.Second, req.OobiURL)
	resp, err := client.Get(req.OobiURL)
	if err != nil {
		log.Printf("[identity-agent-core] OOBI-RESOLVE: Failed to reach %s: %v", req.OobiURL, err)
		writeError(w, http.StatusBadGateway, "Failed to resolve OOBI", fmt.Sprintf("Could not reach %s: %v", req.OobiURL, err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body := boundedread.Snippet(resp.Body)
		log.Printf("[identity-agent-core] OOBI-RESOLVE: Remote returned %d: %s", resp.StatusCode, string(body))
		writeError(w, http.StatusBadGateway, "OOBI resolution failed", fmt.Sprintf("Remote returned %d: %s", resp.StatusCode, string(body)))
		return
	}

	var oobiData struct {
		AID       string                   `json:"aid"`
		PublicKey string                   `json:"public_key"`
		Alias     string                   `json:"alias"`
		KEL       []map[string]interface{} `json:"kel"`
		// Receipts published alongside the log: who else attested to it.
		Receipts map[string][]map[string]interface{} `json:"receipts"`
		// What this contact can do for others: the backend it runs on decides
		// whether it can witness at all, and the witness key is what an event
		// would have to name to designate it.
		BackendType string       `json:"backend_type"`
		WitnessKey  string       `json:"witness_key"`
		EntityType  string       `json:"entity_type"`
		EventCount  int          `json:"event_count"`
		Created     string       `json:"created"`
		JCard       *store.JCard `json:"jcard,omitempty"`
		Photo       string       `json:"photo,omitempty"`
		Watchers    []string     `json:"watchers"`
		// "prod" or "dev", or absent on an agent built before the tag. A
		// cross-realm contact is refused below, the same as on the foundational
		// contact path, so this second resolve route cannot form a relationship
		// across the two realms either.
		Realm string `json:"realm,omitempty"`
	}
	if err := json.NewDecoder(boundedread.Reader(resp.Body, boundedread.OOBI)).Decode(&oobiData); err != nil {
		writeError(w, http.StatusBadGateway, "Invalid OOBI response", fmt.Sprintf("Could not parse response: %v", err))
		return
	}

	if oobiData.AID == "" {
		writeError(w, http.StatusBadGateway, "Invalid OOBI response", "Response did not contain an AID")
		return
	}

	// Before anything is recorded. A development agent and a production agent
	// run against disjoint infrastructure and must not form a relationship
	// across the two; the realm tag on the handshake makes an accidental
	// crossing fail here rather than silently.
	if peerRealmRefused(buildmode.Mode(), oobiData.Realm) {
		writeError(w, http.StatusConflict, "Different realm", crossRealmMessage(oobiData.AID, oobiData.Realm))
		return
	}

	kelCount := len(oobiData.KEL)
	log.Printf("[identity-agent-core] OOBI-RESOLVE: Success — AID=%s, alias=%s, KEL events=%d", oobiData.AID, oobiData.Alias, kelCount)

	// Check the key log this stranger just handed us.
	//
	// Preferring the canonical bytes is the whole of it. From the parsed events
	// alone, neither of the two questions that matter can be answered: whether
	// the inception actually derives the identifier being claimed, and whether
	// anything in the log was signed. What remains is that the fields refer to
	// each other consistently, which a forged log does too — because whoever
	// forged it wrote every one of those fields.
	// A standing watcher sees the log before it is checked or kept: a fork is
	// refused here, and a log a watcher shows to be stale is replaced by the
	// latest one.
	if kelCount > 0 {
		var wRes *watcher.VerifyKelResult
		oobiData.KEL, wRes = s.watchedLog(r.Context(), oobiData.AID, oobiData.KEL, watcher.SourceOOBI, req.OobiURL, oobiData.Watchers)
		if wRes != nil && wRes.Stopped() {
			writeStopped(w, oobiData.AID, wRes)
			return
		}
		kelCount = len(oobiData.KEL)
	}
	kelVerified := false
	witnessed := false
	currentPublicKey := oobiData.PublicKey
	var validationErrors []string
	if s.KeriDriver != nil && kelCount > 0 {
		var valResult *drivers.DriverValidateKELResponse
		var err error
		if in, ok := drivers.ValidateKELInputFromRecords(oobiData.AID, oobiData.KEL); ok {
			in.Receipts = drivers.WitnessReceiptsFromWire(oobiData.Receipts)
			valResult, err = s.KeriDriver.ValidateKELBytes(in)
		} else {
			// The log came without the bytes it was published as — an older
			// agent, or another implementation that does not send them. Only
			// the structure can be looked at, and the result says so rather
			// than reading as a verification that happened.
			log.Printf("[identity-agent-core] OOBI-RESOLVE: %s published no canonical bytes; "+
				"its log can be read but its signatures cannot be checked", oobiData.AID)
			valResult, err = s.KeriDriver.ValidateKEL(oobiData.AID, oobiData.KEL)
		}
		if err != nil {
			log.Printf("[identity-agent-core] OOBI-RESOLVE: KEL validation error for %s: %v", oobiData.AID, err)
			validationErrors = []string{err.Error()}
		} else {
			// Verified with no key is not verified (see EnsureKeriContact): the
			// fallback is the key the peer served.
			kelVerified = valResult.KelVerified && valResult.CurrentPublicKey != ""
			witnessed = valResult.Witnessed
			if valResult.CurrentPublicKey != "" {
				currentPublicKey = valResult.CurrentPublicKey
			}
			validationErrors = valResult.ValidationErrors
			log.Printf("[identity-agent-core] OOBI-RESOLVE: KEL validated=%v witnessed=%v events=%d for %s",
				kelVerified, witnessed, valResult.EventsValidated, oobiData.AID)
		}

		kelRecord := store.ContactKELRecord{
			AID:              oobiData.AID,
			KEL:              oobiData.KEL,
			KelVerified:      kelVerified,
			Witnessed:        witnessed,
			CurrentPublicKey: currentPublicKey,
			EventsValidated:  kelCount,
			ValidationErrors: validationErrors,
			ValidatedAt:      time.Now().UTC().Format(time.RFC3339),
		}
		if err := s.DataStore.SaveContactKEL(kelRecord); err != nil {
			log.Printf("[identity-agent-core] OOBI-RESOLVE: Failed to store contact KEL for %s: %v", oobiData.AID, err)
			// A log the store refuses is not an answer: nothing below may report
			// its key, so the caller is refused rather than told "resolved".
			if errors.Is(err, store.ErrLogDoesNotExtend) {
				writeError(w, http.StatusConflict, "Key history does not continue",
					"the key history at that address does not carry on from the one this agent already trusts for that identity")
				return
			}
		}
	}

	// Remember what this contact published about itself, where the address shows
	// it holds the contact's keys. None of it can be worked out later, and it
	// decides whether the contact can be asked to witness and what an event would
	// name to designate it.
	s.recordWhatAContactPublished(client, req.OobiURL, whatItPublished{AID: oobiData.AID,
		BackendType: oobiData.BackendType, WitnessKey: oobiData.WitnessKey, EntityType: oobiData.EntityType}, oobiData.KEL)

	result := map[string]interface{}{
		"resolved":          true,
		"aid":               oobiData.AID,
		"public_key":        currentPublicKey,
		"alias":             oobiData.Alias,
		"oobi_url":          req.OobiURL,
		"kel":               oobiData.KEL,
		"event_count":       kelCount,
		"created":           oobiData.Created,
		"kel_verified":      kelVerified,
		"validation_errors": validationErrors,
	}
	if oobiData.JCard != nil {
		result["jcard"] = oobiData.JCard
	}
	if photo := aPictureFromAnotherParty(oobiData.Photo, oobiData.AID); photo != "" {
		result["photo"] = photo
	}

	jsonreply.Write(w, http.StatusOK, result)
}

func (s *CoreServer) handleAddContact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OobiURL string `json:"oobi_url"`
		Alias   string `json:"alias"`
		Trusted bool   `json:"trusted"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.OobiURL == "" {
		writeError(w, http.StatusBadRequest, "Missing required fields", "oobi_url is required")
		return
	}

	identity, _ := s.DataStore.GetIdentity()
	if identity != nil && strings.Contains(req.OobiURL, identity.AID) {
		writeError(w, http.StatusBadRequest, "Cannot add yourself", "The OOBI URL points to your own identity")
		return
	}

	client := s.chosenAddressClient(15*time.Second, req.OobiURL)
	resp, err := client.Get(req.OobiURL)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Failed to resolve OOBI", fmt.Sprintf("Could not reach %s: %v", req.OobiURL, err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body := boundedread.Snippet(resp.Body)
		writeError(w, http.StatusBadGateway, "OOBI resolution failed", fmt.Sprintf("Remote returned %d: %s", resp.StatusCode, string(body)))
		return
	}

	var oobiData struct {
		AID       string                   `json:"aid"`
		PublicKey string                   `json:"public_key"`
		Alias     string                   `json:"alias"`
		KEL       []map[string]interface{} `json:"kel"`
		JCard     *store.JCard             `json:"jcard,omitempty"`
		Photo     string                   `json:"photo,omitempty"`
		// What this contact can do for others — see the other resolve path.
		BackendType string `json:"backend_type"`
		WitnessKey  string `json:"witness_key"`
		EntityType  string `json:"entity_type"`
		// "prod" or "dev", or absent on an agent built before the tag. Refused
		// below before anything is recorded, the same as the other resolve paths.
		Realm string `json:"realm,omitempty"`
		// Watchers the contact names for itself (advisory).
		Watchers []string `json:"watchers,omitempty"`
	}
	if err := json.NewDecoder(boundedread.Reader(resp.Body, boundedread.OOBI)).Decode(&oobiData); err != nil {
		writeError(w, http.StatusBadGateway, "Invalid OOBI response", fmt.Sprintf("Could not parse response: %v", err))
		return
	}

	if oobiData.AID == "" {
		writeError(w, http.StatusBadGateway, "Invalid OOBI response", "Response did not contain an AID")
		return
	}

	// Before anything is recorded and before we introduce ourselves back. A
	// development-realm Identity Agent and a production-realm one must not form a
	// relationship across the two; the realm tag on the handshake makes an
	// accidental crossing fail here rather than silently, the same gate the other
	// resolve paths apply.
	if peerRealmRefused(buildmode.Mode(), oobiData.Realm) {
		writeError(w, http.StatusConflict, "Different realm", crossRealmMessage(oobiData.AID, oobiData.Realm))
		return
	}

	// Check the key log, from the bytes it was published as where they came
	// with it. See the note on the other resolve path: the parsed events alone
	// cannot show that the inception derives this identifier, nor that anything
	// was signed, and a forged log satisfies everything that remains.
	// The same check the resolve path makes, and before the log is checked or
	// kept, because this is the path that keeps the contact: a log that forks must
	// not become a contact because the person went straight to adding it, and a
	// log a watcher shows to be stale is replaced by the latest one.
	if len(oobiData.KEL) > 0 {
		var wRes *watcher.VerifyKelResult
		oobiData.KEL, wRes = s.watchedLog(r.Context(), oobiData.AID, oobiData.KEL, watcher.SourceOOBI, req.OobiURL, oobiData.Watchers)
		if wRes != nil && wRes.Stopped() {
			writeStopped(w, oobiData.AID, wRes)
			return
		}
	}

	kelVerified := false
	currentPublicKey := oobiData.PublicKey
	if s.KeriDriver != nil && len(oobiData.KEL) > 0 {
		var valResult *drivers.DriverValidateKELResponse
		var err error
		if in, ok := drivers.ValidateKELInputFromRecords(oobiData.AID, oobiData.KEL); ok {
			valResult, err = s.KeriDriver.ValidateKELBytes(in)
		} else {
			valResult, err = s.KeriDriver.ValidateKEL(oobiData.AID, oobiData.KEL)
		}
		if err != nil {
			log.Printf("[identity-agent-core] CONTACT: KEL validation error for %s: %v", oobiData.AID, err)
		} else {
			kelVerified = valResult.KelVerified && valResult.CurrentPublicKey != ""
			if valResult.CurrentPublicKey != "" {
				currentPublicKey = valResult.CurrentPublicKey
			}
			kelRecord := store.ContactKELRecord{
				AID:              oobiData.AID,
				KEL:              oobiData.KEL,
				KelVerified:      kelVerified,
				CurrentPublicKey: currentPublicKey,
				EventsValidated:  len(oobiData.KEL),
				ValidationErrors: valResult.ValidationErrors,
				ValidatedAt:      time.Now().UTC().Format(time.RFC3339),
			}
			if err := s.DataStore.SaveContactKEL(kelRecord); err != nil {
				log.Printf("[identity-agent-core] CONTACT: Failed to store KEL for %s: %v", oobiData.AID, err)
				if errors.Is(err, store.ErrLogDoesNotExtend) {
					writeError(w, http.StatusConflict, "Key history does not continue",
						"the key history at that address does not carry on from the one this agent already trusts for that identity")
					return
				}
			}
		}
	}

	alias := req.Alias
	if alias == "" && oobiData.Alias != "" {
		alias = oobiData.Alias
	}
	if alias == "" {
		if len(oobiData.AID) >= 12 {
			alias = oobiData.AID[:12] + "..."
		} else {
			alias = oobiData.AID
		}
	}

	contactJCard := oobiData.JCard
	if contactJCard == nil {
		contactJCard = &store.JCard{
			FullName:  alias,
			XKeriAID:  oobiData.AID,
			XKeriOOBI: req.OobiURL,
			XKeriRole: "general",
		}
	}

	// "verified" is no longer asserted where nothing was checked. What a person
	// is shown comes from the identity level, and this field records only what
	// this agent actually established.
	contactStatus := "unchecked"
	switch {
	case kelVerified:
		contactStatus = "verified"
	case s.KeriDriver != nil && len(oobiData.KEL) > 0:
		contactStatus = "unverified"
	}
	// The owner naming this contact by address is the owner agreeing to it, as
	// accepting a request is: the gates that act only for an accepted contact
	// (a witness request, a first message, the link-verifier lookup) hold for
	// it. Only a checked key history is promoted. An address that served none
	// ("unchecked") gives an identifier and key that are only what that host
	// claims, and one that was offered and did not check out stays outside too.
	if contactStatus == "verified" {
		contactStatus = "accepted"
	}

	contactCategory := "general"
	if req.Trusted {
		contactCategory = "trusted"
	}

	contact := store.ContactRecord{
		AID:             oobiData.AID,
		Alias:           alias,
		PublicKey:       currentPublicKey,
		OobiURL:         req.OobiURL,
		Verified:        kelVerified,
		DiscoveredAt:    time.Now().UTC().Format(time.RFC3339),
		Status:          contactStatus,
		ContactSource:   "keri",
		ContactCategory: contactCategory,
		IsWitness:       false, // set via witness protocol (ADR-016)
		JCard:           contactJCard,
		Photo:           aPictureFromAnotherParty(oobiData.Photo, oobiData.AID),
	}

	// Our own identifier with this contact, made once (keepContactWithItsIdentifier).
	// A contact added again keeps the one it has.
	contact, _, err = s.keepContactWithItsIdentifier(contact)
	if err != nil {
		if refuseIfADrawIsRefused(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to save contact", err.Error())
		return
	}
	if contact.Verified {
		s.notifyBackupEvent(backup.EventContactVerified)
	}

	log.Printf("[identity-agent-core] CONTACT: Added %s (AID: %s) status=%s kel_verified=%v", alias, oobiData.AID, contactStatus, kelVerified)

	// What it can do for others: see the other resolve path. Asked once the
	// contact is saved, as that waits for its address.
	s.recordWhatAContactPublished(client, req.OobiURL, whatItPublished{AID: oobiData.AID,
		BackendType: oobiData.BackendType, WitnessKey: oobiData.WitnessKey, EntityType: oobiData.EntityType}, oobiData.KEL)

	publicURL := s.getPublicURL(r)
	s.inBackground(func(context.Context) {
		ourIdentity, err := s.DataStore.GetIdentity()
		if err != nil || ourIdentity == nil {
			log.Printf("[identity-agent-core] EXCHANGE: Cannot send introduction — no identity available")
			return
		}

		ourOOBI := fmt.Sprintf("%s/public/oobi/%s", publicURL, ourIdentity.AID)
		ourAlias := ourIdentity.AID[:12] + "..."
		ourProfile, _ := s.DataStore.GetProfile()
		// What we send about ourselves is the add_contact declaration, the same
		// list the consent screen shows — not the whole profile.
		fields, derr := declaredDisclosure(2)
		if derr != nil {
			log.Printf("[identity-agent-core] EXCHANGE: refusing to send introduction — %v", derr)
			return
		}
		jc, photo := buildDisclosure(fields, ourProfile, ourIdentity.AID, ourOOBI)
		if jc.FullName != "" {
			ourAlias = jc.FullName
		}

		// The introduction rides the envelope, and carries no claim about who
		// sent it. Who sent it is what the envelope establishes; a field saying
		// so would be a field somebody could fill in.
		payload := map[string]interface{}{
			"alias":    ourAlias,
			"oobi_url": ourOOBI,
			"jcard":    jc,
		}
		if photo != "" {
			payload["photo"] = photo
		}
		if err := s.introduceOurselvesTo(oobiData.AID, req.OobiURL, payload); err != nil {
			log.Printf("[identity-agent-core] INTRODUCTION: could not tell %s who we are: %v — "+
				"the contact is saved here, and they do not know about us yet",
				oobiData.AID, err)
			return
		}
	})

	jsonreply.Write(w, http.StatusCreated, s.viewOfContact(contact))
}

func (s *CoreServer) handleDeleteContact(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	contact, err := s.DataStore.GetContact(aid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read contact", err.Error())
		return
	}
	if contact == nil {
		writeError(w, http.StatusNotFound, "Contact not found", fmt.Sprintf("No contact found for AID: %s", aid))
		return
	}

	if err := s.forgetContact(*contact); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete contact", err.Error())
		return
	}

	log.Printf("[identity-agent-core] CONTACT: Removed %s (AID: %s)", contact.Alias, aid)

	w.WriteHeader(http.StatusNoContent)
}

func (s *CoreServer) handleAcceptContact(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	var acceptReq struct {
		ContactCategory string `json:"contact_category"` // transactional | general | trusted | professional
	}
	json.NewDecoder(r.Body).Decode(&acceptReq) // body is optional

	if acceptReq.ContactCategory == "" {
		acceptReq.ContactCategory = "general"
	}

	notWaiting := ""
	contact, err := s.changeContact(aid, func(contact *store.ContactRecord) error {
		if contact.Status != "pending_inbound" {
			notWaiting = fmt.Sprintf("Contact status is '%s', expected 'pending_inbound'", contact.Status)
			return errors.New(notWaiting)
		}
		contact.Status = "accepted"
		// Accepting is the owner confirming the address the stranger gave, so it
		// is no longer held back as one a stranger left behind.
		if contact.ContactSource == witness.ContactSourceInbound {
			contact.ContactSource = witness.ContactSourceInboundConfirmed
		}
		contact.ContactCategory = acceptReq.ContactCategory
		return nil
	})
	if notWaiting != "" {
		writeError(w, http.StatusBadRequest, "Invalid contact status", notWaiting)
		return
	}
	if err != nil {
		writeContactNotChanged(w, aid, err)
		return
	}

	// Register the peer from the history that was already verified.
	//
	// Approving a request that arrived carrying its own proof should not send
	// this agent back out to ask for the keys again: the owner is agreeing to
	// what was checked in front of them, and a second fetch could return
	// something else. Where no such history was kept — a contact added by
	// address rather than one that introduced itself — this does nothing and
	// the ordinary path still applies.
	if err := s.registerPeerFromVerifiedHistory(aid, contact.OobiURL); err != nil {
		log.Printf("[identity-agent-core] CONTACT-ACCEPT: could not establish %s as a peer from the "+
			"history it presented: %v", aid, err)
	}

	s.onContactAccepted(aid)
	log.Printf("[identity-agent-core] CONTACT: Accepted %s (AID: %s) — status=accepted, category=%s", contact.Alias, aid, contact.ContactCategory)

	s.inBackground(func(context.Context) {
		// They are already a peer by now: agreeing to them established one from
		// the key history they proved themselves with. So the answer goes back
		// the same way everything else does, and carries no claim about who
		// sent it — that is what the envelope establishes.
		if err := s.tellThemWeAccepted(aid, map[string]interface{}{"accepted": true}); err != nil {
			log.Printf("[identity-agent-core] CONTACT-ACCEPT: could not tell %s they were accepted: %v",
				aid, err)
		}
	})

	if s.WitnessService != nil && contact.ContactCategory == "trusted" {
		s.inBackground(func(ctx context.Context) {
			_ = s.WitnessService.SendWitnessRequest(ctx, aid)
		})
	}

	jsonreply.Write(w, http.StatusOK, map[string]string{"status": "accepted", "aid": aid})
}

// writeContactNotChanged answers a change that changeContact did not make.
func writeContactNotChanged(w http.ResponseWriter, aid string, err error) {
	if errors.Is(err, errNoSuchContact) {
		writeError(w, http.StatusNotFound, "Contact not found", fmt.Sprintf("No contact found for AID: %s", aid))
		return
	}
	writeError(w, http.StatusInternalServerError, "Failed to update contact", err.Error())
}

func (s *CoreServer) handleUpdateContact(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	var req struct {
		ContactCategory string `json:"contact_category"` // transactional | general | trusted | professional
		Alias           string `json:"alias"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request body", err.Error())
		return
	}

	if req.ContactCategory != "" {
		validCategories := map[string]bool{
			"transactional": true, "general": true, "trusted": true, "professional": true,
		}
		if !validCategories[req.ContactCategory] {
			writeError(w, http.StatusBadRequest, "Invalid contact_category", "contact_category must be one of: transactional, general, trusted, professional")
			return
		}
	}
	contact, err := s.changeContact(aid, func(contact *store.ContactRecord) error {
		if req.ContactCategory != "" {
			contact.ContactCategory = req.ContactCategory
		}
		if req.Alias != "" {
			contact.Alias = req.Alias
		}
		return nil
	})
	if err != nil {
		writeContactNotChanged(w, aid, err)
		return
	}

	log.Printf("[identity-agent-core] CONTACT: Updated %s (AID: %s) contact_category=%s", contact.Alias, aid, contact.ContactCategory)

	jsonreply.Write(w, http.StatusOK, s.viewOfContact(*contact))
}

func (s *CoreServer) countWitnesses() int {
	contacts, err := s.DataStore.GetContacts()
	if err != nil {
		return 0
	}
	n := 0
	for _, c := range contacts {
		if c.IsWitness {
			n++
		}
	}
	return n
}

func (s *CoreServer) handleRejectContact(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "AID parameter is required")
		return
	}

	contact, err := s.changeContact(aid, func(contact *store.ContactRecord) error {
		contact.Status = "rejected"
		return nil
	})
	if err != nil {
		writeContactNotChanged(w, aid, err)
		return
	}

	log.Printf("[identity-agent-core] CONTACT: Rejected %s (AID: %s)", contact.Alias, aid)

	jsonreply.Write(w, http.StatusOK, map[string]string{"status": "rejected", "aid": aid})
}

func (s *CoreServer) handleGetAlerts(w http.ResponseWriter, r *http.Request) {
	contacts, err := s.DataStore.GetContactsByStatus("pending_inbound")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read alerts", err.Error())
		return
	}
	if contacts == nil {
		contacts = []store.ContactRecord{}
	}

	pendingReqs, err := s.DataStore.GetPendingRequests()
	if err != nil {
		pendingReqs = []store.PendingRequest{}
	}

	pendingCreds, err := s.DataStore.GetCredentialsFiltered("", "pending_inbound")
	if err != nil {
		pendingCreds = []store.CredentialRecord{}
	}

	// Notifications are added as a NEW top-level key rather than folded into
	// any existing one. Every client decodes this response leniently and ignores
	// what it does not recognise, so an added key reaches updated clients and is
	// invisible to the rest. Renaming an existing key would be the dangerous
	// move: it degrades to an empty list silently rather than failing.
	//
	// "count" keeps its old meaning — the contacts count, not a total. No client
	// reads it (each computes its own sum), but one constructs AlertsResponse
	// with it as a required argument, so removing it breaks a build for nothing.
	notifications := s.unreadNotifications()

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"alerts":              s.viewsOfContacts(contacts),
		"count":               len(contacts),
		"pending_requests":    pendingReqs,
		"pending_count":       len(pendingReqs),
		"pending_credentials": pendingCreds,
		"pending_cred_count":  len(pendingCreds),
		"notifications":       notifications,
		"notification_count":  len(notifications),
	})
}

// envTunnelConfigured reports whether the environment explicitly selects a
// tunnel, so a deployment that configured one only through env vars keeps
// working after Tunnel stopped being the unconditional default. A bare
// TUNNEL_PROVIDER=none is not "configured" — it is the opposite.
func envTunnelConfigured() bool {
	if p := strings.ToLower(strings.TrimSpace(os.Getenv("TUNNEL_PROVIDER"))); p != "" && tunnel.ProviderType(p) != tunnel.ProviderNone {
		return true
	}
	return strings.TrimSpace(os.Getenv("NGROK_AUTHTOKEN")) != "" ||
		strings.TrimSpace(os.Getenv("CLOUDFLARE_TUNNEL_TOKEN")) != ""
}

func (s *CoreServer) loadTunnelConfig() tunnel.Config {
	var aid string
	if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
		aid = identity.AID
	}

	saved, err := s.DataStore.GetSettings()
	if err == nil && saved != nil && saved.TunnelProvider != "" {
		return tunnel.Config{
			Provider:              tunnel.ProviderType(saved.TunnelProvider),
			NgrokAuthToken:        saved.NgrokAuthToken,
			CloudflareTunnelToken: saved.CloudflareTunnelToken,
			AID:                   aid,
		}
	}

	// A tunnel is the ingress for Tunnel mode only. In Relay or Direct mode
	// nothing here opens a public tunnel — which retires the old defect where the
	// server published every agent on a public tunnel just because no provider
	// was configured. Whether a tunnel is wanted at all is decided by the one
	// ingress-mode resolver, plus a back-compat allowance for a deployment that
	// still selects a tunnel purely through the environment.
	mode := s.resolveIngressMode()
	if mode != IngressModeTunnel && !envTunnelConfigured() {
		return tunnel.Config{Provider: tunnel.ProviderNone, AID: aid}
	}

	cfg := tunnel.DefaultConfig()
	cfg.AID = aid

	return cfg
}

func (s *CoreServer) handleGetTunnelSettings(w http.ResponseWriter, r *http.Request) {
	cfg := s.TunnelManager.GetConfig()
	status := s.TunnelManager.GetStatus()

	resp := map[string]interface{}{
		"provider":             cfg.Provider,
		"status":               status,
		"has_ngrok_token":      cfg.NgrokAuthToken != "",
		"has_cloudflare_token": cfg.CloudflareTunnelToken != "",
		"cloudflared_available": func() bool {
			_, err := tunnel.LookupCloudflared()
			return err == nil
		}(),
	}

	jsonreply.Write(w, http.StatusOK, resp)
}

func (s *CoreServer) handlePutTunnelSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider              string `json:"provider"`
		NgrokAuthToken        string `json:"ngrok_auth_token,omitempty"`
		CloudflareTunnelToken string `json:"cloudflare_tunnel_token,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}

	provider := tunnel.ProviderType(req.Provider)
	switch provider {
	case tunnel.ProviderCloudflare, tunnel.ProviderNgrok, tunnel.ProviderNone:
	default:
		writeError(w, http.StatusBadRequest, "Invalid provider", fmt.Sprintf("Provider must be one of: cloudflare, ngrok, none. Got: %s", req.Provider))
		return
	}

	// SaveSettings replaces the single settings row, so preserve the reachability
	// fields this handler does not own (ingress mode + relay operator) rather than
	// blanking them every time a tunnel setting is changed.
	settings := store.SettingsData{
		TunnelProvider:        req.Provider,
		NgrokAuthToken:        req.NgrokAuthToken,
		CloudflareTunnelToken: req.CloudflareTunnelToken,
	}
	if existing, err := s.DataStore.GetSettings(); err == nil && existing != nil {
		settings.IngressMode = existing.IngressMode
		settings.RelayOperator = existing.RelayOperator
		settings.PublicRelayOperator = existing.PublicRelayOperator
		settings.PublicRelayName = existing.PublicRelayName
	}

	if err := s.DataStore.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save settings", err.Error())
		return
	}

	log.Printf("[identity-agent-core] Tunnel settings updated: provider=%s — restarting tunnel", req.Provider)

	if s.TunnelManager == nil {
		s.EndpointService.Refresh()
		jsonreply.Write(w, http.StatusOK, map[string]interface{}{
			"status":          "saved",
			"provider":        req.Provider,
			"tunnel":          map[string]interface{}{"active": false, "error": "tunnel manager not initialized"},
			"endpoint_url":    s.EndpointService.CurrentURL(),
			"endpoint_source": s.EndpointService.Source(),
		})
		return
	}

	cfg := s.loadTunnelConfig()
	if err := s.TunnelManager.Restart(s.AppCtx, cfg); err != nil {
		log.Printf("[identity-agent-core] Tunnel restart after settings change failed: %v", err)
		s.EndpointService.Refresh()
		jsonreply.Write(w, http.StatusOK, map[string]interface{}{
			"status":          "saved",
			"provider":        req.Provider,
			"tunnel":          map[string]interface{}{"active": false, "error": err.Error()},
			"endpoint_url":    s.EndpointService.CurrentURL(),
			"endpoint_source": s.EndpointService.Source(),
		})
		return
	}

	s.EndpointService.Refresh()
	status := s.TunnelManager.GetStatus()
	log.Printf("[identity-agent-core] Tunnel restarted after settings change: active=%v url=%s", status.Active, status.URL)

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"status":          "saved",
		"provider":        req.Provider,
		"tunnel":          status,
		"endpoint_url":    s.EndpointService.CurrentURL(),
		"endpoint_source": s.EndpointService.Source(),
	})
}

func (s *CoreServer) handleTunnelStatus(w http.ResponseWriter, r *http.Request) {
	status := s.TunnelManager.GetStatus()
	jsonreply.Write(w, http.StatusOK, status)
}

// handleGetReachabilitySettings reports how this agent becomes reachable from
// outside: the resolved default ingress mode, whether that came from an explicit
// choice or the per-product default, and the configured relay operator.
//
// resolved_mode is what the agent actually acts on; mode is the raw persisted
// choice ("" when none was made, meaning the default is in effect). A UI shows
// resolved_mode as the current state and mode to know whether the user has
// overridden the default.
func (s *CoreServer) handleGetReachabilitySettings(w http.ResponseWriter, r *http.Request) {
	var stored store.SettingsData
	if saved, err := s.DataStore.GetSettings(); err == nil && saved != nil {
		stored = *saved
	}

	resolved := s.resolveIngressMode()

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"mode":                  stored.IngressMode,
		"resolved_mode":         string(resolved),
		"default_mode":          string(s.defaultIngressMode()),
		"is_default":            !validIngressMode(stored.IngressMode),
		"entity_type":           s.ourEntityType(),
		"relay_operator":        s.relayBaseURL(),
		"stored_operator":       stored.RelayOperator,
		"public_relay_operator": s.relayOperator(publicRelay),
		"public_relay_name":     stored.PublicRelayName,
		"notice":                stored.ReachabilityNotice,
		// The one definition of a public name, so a screen can refuse a bad
		// name before asking, by the same rule the relay applies.
		"public_name_rule": map[string]interface{}{
			"pattern":    relayproto.NamePattern,
			"forbids":    relayproto.NameForbids,
			"min_length": relayproto.NameMinLen,
			"max_length": relayproto.NameMaxLen,
			"text":       relayproto.NameRule,
		},
	})
}

// handlePutReachabilitySettings sets the default ingress mode and/or the relay
// operator, leaving every other setting untouched.
//
// Both fields are optional: a request that names only a mode keeps the existing
// relay operator, and vice versa. An empty mode string clears the choice (back
// to the per-product default); a mode that is not one of the three is rejected.
func (s *CoreServer) handlePutReachabilitySettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode                *string `json:"mode"`
		RelayOperator       *string `json:"relay_operator"`
		PublicRelayOperator *string `json:"public_relay_operator"`
		PublicRelayName     *string `json:"public_relay_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}

	if req.Mode != nil {
		m := strings.TrimSpace(*req.Mode)
		if m != "" && !validIngressMode(m) {
			writeError(w, http.StatusBadRequest, "Invalid mode",
				fmt.Sprintf("mode must be one of: relay, public, tunnel, direct (or empty to use the default). Got: %s", *req.Mode))
			return
		}
	}

	// Refused before anything is saved, by the same rules the relay applies,
	// so a name or an address that can never work is never stored and retried.
	if req.PublicRelayName != nil {
		if n := strings.ToLower(strings.TrimSpace(*req.PublicRelayName)); n != "" && !relayproto.ValidName(n) {
			writeError(w, http.StatusBadRequest, "Invalid name", relayproto.NameRule)
			return
		}
	}
	for _, op := range []*string{req.RelayOperator, req.PublicRelayOperator} {
		if op != nil && strings.TrimSpace(*op) != "" {
			if err := relay.CheckBaseURL(*op); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid relay address", "A relay's address must start with https://.")
				return
			}
		}
	}

	previousMode := s.resolveIngressMode()
	previousName := s.publicRelayName()

	// Read-modify-write: SaveSettings replaces the single row, so start from what
	// is stored and change only the fields this request carries.
	var settings store.SettingsData
	if existing, err := s.DataStore.GetSettings(); err == nil && existing != nil {
		settings = *existing
	}
	if req.Mode != nil {
		settings.IngressMode = strings.ToLower(strings.TrimSpace(*req.Mode))
	}
	if req.RelayOperator != nil {
		settings.RelayOperator = strings.TrimRight(strings.TrimSpace(*req.RelayOperator), "/")
	}
	if req.PublicRelayOperator != nil {
		settings.PublicRelayOperator = strings.TrimRight(strings.TrimSpace(*req.PublicRelayOperator), "/")
	}
	if req.PublicRelayName != nil {
		settings.PublicRelayName = strings.ToLower(strings.TrimSpace(*req.PublicRelayName))
	}
	// The owner has now chosen, so whatever they were told has been seen.
	settings.ReachabilityNotice = ""

	if err := s.DataStore.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save settings", err.Error())
		return
	}

	log.Printf("[identity-agent-core] Reachability settings updated: mode=%q relay_operator=%q public_relay_operator=%q public_relay_name=%q",
		settings.IngressMode, settings.RelayOperator, settings.PublicRelayOperator, settings.PublicRelayName)

	// A public name given up in favour of another is released, not left held
	// at the relay with nothing behind it.
	if previousName != "" && settings.PublicRelayName != previousName {
		s.releasePublicNameHeld(r.Context(), previousName)
	}

	// Saving applies it: the relay is brought up again in the new mode, at the
	// new relay or with the new name, with no restart, and the answer says
	// what came of it.
	s.applyReachability(previousMode)
	status := s.relayStatusSettled(r.Context())
	if s.forgetRefusedName(status) {
		status = s.relayStatus()
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"status":         "saved",
		"mode":           settings.IngressMode,
		"resolved_mode":  string(s.resolveIngressMode()),
		"relay_operator": s.relayBaseURL(),
		"relay":          status,
	})
}

func (s *CoreServer) handleTunnelRestart(w http.ResponseWriter, r *http.Request) {
	cfg := s.loadTunnelConfig()
	log.Printf("[identity-agent-core] Restarting tunnel with provider: %s", cfg.Provider)

	if err := s.TunnelManager.Restart(s.AppCtx, cfg); err != nil {
		log.Printf("[identity-agent-core] Tunnel restart failed: %v", err)
		s.EndpointService.Refresh()
		writeError(w, http.StatusInternalServerError, "Tunnel restart failed", err.Error())
		return
	}

	s.EndpointService.Refresh()
	status := s.TunnelManager.GetStatus()
	log.Printf("[identity-agent-core] Tunnel restarted: active=%v url=%s endpoint=%s", status.Active, status.URL, s.EndpointService.CurrentURL())

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"provider":        status.Provider,
		"active":          status.Active,
		"url":             status.URL,
		"error":           status.Error,
		"endpoint_url":    s.EndpointService.CurrentURL(),
		"endpoint_source": s.EndpointService.Source(),
	})
}

func (s *CoreServer) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	profile, err := s.DataStore.GetProfile()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read profile", err.Error())
		return
	}
	if profile == nil {
		profile = &store.ProfileData{}
	}

	jsonreply.Write(w, http.StatusOK, profile)
}

func (s *CoreServer) handlePutProfile(w http.ResponseWriter, r *http.Request) {
	// A picture travels in this body: the bound is the picture's (signedBodyBounds).
	r.Body = http.MaxBytesReader(w, r.Body, maxPhotoBody)
	var profile store.ProfileData
	if err := json.NewDecoder(r.Body).Decode(&profile); err != nil {
		if refuseABodyTooLong(w, err) {
			return
		}
		writeError(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}

	// A picture is stored only as a small thumbnail (package avatar). One
	// that is not is refused in words, and nothing of this save is kept.
	stored := ""
	if held, err := s.DataStore.GetProfile(); err == nil && held != nil {
		stored = held.Photo
	}
	if err := normalizeProfileAvatar(&profile, stored); err != nil {
		refuseAPicture(w, err)
		return
	}
	if profile.Photo == "" {
		// Clearing the picture is allowed; being without one is not. The user
		// gets a fresh generated mark rather than an empty space.
		if generated, gerr := avatar.Generate(); gerr == nil {
			profile.Photo = generated
		}
	}

	if err := s.DataStore.SaveProfile(profile); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save profile", err.Error())
		return
	}
	s.notifyBackupEvent(backup.EventProfileChange)

	log.Printf("[identity-agent-core] Profile updated: fn=%q", profile.FullName)

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"status": "saved", "profile": profile})
}

func (s *CoreServer) handleDeletePendingRequest(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	if aid == "" {
		writeError(w, http.StatusBadRequest, "Missing AID", "")
		return
	}

	if err := s.DataStore.DeletePendingRequest(aid); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete pending request", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"deleted": true, "aid": aid})
}

// reloadIdentityIntoDriver seeds the in-process KERI engine's in-memory identity
// state from the persisted DB state. Called once on startup after the engine is
// ready. This makes IssueCredential and Interact work across server restarts
// without requiring a fresh inception event each session.
// prepareKeyLogs is what start-up does with the key logs: hand them back to
// the engine. It grants nothing. A machine paired before machines were given
// grants is re-granted by the owner, never automatically (ADR-044, amended
// 2026-10-22): nothing in the grants file tells such a machine apart from a row
// somebody added to it.
func (s *CoreServer) prepareKeyLogs() {
	s.reloadKeyLogs()
}

// reloadKeyLogs hands the engine every key log this Identity Agent writes to:
// its identity's, then the record identity's, which its identity approved,
// then those of the owner identities it minted to own machines.
func (s *CoreServer) reloadKeyLogs() {
	s.reloadIdentityIntoDriver()
	s.reloadRecordIdentity()
	s.reloadOwnerLogs()
}

// reloadIdentityIntoDriver hands the engine the identity's key log as stored,
// and returns why it could not where it could not: an engine left holding a
// log the store no longer has is not something a caller may go on from.
func (s *CoreServer) reloadIdentityIntoDriver() error {
	if s.KeriDriver == nil {
		return nil
	}
	s.engineSigns()
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		log.Printf("[identity-agent-core] KERI driver reload: no existing identity in DB")
		return errors.New("no identity is stored to reload")
	}

	events, err := s.DataStore.GetEvents(identity.AID)
	if err != nil {
		log.Printf("[identity-agent-core] KERI driver reload: failed to load KEL events: %v", err)
		return fmt.Errorf("the key log could not be read: %w", err)
	}

	warnAboutUnprovableEvents(identity.AID, events)

	result, err := s.reloadStoredLog(identity.AID, events, identity.PublicKey, identity.NextKeyDigest)
	if err != nil {
		log.Printf("[identity-agent-core] KERI driver reload failed (non-fatal — issuing will require fresh inception): %v", err)
		return fmt.Errorf("the engine could not reload the key log: %w", err)
	}
	log.Printf("[identity-agent-core] KERI driver: reloaded identity %s (sn=%d, %d KEL events)",
		result.AID, result.SequenceNumber, result.KelEvents)
	return nil
}

// reloadStoredLog hands the engine the key log the store keeps for aid. It is
// the one place that request is built, for the identity's own log, the record
// identity's and an owner identity's alike. publicKey and nextKeyDigest are
// what is kept beside the log, empty where nothing is: the engine then takes
// them from the log.
func (s *CoreServer) reloadStoredLog(aid string, events []store.EventRecord, publicKey, nextKeyDigest string) (*drivers.DriverReloadIdentityResponse, error) {
	req := reloadRequestOf(events)
	req.AID, req.PublicKey, req.NextKeyDigest = aid, publicKey, nextKeyDigest
	return s.KeriDriver.ReloadIdentity(req)
}

// reloadRequestOf is a stored key log in the form an engine reloads: each event
// parsed, with the bytes it was published as, its signatures and whether it
// was marked unsigned at upgrade beside it, and the tip. Bytes are carried so
// an engine can verify the history rather than only continue it; they are
// empty for events stored before the canonical bytes were kept.
func reloadRequestOf(events []store.EventRecord) *drivers.DriverReloadIdentityRequest {
	req := &drivers.DriverReloadIdentityRequest{
		KEL:               make([]map[string]interface{}, 0, len(events)),
		RawEventsB64:      make([]string, 0, len(events)),
		Signatures:        make([][]string, 0, len(events)),
		UnsignedAtUpgrade: make([]bool, 0, len(events)),
	}
	for _, ev := range events {
		var ked map[string]interface{}
		if err := json.Unmarshal([]byte(ev.EventJSON), &ked); err != nil {
			log.Printf("[identity-agent-core] KERI driver reload: failed to parse event %d of %s: %v", ev.SequenceNumber, ev.AID, err)
			continue
		}
		req.KEL = append(req.KEL, ked)
		req.RawEventsB64 = append(req.RawEventsB64, ev.RawBytesB64)
		req.Signatures = append(req.Signatures, ev.ControllerSignatures())
		req.UnsignedAtUpgrade = append(req.UnsignedAtUpgrade, ev.UnsignedAtUpgrade)
		if d, ok := ked["d"].(string); ok && d != "" {
			req.LastSAID = d
		}
		if ev.SequenceNumber > req.SequenceNumber {
			req.SequenceNumber = ev.SequenceNumber
		}
	}
	return req
}

// reviveAssetIdentity re-creates an asset's identity in the KERI driver after a
// restart. Asset keys are HD-derived (root seed + the asset's persisted signing
// index), so re-running the inception regenerates the identical event — and the
// identical AID — deterministically; the stored PairwiseAID is checked to prove
// it. Keeps asset OOBIs (KEL + delegation proof) servable across restarts.
//
// A delegated asset is REINSTATED, not founded again: its approval is already in
// the owner's log, and founding it anew appended a second approval to that log in
// memory only, so the owner's log served afterwards ran ahead of the stored one.
func (s *CoreServer) reviveAssetIdentity(a asset.Asset) error {
	if s.KeriDriver == nil {
		return fmt.Errorf("keri driver unavailable")
	}
	if !a.HasKey() {
		return fmt.Errorf("asset has no signing index")
	}
	if a.ApprovalPending {
		return fmt.Errorf("%q has not been approved by the device that holds the identity's key yet, so it is not revived", a.DisplayName)
	}
	pub, nextPub, err := asset.DeriveAssetKeypair(s.DataDir, a)
	if err != nil {
		return fmt.Errorf("derive asset keys: %w", err)
	}
	pubB64, nextB64 := iacrypto.VerkeyQB64(pub), iacrypto.VerkeyQB64(nextPub)
	if a.DelegationModel == "delegated" && a.DelegatorAID != "" {
		resp, derr := s.KeriDriver.ReinstateDelegatedIdentity(pubB64, nextB64, a.DisplayName, a.DelegatorAID,
			asset.FoundingSigner(s.DataDir, a))
		if derr != nil {
			return fmt.Errorf("delegated re-inception: %w", derr)
		}
		if resp.AID != a.PairwiseAID {
			return fmt.Errorf("revived AID %s != stored %s", resp.AID, a.PairwiseAID)
		}
		return nil
	}
	resp, ierr := s.KeriDriver.CreateInceptionNamed(pubB64, nextB64, a.DisplayName,
		asset.FoundingSigner(s.DataDir, a))
	if ierr != nil {
		return fmt.Errorf("re-inception: %w", ierr)
	}
	if resp.AID != a.PairwiseAID {
		return fmt.Errorf("revived AID %s != stored %s", resp.AID, a.PairwiseAID)
	}
	return nil
}

// handleReset clears identity, contacts, settings and the KEL. It is
// irreversible and there is no legitimate reason for a remote caller to invoke
// it, so it is restricted to the local owner — a loopback request with no
// forwarding headers. A tunnel or reverse proxy connects from loopback but
// carries forwarding headers, so it is correctly refused.
//
// Without this gate the endpoint was reachable by anyone who could reach the
// port. The server binds every interface and the tunnel providers forward the
// whole local port — so any Identity Agent exposed through a tunnel could be
// wiped by anyone who learned the URL.
func (s *CoreServer) handleReset(w http.ResponseWriter, r *http.Request) {
	if !s.isOwner(r) {
		writeError(w, http.StatusForbidden, "Forbidden",
			"reset is restricted to the local owner and cannot be invoked remotely")
		return
	}

	// The root seed (secureenclave) is not cleared here, and neither are the
	// two held phrases (the phrase in force and, during a move, the phrase moved
	// to), for the same reason: each may be the only copy of an identity whose
	// log is in the hands of its witnesses, and this route clears this agent's
	// records, not the means of recovering them. A different seed afterwards is
	// refused (handleSetRootSeed), and a different phrase is refused until the
	// one held is deliberately replaced or forgotten
	// (secureenclave.ErrADifferentPhraseIsHeld).
	if s.aPutBackIsUnfinished() {
		if err := s.resetsWithAPutBackLeft(); err != nil {
			var again *recovery.ErrAskTheResetAgain
			var cannot *recovery.ErrCannotAbandon
			switch {
			case errors.As(err, &again), errors.As(err, &cannot):
				jsonreply.Write(w, http.StatusConflict, ErrorResponse{
					Error: "Not reset", Details: err.Error(), Code: recovery.CodeAnotherRecoveryIsUnderWay})
			case !refuseWhileARecoveryIsPutBack(w, err):
				writeError(w, http.StatusInternalServerError, "Failed to reset", err.Error())
			}
			return
		}
	}
	if err := s.DataStore.ResetAll(); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to reset", err.Error())
		return
	}
	s.startWhatWasHeld()

	log.Println("[identity-agent-core] All data reset — identity, contacts, settings, KEL cleared")

	jsonreply.Write(w, http.StatusOK, map[string]interface{}{"reset": true})
}

func (s *CoreServer) newProbeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

// oobiBase extracts the scheme+host+port base URL from an OOBI URL, which is
// where an agent answers. OOBI URLs follow the /public/oobi/{aid} pattern.
func oobiBase(oobiURL string) string {
	if idx := strings.Index(oobiURL, "/public/oobi/"); idx != -1 {
		return oobiURL[:idx]
	}
	return oobiURL
}

// eventRecordsToKEDs converts store.EventRecord structs to raw KED dicts by parsing EventJSON.
func eventRecordsToKEDs(records []store.EventRecord) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(records))
	for _, rec := range records {
		var ked map[string]interface{}
		if err := json.Unmarshal([]byte(rec.EventJSON), &ked); err == nil {
			out = append(out, ked)
		}
	}
	return out
}

func writeError(w http.ResponseWriter, status int, errMsg string, details string) {
	resp := ErrorResponse{Error: errMsg, Details: details}
	// An answer that could not be given because no root seed is stored here
	// carries its code whichever route gave it. Nothing makes a seed for a
	// route that needs one, so every such route can answer this, and a front
	// end tells it from a fault by the code and not by the sentence.
	if strings.Contains(details, secureenclave.ErrNoRootSeed.Error()) ||
		strings.Contains(errMsg, secureenclave.ErrNoRootSeed.Error()) {
		resp.Code = noRootSeedCode
	}
	jsonreply.Write(w, status, resp)
}

// refusalCode names the refusal an error is, in the short snake_case words a
// front end keys on (backup.RefusalCode and recovery.RefusalCode), and is
// empty when it is not one of the refusals that carry a code. The sentences in
// a body can be reworded; the codes cannot.
//
// The backup package is asked first, so a refusal of its own is named by its
// own code even where one of the recovery package's is wrapped around it.
func refusalCode(err error) string {
	if code := backup.RefusalCode(err); code != "" {
		return code
	}
	return recovery.RefusalCode(err)
}

// writeRefused answers a refusal in the body writeError writes, with the
// refusal's code in it when it has one.
func writeRefused(w http.ResponseWriter, status int, errMsg string, err error) {
	jsonreply.Write(w, status, ErrorResponse{Error: errMsg, Details: err.Error(), Code: refusalCode(err)})
}

// handleGetTasks returns all background tasks tracked in the database.
// Tasks are always automated — created and resolved by the identity agent,
// never manually initiated by the user. They provide a status window into
// ongoing operations (witness requests, KEL sync, credential verification, etc.).
func (s *CoreServer) handleGetTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.DataStore.GetTasks()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to read tasks", err.Error())
		return
	}
	if tasks == nil {
		tasks = []store.TaskRecord{}
	}
	jsonreply.Write(w, http.StatusOK, map[string]interface{}{
		"tasks": tasks,
		"count": len(tasks),
	})
}

// receiptsForEvents gathers the witness receipts held for a set of events,
// keyed by the event they cover.
//
// Published with an identity's log so a counterparty can see who else attested
// to it. Nothing here is secret: a receipt is a public statement by a witness
// that is already named in the log it is attached to.
func (s *CoreServer) receiptsForEvents(events []store.EventRecord) map[string][]store.WitnessReceiptRecord {
	out := map[string][]store.WitnessReceiptRecord{}
	if s.DataStore == nil {
		return out
	}
	for _, ev := range events {
		said := saidOfEventRecord(ev)
		if said == "" {
			continue
		}
		receipts, err := s.DataStore.GetWitnessReceipts(said)
		if err != nil || len(receipts) == 0 {
			continue
		}
		out[said] = receipts
	}
	return out
}

// saidOfEventRecord reads an event's identifier out of a stored record.
func saidOfEventRecord(ev store.EventRecord) string {
	var ked map[string]interface{}
	if err := json.Unmarshal([]byte(ev.EventJSON), &ked); err != nil {
		return ""
	}
	said, _ := ked["d"].(string)
	return said
}

// onContactAccepted runs the things that should happen when a relationship
// becomes real.
//
// Today that is one thing: consider whether this contact can witness. The
// design is that people are witnessed by the people they already know, and
// accepting a contact is the moment that pool can grow — but nothing looked
// until now, so witness requests went out only when an existing witness dropped
// offline. An identity could accumulate contacts for months and stay on its
// bootstrap witnesses the whole time.
//
// Runs in the background and cannot fail the acceptance. Failing to enrol a
// witness is a smaller thing than failing to add a contact, and the sweep that
// runs when a witness drops will find them again.
func (s *CoreServer) onContactAccepted(aid string) {
	if s.WitnessService == nil || aid == "" {
		return
	}
	s.inBackground(func(ctx context.Context) { s.WitnessService.ConsiderContactAsWitness(ctx, aid) })
}

// ourEntityType reports whether this agent belongs to a person or an
// organization.
//
// Read from the profile rather than inferred. An agent that has not been told
// enrols no peer witnesses at all, which is the safe direction: the cost of
// getting it wrong is an individual's root identifier written permanently into
// somebody else's public key log.
// ourEntityType reports whether this agent belongs to a person or an
// organization.
//
// What the BUILD declares wins. The implementation knows for certain — an app
// for individuals cannot found an organization — whereas the profile is filled
// in during onboarding and is empty until then, which would leave a fresh agent
// unable to enrol any peer at the very moment it is establishing itself.
//
// The profile is used only when the build declared nothing, which is a
// misconfigured build rather than a supported mode.
func (s *CoreServer) ourEntityType() string {
	if s.DeclaredEntityType != "" {
		return s.DeclaredEntityType
	}
	if s.DataStore == nil {
		return ""
	}
	profile, err := s.DataStore.GetProfile()
	if err != nil || profile == nil {
		return ""
	}
	return profile.EntityType
}

// checkEntityTypeDeclared complains at startup if this build did not say what
// it is, or said something the profile contradicts.
//
// Loud rather than silent, because the symptom otherwise is that peer witnesses
// and watchers quietly never enrol — an absence, which looks like nothing
// happening rather than like a fault.
func (s *CoreServer) checkEntityTypeDeclared() {
	declared := s.DeclaredEntityType
	if declared == "" {
		// Every app knows which kind it serves — an organization cannot be
		// founded in an app built for individuals, and there is no app that
		// offers the choice. So this is a misconfigured build rather than a
		// supported mode, and it is said plainly: the symptom otherwise is that
		// no peer witness or watcher ever enrols, which looks like nothing
		// happening rather than like a fault.
		//
		// The profile is still consulted so an agent already onboarded keeps
		// working, but it is a fallback and not the intended source.
		log.Printf("[identity-agent-core] this build did not declare whether it serves an " +
			"individual or an organization. Falling back to the profile, which is empty " +
			"until onboarding finishes — until then no peer witness or watcher will be " +
			"enrolled. Set EntityType on the config, or IDENTITY_AGENT_ENTITY_TYPE.")
		return
	}
	if declared != "individual" && declared != "organization" {
		log.Printf("[identity-agent-core] this build declared entity type %q, which is neither "+
			"individual nor organization; no peer witness or watcher will be enrolled", declared)
		return
	}
	if s.DataStore == nil {
		return
	}
	profile, err := s.DataStore.GetProfile()
	if err != nil || profile == nil || profile.EntityType == "" {
		return
	}
	if profile.EntityType != declared {
		// Impossible if the apps are what they claim to be: an organization
		// cannot be created in an app for individuals. Reported rather than
		// reconciled, because whichever one is wrong, guessing would be worse.
		log.Printf("[identity-agent-core] this build says it serves a %q but the profile says "+
			"%q. One of them is wrong; the build is being used.", declared, profile.EntityType)
	}
}

// entityTypeOfPeerURL finds what kind of entity is behind a peer URL, from the
// contact it belongs to. A kind nobody proved is one the boundary treats
// as unknown (witness.UnprovedKind).
//
// Returns empty when no contact matches, which the boundary treats as unknown
// and refuses. A peer this agent has no relationship with is not a peer.
func (s *CoreServer) entityTypeOfPeerURL(peerURL string) string {
	if s.WitnessService == nil || s.DataStore == nil || peerURL == "" {
		return ""
	}
	contacts, err := s.DataStore.GetContacts()
	if err != nil {
		return ""
	}
	for _, c := range contacts {
		if c.OobiURL == "" || !samePeerHost(c.OobiURL, peerURL) {
			continue
		}
		if meta, _ := s.WitnessService.ContactMetaFor(c.AID); meta != nil {
			return string(witness.NormaliseEntityType(meta.EntityType))
		}
	}
	return ""
}

// samePeerHost compares two URLs by host, since a peer is reached at various
// paths under one address.
func samePeerHost(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil || ua.Host == "" {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host)
}

// registryWitnesses is the witnesses the provider registry lists, as it stands
// when each is called: those that may be chosen for an identity, and those that
// may only be found.
func (s *CoreServer) registryWitnesses() (mayBeChosen, onlyFound func() []witness.BootstrapWitness) {
	listedFor := func(c provider.Capability) func() []witness.BootstrapWitness {
		return witness.WitnessesFromRegistry(func() []witness.RegistryWitness {
			var out []witness.RegistryWitness
			for _, p := range s.Providers.Offering(c) {
				for _, e := range p.EndpointsFor(c) {
					out = append(out, witness.RegistryWitness{Operator: p.Operator, URL: e.URL, AID: e.AID, Default: e.Default})
				}
			}
			return out
		})
	}
	return listedFor(provider.CapabilityWitness), listedFor(provider.CapabilityWitnessLookup)
}

// installRegistryWitnesses says whether starting a core points the witness
// package's two lists at the provider registry. It is always true when the
// program runs. The server package's tests turn it off, so that starting a core
// in a test never leaves the registry's public witnesses behind for the next
// test to reach: each test that needs a witness stands its own.
var installRegistryWitnesses = true
