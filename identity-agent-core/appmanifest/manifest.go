// Package appmanifest is the contract for a sandboxed app: the manifest an
// app's maker writes, and the rules an Identity Agent that runs sandboxed apps
// checks it against before installing it. What an app is given when it is
// called is package appcall; how a caller's grant limits the arguments of a
// capability is permission.CheckResourceConstraints.
//
// The runtime that installs and runs apps is an add-on, which an app built on
// the core may include. Whatever runtime it is, a manifest that passes
// Validate here is one it accepts.
package appmanifest

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"identity-agent-core/asset"
	"identity-agent-core/vault"
)

type AppManifest struct {
	ID                 string             `json:"id"`
	Name               string             `json:"name"`
	Description        string             `json:"description"`
	Version            string             `json:"version"`
	Author             string             `json:"author"`
	ExecutionType      string             `json:"execution_type"`
	DisplayMethod      string             `json:"display_method"`
	NetworkMode        string             `json:"network_mode"`
	Container          *ContainerConfig   `json:"container,omitempty"`
	Binary             *BinaryConfig      `json:"binary,omitempty"`
	Resources          ResourceLimits     `json:"resources"`
	Network            NetworkPermissions `json:"network"`
	Capabilities       Capabilities       `json:"capabilities"`
	LogLevel           string             `json:"log_level"`
	Signature          *string            `json:"signature"`
	PublisherKey       *string            `json:"publisher_key"`
	SignatureAlgorithm *string            `json:"signature_algorithm"`
	APISchema          *string            `json:"api_schema,omitempty"`

	// --- Plug-in profile extension (additive; absent on legacy manifests) ---
	Kind               string               `json:"kind,omitempty"`                // capability | bundle | app
	SubType            string               `json:"sub_type,omitempty"`            // go-binary | oci-container | web | paired-native
	Provides           []ProvidedCapability `json:"provides,omitempty"`            // functional capabilities offered (NOT device permissions)
	HostControl        *HostControlSpec     `json:"host_control,omitempty"`        // host-takeover grants (e.g. native computer use)
	SupportedPlatforms []PlatformBinary     `json:"supported_platforms,omitempty"` // per-OS binaries; resolved into Binary at load

	// Isolation is the plug-in's isolation class — ONE property, same name in
	// UI, docs, and manifests: "sandbox" (default; container/proxy isolation)
	// or "host" (deliberately unsandboxed because its job IS the host, e.g. a
	// computer-use driver). A host plug-in is constrained differently, not
	// less: it must be a compiled binary whose hash is pinned in the manifest
	// and verified at every launch, and its host_control capabilities are
	// never remote-invocable (structural rule) and serialized per capability
	// (one screen = one driver).
	Isolation string `json:"isolation,omitempty"` // "" (legacy=sandbox) | sandbox | host

	// --- Rows of an app beside an Identity Agent (ADR-012, Amendment 5) ---
	// An app is a manifest with kind "app". Its name, resources and outbound
	// hosts are the existing name, resources and network.allowed_domains rows;
	// the rows below are the ones it adds. validateApp (app_rules.go) is the
	// rule for every row, and the prose of
	// contracts/app-manifest/app-manifest.schema.json says it in words.

	// ReleaseDigest names the exact release this manifest describes: for a
	// compiled app "blake3:" and 64 lower-case hex digits of the executable's
	// bytes, for a container app "sha256:" and 64 lower-case hex digits of the
	// image's OCI manifest. It is the only name an app has for its release.
	ReleaseDigest string `json:"release_digest,omitempty"`
	// EncryptedMachine says whether the app needs a machine whose memory is
	// encrypted (a TEE): "required", "preferred" or "not_needed".
	EncryptedMachine string `json:"encrypted_machine,omitempty"`
	// Store is the app's own encrypted store: its format and the size it asks for.
	Store *AppStore `json:"store,omitempty"`
	// Placement is where the app runs: "own_machine" (the default when the row
	// is absent) or "shared_machine". Never inside the Identity Agent.
	Placement string `json:"placement,omitempty"`
	// FrontAndBackEnd says what the app serves: a static front end at a fixed
	// web address, a back end on the app machine, or both, and the device
	// front ends a person uses.
	FrontAndBackEnd *FrontAndBackEnd `json:"front_and_back_end,omitempty"`
	// Secrets are the names of the credentials the app needs. The Identity
	// Agent holds them and uses them for the app; the app is never handed one.
	// Present and empty means the app needs none.
	Secrets *[]string `json:"secrets,omitempty"`
	// WhenDown says what a person sees while the app is down and whether
	// requests for it queue.
	WhenDown *WhenDown `json:"when_down,omitempty"`
	// Backup says what of the app is backed up and how often.
	Backup *Backup `json:"backup,omitempty"`
}

// AppStore is the row "store".
type AppStore struct {
	Format string `json:"format"`  // a lower-case token naming the layout, e.g. "sqlite"; "none" for an app with no store
	SizeMB int    `json:"size_mb"` // MiB the store may grow to; 0 exactly when the format is "none"
}

// FrontAndBackEnd is the row "front_and_back_end".
type FrontAndBackEnd struct {
	StaticFrontEndURL *string  `json:"static_front_end_url,omitempty"` // https address the static front end is served from
	BackEndPort       *int     `json:"back_end_port,omitempty"`        // TCP port the back end listens on, on the app machine; reached only through the relay, no inbound port is open on that machine
	DeviceFrontEnds   []string `json:"device_front_ends"`              // "installed_app" and/or "browser"
	// InstalledApp names the installed front end's program when "installed_app" is offered (ADR-072 section 4); the owner passes it to the Identity Agent at enrolment.
	InstalledApp *asset.InstalledAppIdentity `json:"installed_app_identity,omitempty"`
}

// WhenDown is the row "when_down".
type WhenDown struct {
	PersonSees      string `json:"person_sees"`                 // "notice" or "last_known_data" (shown by the app's own front end, never by the Identity Agent)
	QueueRequests   *bool  `json:"queue_requests"`              // whether requests made while down are held
	QueueMaxSeconds *int   `json:"queue_max_seconds,omitempty"` // how long one is held; present exactly when queue_requests is true
}

// Backup is the row "backup".
type Backup struct {
	What       []string `json:"what"`                  // any of "store", "settings"; empty means nothing is backed up
	EveryHours *int     `json:"every_hours,omitempty"` // present exactly when what is not empty
	// KeepDays is how many whole days a backup is kept before it is removed. It is the one
	// number a person is told, so what is told and what is done cannot differ (ADR-084).
	// Left out when nothing is backed up; an app that backs up and leaves it out declares
	// no limit, and is shown as having stated none.
	KeepDays *int `json:"keep_days,omitempty"`
}

// The values of AppManifest.EncryptedMachine.
const (
	EncryptedMachineRequired  = "required"
	EncryptedMachinePreferred = "preferred"
	EncryptedMachineNotNeeded = "not_needed"
)

// KindApp is the Kind of an app beside an Identity Agent.
const KindApp = "app"

// IsApp reports whether this manifest describes an app beside an Identity
// Agent, which must carry the rows validateApp checks.
func (m *AppManifest) IsApp() bool { return m.Kind == KindApp }

// EffectiveIsolation resolves the isolation class; legacy manifests are sandboxed.
func (m *AppManifest) EffectiveIsolation() string {
	if m.Isolation == "host" {
		return "host"
	}
	return "sandbox"
}

// ProvidedCapability is one functional capability a plug-in offers. Distinct from
// Capabilities (device permissions); the agent surfaces these to callers via its endpoint.
type ProvidedCapability struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	RequestContract  string `json:"request_contract"`
	Docs             string `json:"docs,omitempty"`
	ACDCScope        string `json:"acdc_scope"`
	EnabledByDefault bool   `json:"enabled_by_default"`
	HostControl      bool   `json:"host_control"`
	// RequireSignedRequest gates a capability on a verified signed-request envelope
	// (per-request signature + anti-replay), not just a bearer token. Additive and
	// default-false; set on high-assurance capabilities. Enforced at AuthorizeIngress.
	RequireSignedRequest bool `json:"require_signed_request,omitempty"`
	// MinimumScore is the identity score a caller needs to invoke this
	// capability. Zero, or leaving it out, means permission.DefaultMinimumScore;
	// permission.NoMinimumScore means it needs none.
	MinimumScore int `json:"minimum_score,omitempty"`
}

// HostControlSpec declares the host-OS grants a host_control capability needs before
// it may act. The grant is OS-forced; the agent surfaces it, never asserts it.
type HostControlSpec struct {
	GrantsRequired map[string][]string `json:"grants_required"` // os -> required grants
	KillSwitch     bool                `json:"kill_switch"`
}

// PlatformBinary is one per-OS build artifact. The loader selects the entry matching
// the host (os + arch) and resolves it into Binary at load time, so the runtime can
// launch it unchanged.
type PlatformBinary struct {
	OS         string   `json:"os"`
	MinVersion string   `json:"min_version"`
	Arch       []string `json:"arch"`
	Binary     string   `json:"binary"`
	// Hash pins the binary's content ("blake3:<hex>"). Required for host
	// plug-ins; verified before every launch so the unsandboxed binary that
	// runs is exactly the one the manifest was written for.
	Hash string `json:"hash,omitempty"`
}

type ContainerConfig struct {
	Image       string            `json:"image"`
	Ports       map[string]string `json:"ports"`
	Environment map[string]string `json:"environment"`
	Volumes     map[string]string `json:"volumes"`
	DisplayPath string            `json:"display_path,omitempty"`
}

type BinaryConfig struct {
	Path        string            `json:"path"`
	Args        []string          `json:"args"`
	Environment map[string]string `json:"environment"`
	Hash        string            `json:"hash,omitempty"` // "blake3:<hex>"; required + verified for host plug-ins

	// hashDeclared is set when the JSON carried a "hash" key, whatever its
	// value, so that an app (which has no binary.hash) can be refused for
	// "hash": "" as for any other value.
	hashDeclared bool
}

// UnmarshalJSON reads a BinaryConfig and notes whether it carried a "hash" key.
func (b *BinaryConfig) UnmarshalJSON(data []byte) error {
	type plain BinaryConfig
	if err := json.Unmarshal(data, (*plain)(b)); err != nil {
		return err
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) == nil {
		_, b.hashDeclared = keys["hash"]
	}
	return nil
}

type ResourceLimits struct {
	CPUCores    float64 `json:"cpu_cores"`
	MemoryMB    int     `json:"memory_mb"`
	DiskMB      int     `json:"disk_mb"`
	EgressKbps  int     `json:"egress_kbps"`
	IngressKbps int     `json:"ingress_kbps"`
}

type NetworkPermissions struct {
	TLSMode        string   `json:"tls_mode"`
	AllowedDomains []string `json:"allowed_domains"`
	BlockedDomains []string `json:"blocked_domains"`
}

type Capabilities struct {
	Allowed []string `json:"allowed"`
	Blocked []string `json:"blocked"`
}

func LoadManifest(path string) (*AppManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest file: %w", err)
	}

	manifest, err := DecodeManifest(data)
	if err != nil {
		return nil, err
	}

	// Resolve the host-matching binary for plug-ins that declare per-OS artifacts
	// via supported_platforms instead of a single binary.path.
	manifest.resolveHostBinary()

	if err := manifest.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}

	return manifest, nil
}

// LoadManifestsFromDir loads every .json manifest in dir. One bad file does not
// cost the rest: a file that cannot be read or does not validate is skipped and
// named in the returned skipped list (file name and the reason), and the others
// load. The error is for a folder that cannot be read at all.
func LoadManifestsFromDir(dir string) (manifests []*AppManifest, skipped []SkippedManifest, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read manifests directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		m, err := LoadManifest(filepath.Join(dir, entry.Name()))
		if err != nil {
			skipped = append(skipped, SkippedManifest{File: entry.Name(), Err: err})
			log.Printf("[appmanifest] skipping %s: %v", entry.Name(), err)
			continue
		}
		manifests = append(manifests, m)
	}

	return manifests, skipped, nil
}

// SkippedManifest names a manifest file LoadManifestsFromDir did not load, and why.
type SkippedManifest struct {
	File string
	Err  error
}

// Validate checks an app manifest against the rules the agent enforces at load.
//
// A runtime that installs apps checks a manifest with this function. An app's
// build tool checks it with the same function, so a manifest that passes the
// build also installs ("builds implies installs"); a build tool that keeps its
// own copy of these rules must change whenever they do, or it emits manifests
// a runtime refuses.
func (m *AppManifest) Validate() error {
	if m.ID == "" {
		return fmt.Errorf("id is required")
	}
	if !m.IsApp() && m.Name == "" {
		return fmt.Errorf("name is required")
	}
	if m.ExecutionType != "container" && m.ExecutionType != "compiled" {
		return fmt.Errorf("execution_type must be 'container' or 'compiled', got '%s'", m.ExecutionType)
	}
	if m.DisplayMethod != "webview" && m.DisplayMethod != "terminal" {
		return fmt.Errorf("display_method must be 'webview' or 'terminal', got '%s'", m.DisplayMethod)
	}
	if m.Container != nil && !m.IsApp() {
		// An app's volumes are its own encrypted store, checked by validateApp.
		for hostPath := range m.Container.Volumes {
			if !strings.HasPrefix(hostPath, "{APP_DATA}") || strings.Contains(hostPath, "..") {
				return fmt.Errorf("volume %q: an app may mount only from {APP_DATA}, its own directory", hostPath)
			}
		}
	}
	validNetworkModes := map[string]bool{
		"proxy_required": true,
		"proxy_optional": true,
		"isolated":       true,
		"local_only":     true,
	}
	if !validNetworkModes[m.NetworkMode] {
		return fmt.Errorf("network_mode must be one of proxy_required, proxy_optional, isolated, local_only; got '%s'", m.NetworkMode)
	}
	if m.ExecutionType == "container" && m.Container == nil {
		return fmt.Errorf("container config is required when execution_type is 'container'")
	}
	if m.ExecutionType == "compiled" && m.Binary == nil {
		if len(m.SupportedPlatforms) > 0 {
			return fmt.Errorf("no supported_platforms entry matches this host (%s/%s)", runtime.GOOS, runtime.GOARCH)
		}
		return fmt.Errorf("binary config is required when execution_type is 'compiled'")
	}
	validTLSModes := map[string]bool{"mitm": true, "sni_only": true}
	if !validTLSModes[m.Network.TLSMode] {
		return fmt.Errorf("tls_mode must be 'mitm' or 'sni_only', got '%s'", m.Network.TLSMode)
	}
	validLogLevels := map[string]bool{"none": true, "metadata": true, "full": true}
	if !validLogLevels[m.LogLevel] {
		return fmt.Errorf("log_level must be 'none', 'metadata', or 'full'; got '%s'", m.LogLevel)
	}
	if !m.IsApp() && m.Resources.MemoryMB <= 0 {
		return fmt.Errorf("resources.memory_mb must be positive")
	}

	// --- Plug-in profile extension (validated only when present) ---
	if m.Kind != "" {
		validKinds := map[string]bool{"capability": true, "bundle": true, "app": true}
		if !validKinds[m.Kind] {
			return fmt.Errorf("kind must be 'capability', 'bundle', or 'app'; got '%s'", m.Kind)
		}
	}
	if m.SubType != "" {
		validSubTypes := map[string]bool{"go-binary": true, "oci-container": true, "web": true, "paired-native": true}
		if !validSubTypes[m.SubType] {
			return fmt.Errorf("sub_type must be one of go-binary, oci-container, web, paired-native; got '%s'", m.SubType)
		}
	}
	for i, p := range m.Provides {
		if p.ID == "" {
			return fmt.Errorf("provides[%d].id is required", i)
		}
	}
	for i, p := range m.SupportedPlatforms {
		validOS := map[string]bool{"darwin": true, "windows": true, "linux": true}
		if !validOS[p.OS] {
			return fmt.Errorf("supported_platforms[%d].os must be darwin, windows, or linux; got '%s'", i, p.OS)
		}
		if p.Binary == "" {
			return fmt.Errorf("supported_platforms[%d].binary is required", i)
		}
	}
	if m.Isolation == "sandbox" {
		return fmt.Errorf("isolation: \"sandbox\" is retired: the Identity Agent starts no container or program of its own. Write a utility app instead, with kind \"app\" (ADR-012 Amendment 5)")
	}
	if m.Isolation != "" && m.Isolation != "host" {
		return fmt.Errorf("isolation must be 'host' (or absent), got '%s'", m.Isolation)
	}
	if m.IsApp() && m.Isolation == "host" {
		return fmt.Errorf("isolation: an app runs in its own sandbox and is never a host plug-in")
	}
	if m.Isolation == "host" {
		if m.ExecutionType != "compiled" {
			return fmt.Errorf("a host plug-in must be a compiled binary (execution_type 'compiled'), got '%s'", m.ExecutionType)
		}
		// The hash requirement: every launchable binary must be pinned.
		if m.Binary != nil && m.Binary.Hash == "" && len(m.SupportedPlatforms) == 0 {
			return fmt.Errorf("a host plug-in requires binary.hash (blake3:<hex>)")
		}
		for i, p := range m.SupportedPlatforms {
			if p.Hash == "" {
				return fmt.Errorf("a host plug-in requires supported_platforms[%d].hash (blake3:<hex>)", i)
			}
		}
	}
	if m.IsApp() {
		return m.validateApp()
	}
	if row := m.appRowPresent(); row != "" {
		return fmt.Errorf("%s is a row of an app (kind 'app'); this manifest's kind is '%s'", row, m.Kind)
	}
	return nil
}

// resolveHostBinary picks the supported_platforms entry matching this host and, for a
// compiled plug-in that declares per-OS binaries instead of a single binary path,
// populates Binary so the runtime launches it unchanged. No-op for legacy manifests
// (no supported_platforms) or when Binary is already set.
func (m *AppManifest) resolveHostBinary() {
	if m.Binary != nil || len(m.SupportedPlatforms) == 0 {
		return
	}
	if path, ok := m.SelectPlatformBinary(runtime.GOOS, runtime.GOARCH); ok {
		b := &BinaryConfig{Path: path}
		for _, p := range m.SupportedPlatforms {
			if strings.EqualFold(p.OS, runtime.GOOS) && p.Binary == path {
				b.Hash = p.Hash
				break
			}
		}
		m.Binary = b
	}
}

// SelectPlatformBinary returns the binary path for the given host os/arch if a
// supported_platforms entry matches (empty arch list matches any arch).
func (m *AppManifest) SelectPlatformBinary(goos, goarch string) (string, bool) {
	for _, p := range m.SupportedPlatforms {
		if !strings.EqualFold(p.OS, goos) {
			continue
		}
		if len(p.Arch) == 0 {
			return p.Binary, true
		}
		for _, a := range p.Arch {
			if strings.EqualFold(a, goarch) {
				return p.Binary, true
			}
		}
	}
	return "", false
}

// ProvidedCapabilityIDs returns the ids of the functional capabilities this plug-in
// offers (the `provides` list). The agent surfaces these to callers via its endpoint.
func (m *AppManifest) ProvidedCapabilityIDs() []string {
	ids := make([]string, 0, len(m.Provides))
	for _, p := range m.Provides {
		ids = append(ids, p.ID)
	}
	return ids
}

// RequiresHostControl reports whether any provided capability takes over the host OS.
func (m *AppManifest) RequiresHostControl() bool {
	if m.HostControl != nil {
		return true
	}
	for _, p := range m.Provides {
		if p.HostControl {
			return true
		}
	}
	return false
}

func (m *AppManifest) ToJSON() (string, error) {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal manifest: %w", err)
	}
	return string(data), nil
}

func (m *AppManifest) IsContainer() bool {
	return m.ExecutionType == "container"
}

func (m *AppManifest) IsCompiled() bool {
	return m.ExecutionType == "compiled"
}

func (m *AppManifest) IsSigned() bool {
	return m.Signature != nil && *m.Signature != ""
}

func (m *AppManifest) DisplayPort() string {
	if m.Container == nil {
		return ""
	}
	for port, role := range m.Container.Ports {
		if role == "display" {
			return port
		}
	}
	return ""
}

// IsDomainAllowed reports whether the app may reach host on port. Pass the port
// actually dialled (the scheme's default when the URL names none) and do not
// strip it from the destination: an entry written with a port, blocked or
// allowed, applies to that port only, and cannot see a port it is not given.
func (m *AppManifest) IsDomainAllowed(host, port string) (allowed bool, explicitRule bool) {
	for _, d := range m.Network.BlockedDomains {
		if vault.MatchHostPort(d, host, port) {
			return false, true
		}
	}
	for _, d := range m.Network.AllowedDomains {
		if vault.MatchHostPort(d, host, port) {
			return true, true
		}
	}
	return false, false
}
