// Package vault is the Identity Agent's credential vault: the secrets it keeps
// for services, sealed at rest under a key derived from the identity's root
// seed, and added to outgoing requests only for the services they belong to.
// It is part of the core, not of any add-on that uses it.
package vault

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identity-agent-core/atomicfile"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"identity-agent-core/backup"
)

// vaultFileName is the encrypted-at-rest credential store. It deliberately does
// NOT reuse "credentials.json": that filename belongs to the verifiable-credential
// (ACDC) store in the same data directory, and the previous plaintext vault could
// clobber it. The vault now owns its own file, sealed with AES-256-GCM under a
// key derived from the identity's root seed (never stored on disk).
const vaultFileName = "service_credentials.enc"

// FileName is the name of the sealed vault's file in the data directory. It
// is sealed under a key the root seed derives, so whatever replaces that seed
// has to set this file aside with it.
const FileName = vaultFileName

// vaultEnvelope is the on-disk format of the encrypted vault.
type vaultEnvelope struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// VaultKeyProvider returns the 32-byte vault encryption key. It is supplied by
// the host server (derived from the identity root seed) so this package stays
// decoupled from key storage. It may fail until identity setup has completed.
type VaultKeyProvider func() ([]byte, error)

type CredentialEntry struct {
	Service      string            `json:"service"`
	MatchDomains []string          `json:"match_domains"`
	Headers      map[string]string `json:"headers"`
	// BrainSignIn is an AI agent's brain sign-in, kept under the service name
	// BrainSignInRef gives, as the AI-agent add-on encoded it. It has no match
	// domains, so it is never injected into a request: it leaves the vault
	// only when lent, sealed, to a body.
	BrainSignIn json.RawMessage `json:"brain_sign_in,omitempty"`
	// Kept is a secret the Identity Agent keeps for its own use, under a name
	// KeptRef gives: what a service connected once gave it, or a short
	// credential it lent and may have to withdraw. It has no match domains,
	// so it is never injected into a request either.
	Kept *KeptSecret `json:"kept,omitempty"`
}

// KeptSecret is a secret kept for the Identity Agent's own use, as its owner
// wrote it: Kind says what it is, and Data is it.
type KeptSecret struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

// keptPrefix begins the name of every secret the Identity Agent keeps for its
// own use, so none can be confused with a service credential a person stored.
const keptPrefix = "kept:"

// KeptRef is the vault name of a secret the Identity Agent keeps for its own
// use, by what it is for ("github-app").
func KeptRef(name string) string { return keptPrefix + name }

// IsKeptRef reports whether a vault name is one KeptRef gives.
func IsKeptRef(s string) bool { return strings.HasPrefix(s, keptPrefix) && len(s) > len(keptPrefix) }

// brainSignInPrefix marks a brain configuration's credential reference as
// naming a brain sign-in this vault keeps.
const brainSignInPrefix = "ai-agent-brain:"

// BrainSignInRef is the vault reference for an AI agent's sign-in, by the AI
// agent's asset id.
func BrainSignInRef(assetID string) string { return brainSignInPrefix + assetID }

// IsBrainSignInRef reports whether s names a brain sign-in in the vault,
// rather than being anything else — a key typed where a reference belongs,
// for one.
func IsBrainSignInRef(s string) bool {
	return strings.HasPrefix(s, brainSignInPrefix) && len(s) > len(brainSignInPrefix)
}

type CredentialVault struct {
	dataDir     string
	entries     []CredentialEntry // decrypted vault entries (authoritative)
	fallback    []CredentialEntry // read-only entries extracted from settings.json
	keyProvider VaultKeyProvider
	key         []byte // cached vault key once successfully provided
	loaded      bool
	loadErr     error // set when the vault exists but cannot be opened — fail closed
	tracer      Tracer
	mu          sync.Mutex
}

// Tracer is where the vault reports what it injected, or refused to, for
// whatever shows request traffic as it happens. Nil reports nothing.
type Tracer interface {
	IsEnabled() bool
	Emit(module, stage, direction, appID, instanceID, summary string, detail map[string]interface{})
}

// SetTracer installs where injections are reported.
func (cv *CredentialVault) SetTracer(t Tracer) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.tracer = t
}

func NewCredentialVault(dataDir string) *CredentialVault {
	return &CredentialVault{dataDir: dataDir}
}

// SetKeyProvider installs the vault key source. Entries load lazily on first
// access, so the provider may be set any time before the vault is used.
func (cv *CredentialVault) SetKeyProvider(p VaultKeyProvider) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.keyProvider = p
	cv.loaded = false
	cv.loadErr = nil
}

// Reload drops cached state; the next access re-reads from disk.
func (cv *CredentialVault) Reload() {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.loaded = false
	cv.loadErr = nil
}

// ForgetKey drops the vault key this process holds and what was loaded with
// it, so the next use asks the key provider again. Called when the root seed
// the key derives from is replaced: a key kept from the old seed would seal
// what is stored next under a key no later start can derive.
func (cv *CredentialVault) ForgetKey() {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.forgetKeyLocked()
}

func (cv *CredentialVault) forgetKeyLocked() {
	clear(cv.key)
	cv.key = nil
	cv.loaded = false
	cv.loadErr = nil
}

// HoldForARestore keeps every use of the vault waiting while a restore replaces
// its file. The function it answers forgets the key and what was loaded, as
// ForgetKey does, so the next use reads the file, and lets the uses go on.
func (cv *CredentialVault) HoldForARestore() (loadAgain func() error) {
	cv.mu.Lock()
	return func() error {
		defer cv.mu.Unlock()
		cv.forgetKeyLocked()
		return nil
	}
}

// Exists reports whether a sealed vault is on disk, without opening it or
// asking for its key. Whatever it holds, it is sealed under the vault key.
func (cv *CredentialVault) Exists() bool {
	_, err := os.Stat(cv.vaultPath())
	return err == nil || !os.IsNotExist(err)
}

func (cv *CredentialVault) vaultPath() string {
	return filepath.Join(cv.dataDir, vaultFileName)
}

func (cv *CredentialVault) legacyPath() string {
	return filepath.Join(cv.dataDir, "credentials.json")
}

// vaultKeyLocked returns the vault key, asking the provider on first use.
func (cv *CredentialVault) vaultKeyLocked() ([]byte, error) {
	if cv.key != nil {
		return cv.key, nil
	}
	if cv.keyProvider == nil {
		return nil, fmt.Errorf("no vault key provider configured")
	}
	key, err := cv.keyProvider()
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("vault key must be 32 bytes, got %d", len(key))
	}
	cv.key = key
	return key, nil
}

// ensureLoadedLocked populates entries from the encrypted vault, migrating any
// legacy plaintext store the first time a key is available.
func (cv *CredentialVault) ensureLoadedLocked() {
	if cv.loaded {
		return
	}
	cv.loaded = true
	cv.loadErr = nil
	cv.entries = nil
	cv.fallback = cv.loadSettingsFallback()

	key, keyErr := cv.vaultKeyLocked()

	if data, err := os.ReadFile(cv.vaultPath()); err == nil {
		if keyErr != nil {
			cv.loadErr = fmt.Errorf("credential vault is locked (vault key unavailable): %w", keyErr)
			log.Printf("[credentials] %v", cv.loadErr)
			return
		}
		entries, derr := decryptVault(key, data)
		if derr != nil {
			// Fail closed: refuse writes so a bad key or corrupt file never
			// silently clobbers the stored credentials.
			cv.loadErr = fmt.Errorf("credential vault cannot be opened: %w", derr)
			log.Printf("[credentials] %v", cv.loadErr)
			return
		}
		cv.entries = entries
		return
	}

	// No encrypted vault yet. A legacy plaintext store only counts if it parses
	// as a vault entry array — an object here is the ACDC credential store and
	// must be left alone.
	legacy := cv.loadLegacyPlaintext()
	cv.entries = legacy
	if keyErr != nil {
		return // read-only until a key exists; writes are refused elsewhere
	}
	if legacy != nil {
		if perr := cv.persistLocked(key); perr != nil {
			cv.loadErr = fmt.Errorf("credential vault migration failed: %w", perr)
			log.Printf("[credentials] %v", cv.loadErr)
			return
		}
		if rerr := os.Remove(cv.legacyPath()); rerr != nil {
			log.Printf("[credentials] migrated plaintext store but could not remove it: %v", rerr)
		} else {
			log.Printf("[credentials] migrated %d plaintext credential(s) into the encrypted vault", len(legacy))
		}
	}
}

// loadLegacyPlaintext returns entries from a pre-encryption credentials.json,
// or nil when the file is absent or is not a vault entry array.
func (cv *CredentialVault) loadLegacyPlaintext() []CredentialEntry {
	data, err := os.ReadFile(cv.legacyPath())
	if err != nil {
		return nil
	}
	var entries []CredentialEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil
	}
	return entries
}

func (cv *CredentialVault) loadSettingsFallback() []CredentialEntry {
	data, err := os.ReadFile(filepath.Join(cv.dataDir, "settings.json"))
	if err != nil {
		return nil
	}
	var settings map[string]interface{}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil
	}
	return cv.extractFromSettings(settings)
}

func (cv *CredentialVault) extractFromSettings(settings map[string]interface{}) []CredentialEntry {
	var entries []CredentialEntry

	if apiKey, ok := settings["openrouter_api_key"].(string); ok && apiKey != "" {
		entries = append(entries, CredentialEntry{
			Service:      "openrouter",
			MatchDomains: []string{"*.openrouter.ai", "openrouter.ai"},
			Headers: map[string]string{
				"Authorization": "Bearer " + apiKey,
			},
		})
	}

	if apiKey, ok := settings["openai_api_key"].(string); ok && apiKey != "" {
		entries = append(entries, CredentialEntry{
			Service:      "openai",
			MatchDomains: []string{"*.openai.com", "api.openai.com"},
			Headers: map[string]string{
				"Authorization": "Bearer " + apiKey,
			},
		})
	}

	return entries
}

// effectiveEntriesLocked returns vault entries plus settings-derived fallbacks
// for services the vault does not hold (the vault wins on conflict).
func (cv *CredentialVault) effectiveEntriesLocked() []CredentialEntry {
	if len(cv.fallback) == 0 {
		return cv.entries
	}
	out := append([]CredentialEntry(nil), cv.entries...)
	for _, fb := range cv.fallback {
		seen := false
		for _, e := range cv.entries {
			if e.Service == fb.Service {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, fb)
		}
	}
	return out
}

// InjectCredentialsScoped is InjectCredentials narrowed to a set of services.
//
// The unscoped form answers "is there a credential for this destination", which
// is only half the question. It cannot answer "may this caller use it", because
// nothing about an HTTP request says who is asking. Callers that can establish
// identity should use this form and pass what that caller was granted.
//
// An empty services list injects NOTHING. Treating empty as "no restriction"
// would mean a caller receives every stored credential precisely when nobody
// remembered to restrict it — the wrong default for the component whose entire
// job is holding secrets.
func (cv *CredentialVault) InjectCredentialsScoped(req *http.Request, services []string) bool {
	if len(services) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(services))
	for _, s := range services {
		allowed[strings.ToLower(strings.TrimSpace(s))] = true
	}
	return cv.injectMatching(req, func(entry CredentialEntry) bool {
		return allowed[strings.ToLower(entry.Service)]
	})
}

// InjectCredentials matches on destination host alone. Prefer the scoped form
// wherever the caller's identity can be established: host matching answers "is
// this credential for that destination" and cannot answer "should this caller be
// reaching it with this credential".
func (cv *CredentialVault) InjectCredentials(req *http.Request) bool {
	return cv.injectMatching(req, func(CredentialEntry) bool { return true })
}

// injectMatching is the one place a stored credential is written onto a request.
// eligible narrows which entries may be considered at all; host matching then
// decides which of those applies.
func (cv *CredentialVault) injectMatching(req *http.Request, eligible func(CredentialEntry) bool) bool {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()

	host, port := destinationHostPort(req)

	// Collect every candidate before choosing, rather than taking the first.
	//
	// Two credentials can legitimately serve one host — two accounts on the same
	// service is an ordinary thing to want. What is not ordinary is picking
	// between them by iteration order, which is what happened before: the request
	// went out authenticated as whichever entry happened to be first, the log said
	// it had injected something, and the only symptom was a 404 on a repository
	// the other account could see. Silently acting as the wrong identity is worse
	// than not acting at all.
	type candidate struct {
		entry   CredentialEntry
		pattern string
	}
	var matches []candidate
	for _, entry := range cv.effectiveEntriesLocked() {
		if !eligible(entry) {
			continue
		}
		for _, pattern := range entry.MatchDomains {
			if MatchHostPort(pattern, host, port) {
				matches = append(matches, candidate{entry, pattern})
				break
			}
		}
	}

	switch len(matches) {
	case 0:
		return false
	case 1:
		// The unambiguous case, which is nearly all of them.
	default:
		// Refuse. The caller narrows by naming which service it means; there is no
		// correct guess to make here, and a wrong guess authenticates as somebody
		// else. Named loudly because the fix is a one-line change to the caller.
		names := make([]string, 0, len(matches))
		for _, m := range matches {
			names = append(names, m.entry.Service)
		}
		sort.Strings(names)
		log.Printf("[credentials] REFUSING to inject for %s: %d stored credentials match it (%s). "+
			"Nothing was sent. Narrow the request to one service — acting as an arbitrary "+
			"one of them would authenticate as the wrong account.",
			host, len(matches), strings.Join(names, ", "))
		if cv.tracer != nil && cv.tracer.IsEnabled() {
			cv.tracer.Emit("credentials", "ambiguous", "egress", "", "",
				fmt.Sprintf("Refused to inject for %s: %d credentials match", host, len(matches)),
				map[string]interface{}{"host": host, "candidates": names})
		}
		return false
	}

	m := matches[0]
	injectedHeaders := make([]string, 0, len(m.entry.Headers))
	for key, value := range m.entry.Headers {
		if req.Header.Get(key) == "" {
			req.Header.Set(key, value)
			injectedHeaders = append(injectedHeaders, key)
		}
	}
	log.Printf("[credentials] Injected %s credentials for host %s", m.entry.Service, host)
	if cv.tracer != nil && cv.tracer.IsEnabled() {
		cv.tracer.Emit("credentials", "inject", "egress", "", "",
			fmt.Sprintf("Injected %s credentials for %s", m.entry.Service, host),
			map[string]interface{}{"service": m.entry.Service, "host": host,
				"pattern": m.pattern, "headers_injected": injectedHeaders})
	}
	return true
}

func (cv *CredentialVault) SetCredential(service string, domains []string, headers map[string]string) error {
	if IsBrainSignInRef(service) {
		return fmt.Errorf("%q names an AI agent's brain sign-in, which is kept through that AI agent", service)
	}
	if IsKeptRef(service) {
		return fmt.Errorf("%q names a secret this Identity Agent keeps for its own use", service)
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return cv.loadErr
	}
	key, err := cv.vaultKeyLocked()
	if err != nil {
		return fmt.Errorf("credential vault is locked — complete identity setup first (vault key unavailable): %w", err)
	}

	entry := CredentialEntry{Service: service, MatchDomains: domains, Headers: headers}
	for i, e := range cv.entries {
		if e.Service == service {
			// Keep the other fields the entry already had, as before.
			entry = e
			entry.MatchDomains = domains
			entry.Headers = headers
			return cv.commitLocked(key, cv.withEntry(i, entry))
		}
	}
	return cv.commitLocked(key, cv.withEntry(-1, entry))
}

func (cv *CredentialVault) RemoveCredential(service string) error {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return cv.loadErr
	}

	for i, e := range cv.entries {
		if e.Service == service {
			key, err := cv.vaultKeyLocked()
			if err != nil {
				return fmt.Errorf("credential vault is locked — complete identity setup first (vault key unavailable): %w", err)
			}
			next := make([]CredentialEntry, 0, len(cv.entries)-1)
			next = append(next, cv.entries[:i]...)
			next = append(next, cv.entries[i+1:]...)
			return cv.commitLocked(key, next)
		}
	}
	return nil
}

// RemoveServiceCredential deletes one service credential. A secret kept for
// the Identity Agent's own use is removed where it is used, which also
// withdraws what was lent from it, never here.
func (cv *CredentialVault) RemoveServiceCredential(service string) error {
	if IsKeptRef(service) {
		return fmt.Errorf("%q names a secret this Identity Agent keeps for its own use", service)
	}
	return cv.RemoveCredential(service)
}

func (cv *CredentialVault) GetAPIKey(service string) string {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()

	for _, e := range cv.effectiveEntriesLocked() {
		if e.Service == service && !e.holdsBrainSignIn() && e.Kept == nil {
			if auth, ok := e.Headers["Authorization"]; ok {
				return strings.TrimPrefix(auth, "Bearer ")
			}
		}
	}
	return ""
}

func (cv *CredentialVault) ListServices() []string {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()

	var services []string
	for _, e := range cv.effectiveEntriesLocked() {
		// A brain sign-in is managed through its AI agent, and listed there;
		// a secret kept for the Identity Agent's own use is managed where it
		// is used.
		if e.holdsBrainSignIn() || e.Kept != nil {
			continue
		}
		services = append(services, e.Service)
	}
	return services
}

// Writable reports why the vault cannot be written now, or nil when it can.
func (cv *CredentialVault) Writable() error {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return cv.loadErr
	}
	if _, err := cv.vaultKeyLocked(); err != nil {
		return fmt.Errorf("credential vault is locked — complete identity setup first (vault key unavailable): %w", err)
	}
	return nil
}

// HasService reports whether the vault holds an entry of this name, of any
// kind.
func (cv *CredentialVault) HasService(service string) bool {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	for _, e := range cv.effectiveEntriesLocked() {
		if e.Service == service {
			return true
		}
	}
	return false
}

// SetBrainSignIn keeps an AI agent's brain sign-in under ref, replacing any
// there. The sign-in is as the AI-agent add-on encoded it: the vault keeps it
// sealed and never reads it. It is refused while the vault cannot be written,
// rather than kept anywhere else.
func (cv *CredentialVault) SetBrainSignIn(ref string, rec json.RawMessage) error {
	if !IsBrainSignInRef(ref) {
		return fmt.Errorf("%q is not a brain sign-in reference", ref)
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return cv.loadErr
	}
	key, err := cv.vaultKeyLocked()
	if err != nil {
		return fmt.Errorf("credential vault is locked — complete identity setup first (vault key unavailable): %w", err)
	}
	entry := CredentialEntry{Service: ref, MatchDomains: []string{}, Headers: map[string]string{}, BrainSignIn: rec}
	for i, e := range cv.entries {
		if e.Service == ref {
			return cv.commitLocked(key, cv.withEntry(i, entry))
		}
	}
	return cv.commitLocked(key, cv.withEntry(-1, entry))
}

// BrainSignIn is the sign-in kept under ref, with its secret, as it was
// encoded.
func (cv *CredentialVault) BrainSignIn(ref string) (json.RawMessage, bool, error) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return nil, false, cv.loadErr
	}
	for _, e := range cv.entries {
		if e.Service == ref && e.holdsBrainSignIn() {
			return e.BrainSignIn, true, nil
		}
	}
	return nil, false, nil
}

// RemoveBrainSignIn deletes the sign-in kept under ref.
func (cv *CredentialVault) RemoveBrainSignIn(ref string) error {
	if !IsBrainSignInRef(ref) {
		return fmt.Errorf("%q is not a brain sign-in reference", ref)
	}
	return cv.RemoveCredential(ref)
}

// holdsBrainSignIn reports whether the entry is a brain sign-in. An explicit
// JSON null is none, as it was while the entry was decoded into a pointer.
func (e CredentialEntry) holdsBrainSignIn() bool {
	return len(e.BrainSignIn) > 0 && string(e.BrainSignIn) != "null"
}

// SetKept keeps v, as JSON, under ref (KeptRef), replacing whatever is there.
// It is refused while the vault cannot be written, rather than kept anywhere
// else.
func (cv *CredentialVault) SetKept(ref, kind string, v any) error {
	if !IsKeptRef(ref) {
		return fmt.Errorf("%q is not the name of a secret kept for this Identity Agent's own use", ref)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return cv.loadErr
	}
	key, err := cv.vaultKeyLocked()
	if err != nil {
		return fmt.Errorf("credential vault is locked — complete identity setup first (vault key unavailable): %w", err)
	}
	entry := CredentialEntry{Service: ref, MatchDomains: []string{}, Headers: map[string]string{},
		Kept: &KeptSecret{Kind: kind, Data: data}}
	for i, e := range cv.entries {
		if e.Service == ref {
			return cv.commitLocked(key, cv.withEntry(i, entry))
		}
	}
	return cv.commitLocked(key, cv.withEntry(-1, entry))
}

// Kept reads the secret kept under ref into out, and reports whether one of
// that kind is there.
func (cv *CredentialVault) Kept(ref, kind string, out any) (bool, error) {
	cv.mu.Lock()
	defer cv.mu.Unlock()
	cv.ensureLoadedLocked()
	if cv.loadErr != nil {
		return false, cv.loadErr
	}
	for _, e := range cv.entries {
		if e.Service == ref && e.Kept != nil {
			if e.Kept.Kind != kind {
				return false, fmt.Errorf("%q holds a %s, not a %s", ref, e.Kept.Kind, kind)
			}
			return true, json.Unmarshal(e.Kept.Data, out)
		}
	}
	return false, nil
}

// RemoveKept deletes the secret kept under ref.
func (cv *CredentialVault) RemoveKept(ref string) error {
	if !IsKeptRef(ref) {
		return fmt.Errorf("%q is not the name of a secret kept for this Identity Agent's own use", ref)
	}
	return cv.RemoveCredential(ref)
}

// writeVaultFile is how the sealed vault reaches disk: the core's atomic write,
// so a crash leaves the old vault or the new one. A variable so tests can make
// the write fail.
var writeVaultFile = atomicfile.Write

// withEntry returns a copy of the entries with entry replacing the one at i,
// or appended when i is negative. The vault's own slice is not touched: memory
// changes only once the write has succeeded (commitLocked).
func (cv *CredentialVault) withEntry(i int, entry CredentialEntry) []CredentialEntry {
	next := make([]CredentialEntry, len(cv.entries), len(cv.entries)+1)
	copy(next, cv.entries)
	if i < 0 {
		return append(next, entry)
	}
	next[i] = entry
	return next
}

// commitLocked writes next to disk and, only if that succeeded, makes it the
// vault's entries. A failed write leaves memory as the disk still is, so a
// retry sees the true state rather than reporting success for a change the
// disk never took.
func (cv *CredentialVault) commitLocked(key []byte, next []CredentialEntry) error {
	prev := cv.entries
	cv.entries = next
	if err := cv.persistLocked(key); err != nil {
		cv.entries = prev
		return err
	}
	return nil
}

// persistLocked seals the entries with AES-256-GCM and writes the envelope.
// The vault never writes plaintext.
func (cv *CredentialVault) persistLocked(key []byte) error {
	entries := cv.entries
	if entries == nil {
		entries = []CredentialEntry{}
	}
	plain, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	ciphertext, nonce, err := backup.EncryptPayload(key, plain)
	if err != nil {
		return fmt.Errorf("vault encrypt: %w", err)
	}
	env := vaultEnvelope{
		Version:    1,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return writeVaultFile(cv.vaultPath(), data, 0600)
}

func decryptVault(key, data []byte) ([]CredentialEntry, error) {
	var env vaultEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse envelope: %w", err)
	}
	if env.Version != 1 {
		return nil, fmt.Errorf("unsupported vault version %d", env.Version)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	plain, err := backup.DecryptPayload(key, ciphertext, nonce)
	if err != nil {
		return nil, err
	}
	var entries []CredentialEntry
	if err := json.Unmarshal(plain, &entries); err != nil {
		return nil, fmt.Errorf("parse entries: %w", err)
	}
	return entries, nil
}

// destinationHostPort is the host a request goes to and the port it is dialled
// on: the port the URL (or, failing that, the Host header) names, else the
// scheme's default. The port is kept, not stripped, so a credential whose
// match_domains entry names a port is injected on that port only.
func destinationHostPort(req *http.Request) (host, port string) {
	host, port = req.URL.Hostname(), req.URL.Port()
	if host == "" {
		host, port = req.Host, ""
		if h, p, err := net.SplitHostPort(req.Host); err == nil {
			host, port = h, p
		}
	}
	if port == "" {
		switch req.URL.Scheme {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		}
	}
	return strings.ToLower(host), port
}
