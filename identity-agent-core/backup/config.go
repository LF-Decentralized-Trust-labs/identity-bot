package backup

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identity-agent-core/atomicfile"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DestinationType identifies where archives are pushed.
type DestinationType string

const (
	DestLocalPath   DestinationType = "local_path"
	DestPairedAgent DestinationType = "paired_agent"
	DestCloudUser   DestinationType = "cloud_user_managed"
	DestCloudHosted DestinationType = "cloud_hosted" // commercial layer stub
)

// Destination describes one backup target.
type Destination struct {
	ID         string          `json:"id"`
	Type       DestinationType `json:"type"`
	Label      string          `json:"label"`
	LocalPath  string          `json:"local_path,omitempty"`
	PairedURL  string          `json:"paired_url,omitempty"`
	PairedRole string          `json:"paired_role,omitempty"` // backup_only
	// Elsewhere is the owner saying this destination is not in the same place
	// as the machine backing up to it.
	//
	// Only a person can answer this. Software knows what KIND of thing a
	// destination is and never where it physically sits, so a paired machine
	// at a relative's house and one on the same desk are identical from here.
	// Left alone it stays false, which counts as "cannot tell" rather than as
	// "here" — the difference being that the owner is asked rather than told.
	Elsewhere     bool   `json:"elsewhere,omitempty"`
	CloudProvider string `json:"cloud_provider,omitempty"`
	CloudBucket   string `json:"cloud_bucket,omitempty"`
	CloudPrefix   string `json:"cloud_prefix,omitempty"`
	CloudEndpoint string `json:"cloud_endpoint,omitempty"`
	CloudRegion   string `json:"cloud_region,omitempty"`
	RemoteURL     string `json:"remote_url,omitempty"`
	CredentialID  string `json:"credential_id,omitempty"`
	IAGated       bool   `json:"ia_gated"` // true = requires working IA to retrieve
	Enabled       bool   `json:"enabled"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	// LastFullAt is when this destination last received an archive that
	// restores on its own.
	//
	// Separate from LastSuccessAt because a delta is a success and is not a
	// recovery point: a destination holding only deltas holds nothing anybody
	// can restore from. Empty on every destination that predates this field,
	// which is correct — none of them is known to hold a full archive, and the
	// safe assumption is the one that sends another.
	LastFullAt      string `json:"last_full_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	LastArchiveSize int64  `json:"last_archive_size,omitempty"`
	// LastTriedAt is when an archive was last sent here, whether it arrived
	// or not, and FailedInARow how many running did not. A destination that
	// is failing is tried again by these, at a growing interval
	// (a_backup_is_due_by_the_age_of_the_last_one.go).
	LastTriedAt  string `json:"last_tried_at,omitempty"`
	FailedInARow int    `json:"failed_in_a_row,omitempty"`
	// LastFullTriedAt is when a complete archive was last sent here, whether
	// it arrived or not. A destination that goes on failing is tried with
	// another a day after this (readyToRetryFull).
	LastFullTriedAt string `json:"last_full_tried_at,omitempty"`
}

// Config is persisted backup configuration.
type Config struct {
	Enabled bool `json:"enabled"`
	// DefaultTiers is what every backup is collected with, for whoever reads the
	// configuration. It is not a setting: whatever is stored or sent, it is
	// read and written as EveryTier.
	DefaultTiers      []string      `json:"default_tiers"`
	Destinations      []Destination `json:"destinations"`
	ScheduleDaily     bool          `json:"schedule_daily"`
	WifiOnlyTier23    bool          `json:"wifi_only_tier23"`
	RecoveryPreset    string        `json:"recovery_preset"` // seed | seed_guardians_or | seed_guardians_and
	RedundancyWarning bool          `json:"redundancy_warning_ack"`
	// SealToPublicKeysB64 are the recovery public keys this agent seals backup
	// keys to — one per owner. Public keys only: an agent holding these can
	// write archives forever and open none of them. For an organisation there
	// is one per signer, and any single one restores the data.
	SealToPublicKeysB64 []string `json:"seal_to_public_keys_b64,omitempty"`
	// SealToOwnerBytesB64 are, beside SealToPublicKeysB64 and in its order, the
	// bytes of the owner identity each key belongs to, written in its sealed
	// slot so the owner's words alone find the key (KeySlot.OwnerBytesB64); ""
	// for a key that is not an owner identity's. Empty where no key has bytes.
	SealToOwnerBytesB64 []string `json:"seal_to_owner_bytes_b64,omitempty"`
	// VolumeSealedTo names the set of owners' keys (WhoItSealsTo) this
	// machine's encrypted volume last had its owners' recovery slot made for.
	// Where it is not the set above, the slot is made again. Recorded by the
	// machine, never taken from a request.
	VolumeSealedTo string `json:"volume_sealed_to,omitempty"`

	// Split is who holds a share of this identity's recovery, and how many of
	// them are needed.
	//
	// Stored here because a scheduled backup runs when nobody is present, and
	// the choice has to outlive the screen it was made on. Without it, shares
	// were something a caller could pass to one export and nothing a person
	// could ever set — a mechanism with no way to reach it.
	//
	// Empty means the recovery words alone open this identity's archives,
	// which is what every archive written before this was. It is a real
	// configuration and not a broken one, and the screen says what it costs.
	Split HowTheWayInIsSplit `json:"split,omitempty"`

	// Offer is what this machine will hold for OTHER identities — the other
	// direction of backup entirely. Absent on every existing installation,
	// which decodes to the zero value and therefore to accepting nothing. See
	// Offer for why that default is deliberate.
	Offer Offer `json:"offer"`

	// Restored is set by a restore onto this machine, for what it left out
	// (SetAgainAfterRestore).
	Restored *WhatARestoreLeftOut `json:"restored,omitempty"`

	// OpenedByAnOwnerAt is when an owner's device last opened one of this
	// Identity Agent's backups, or empty where none has: what its status
	// calls "verified by an owner" (OwnersCheck). Recorded by the machine,
	// never taken from a request.
	OpenedByAnOwnerAt string `json:"opened_by_an_owner_at,omitempty"`
	// ArchivesSignedSince is when this Identity Agent's archives began to be
	// signed by its identity (an_archive_is_signed_by_its_identity.go). A
	// destination whose last complete archive is older holds none a restore
	// would take, and is sent a new one. Empty on an Identity Agent that has
	// not made a signed archive for its destinations yet.
	ArchivesSignedSince string `json:"archives_signed_since,omitempty"`
}

// HistoryEntry is one backup run.
type HistoryEntry struct {
	ID           string   `json:"id"`
	Timestamp    string   `json:"timestamp"`
	Tiers        []string `json:"tiers"`
	SizeBytes    int      `json:"size_bytes"`
	SnapshotType string   `json:"snapshot_type"`
	Success      bool     `json:"success"`
	DurationMs   int64    `json:"duration_ms"`
	Destinations []string `json:"destinations"`
	Error        string   `json:"error,omitempty"`

	// Verified records that this archive was reopened and its contents checked
	// before it was kept. A run without it succeeded at making a file, which is
	// a different claim.
	Verified bool `json:"verified"`
	// VerifiedBy says how: VerifiedByThisDeviceKey. Empty when not verified.
	VerifiedBy string `json:"verified_by,omitempty"`
	// CheckedAtCreation records, for an archive this machine cannot reopen
	// (one sealed to its owners alone), that it was decrypted with its
	// content key before that key was discarded and held what was collected.
	// It is not verification: no owner's key was shown to open it.
	CheckedAtCreation bool `json:"checked_at_creation,omitempty"`

	// OffDevice records that the archive reached somewhere the loss of this
	// device does not reach. A run without it produced a copy, not a backup.
	OffDevice bool `json:"off_device"`

	// SelfSufficient records that this archive restores on its own. An
	// incremental one does not, so it is not a recovery point no matter how
	// recent it is.
	SelfSufficient bool `json:"self_sufficient"`

	// RecoveryByApproval is, on an Identity Agent with an owner, whether this
	// archive can be restored by an owner's approval ("eligible"), or why not.
	RecoveryByApproval string `json:"recovery_by_approval,omitempty"`
}

// StatusResponse is returned by GET /api/backup/status.
type StatusResponse struct {
	Enabled bool `json:"enabled"`
	// LastBackupAt is the last backup run to destinations. A copy a person
	// asked for, written to this device only, is LastCopyOnDeviceAt instead.
	LastBackupAt        string        `json:"last_backup_at,omitempty"`
	Health              string        `json:"health"` // green | yellow | red
	Destinations        []Destination `json:"destinations"`
	RedundancyWarning   string        `json:"redundancy_warning,omitempty"`
	AntiDeadlockWarning string        `json:"anti_deadlock_warning,omitempty"`

	// MessagingWarning is that the newest backup lacks messaging keys this
	// device cannot open, and what to do about it.
	MessagingWarning string `json:"messaging_keys_warning,omitempty"`

	// LastVerifiedAt, LastOffDeviceAt and Protection answer the questions
	// LastBackupAt cannot: whether any archive has ever been proven to open,
	// whether any of them left this device, and what is missing. See BackupFacts.
	LastVerifiedAt  string `json:"last_verified_at,omitempty"`
	LastOffDeviceAt string `json:"last_off_device_at,omitempty"`
	Protection      string `json:"protection,omitempty"`
	// VerifiedBy says how LastVerifiedAt was earned, or is empty when nothing
	// is verified. "this-device-key": on a person's device whose root seed
	// makes its identity's key, the archive was reopened with that seed, which
	// is the one the recovery words produce. "an-owners-device": on an
	// Identity Agent with owners, an owner's device opened one of its backups
	// (see OwnersCheck).
	VerifiedBy string `json:"verified_by,omitempty"`
	// LastCopyOnDeviceAt is when the newest complete archive the export route
	// wrote was made, or empty when it has written none that is still there.
	// A copy on this device, not a backup run: it went nowhere else.
	LastCopyOnDeviceAt string `json:"last_copy_on_device_at,omitempty"`
	// MustHold is a marker of what a copy of this Identity Agent must hold
	// that nothing but a backup brings back: it changes whenever that does
	// (a_copy_on_the_device_holds_what_the_device_holds.go). A digest: it is
	// compared for equality and read no other way. Whoever keeps a copy
	// somewhere else keeps the marker it was made under beside it, and that
	// copy is behind once the marker here is another.
	MustHold string `json:"must_hold,omitempty"`
	// CopyOnDeviceIsBehind is that the copy LastCopyOnDeviceAt speaks of was
	// made before what a copy must hold last changed. A device restored from
	// it would lack what changed. A new copy is made without anybody asking,
	// and this is true until it has been.
	CopyOnDeviceIsBehind bool `json:"copy_on_device_is_behind,omitempty"`
	// NotBackedUp is set where this Identity Agent writes no backup, because
	// nothing but this device could open one: it has an identity, has no
	// owner's key to seal to, and is not a person's device whose root seed
	// makes its identity's key. It carries a code
	// (CodeNothingElseCouldOpenIt) and the reason.
	NotBackedUp *NotBackedUp `json:"not_backed_up,omitempty"`
	// OwnersCheck is set on an Identity Agent with owners that has written a
	// backup: whether an owner's device has opened one, and when. Such an
	// Identity Agent cannot open its own backups, so it never says it
	// verified one itself.
	OwnersCheck *OwnersCheck `json:"owners_check,omitempty"`
	// LocalDisaster says what a fire, a burglary or a flood in one place would
	// take, or is empty when something would survive it.
	//
	// On the wire beside Protection rather than folded into it, because they
	// answer different questions — losing a machine, losing a room — and
	// somebody can be fine on the first and ruined on the second. It also
	// carries the reason for a health that would otherwise go yellow with
	// nothing on the wire explaining why, which is the common configuration:
	// a paired machine becomes a destination automatically, and two machines
	// in one room is what most people will have.
	LocalDisaster string `json:"local_disaster,omitempty"`
	// SetAgainAfterRestore is what a restore onto this machine left out and
	// it still lacks, said so a screen can ask the owner for each.
	SetAgainAfterRestore []string `json:"set_again_after_restore,omitempty"`
	// RecoveryByApproval is, on an Identity Agent with an owner, what the
	// newest complete archive says: "eligible" for a restore by an owner's
	// approval, or "not eligible for recovery by approval" and why. Empty
	// where no such archive has been made.
	RecoveryByApproval string `json:"recovery_by_approval,omitempty"`
	// OwnersCopy is, where a copy for an owner's device was ever asked for,
	// when one was last handed over whole and why the last one that failed
	// did (TheOwnersCopy). "Handed over" is not "kept": only the device that
	// asked knows whether it saved the file.
	OwnersCopy *TheOwnersCopy `json:"owners_copy,omitempty"`
	// DidNotFinish lists each kind of backup that began and never ended,
	// and when it is tried next (a_backup_that_did_not_finish_waits.go). Absent when
	// there is none.
	DidNotFinish []DidNotFinish `json:"did_not_finish,omitempty"`
	// CopyOnDeviceHasNoRoom is set when the copy kept on this device could
	// not be made again because the volume has not the room: the copy
	// LastCopyOnDeviceAt speaks of is the one still there.
	CopyOnDeviceHasNoRoom *NoRoomForACopy `json:"copy_on_device_has_no_room,omitempty"`
	History               []HistoryEntry  `json:"history"`
	ConsecutiveFailures   int             `json:"consecutive_failures"`
}

// ConfigStore persists backup config, history, and delta state.
type ConfigStore struct {
	dir string
	mu  sync.RWMutex
}

func NewConfigStore(dataDir string) *ConfigStore {
	return &ConfigStore{dir: dataDir}
}

func (s *ConfigStore) configPath() string {
	return filepath.Join(s.dir, "backup_config.json")
}

func (s *ConfigStore) historyPath() string {
	return filepath.Join(s.dir, "backup_history.json")
}

func (s *ConfigStore) deltaStatePath() string {
	return filepath.Join(s.dir, "backup_delta_state.json")
}

func (s *ConfigStore) LoadDeltaState() (DeltaState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := os.ReadFile(s.deltaStatePath())
	if err != nil {
		if os.IsNotExist(err) {
			return ResetDeltaState(), nil
		}
		return DeltaState{}, err
	}
	var ds DeltaState
	if err := json.Unmarshal(data, &ds); err != nil {
		return DeltaState{}, err
	}
	if ds.SectionDigests == nil {
		ds.SectionDigests = map[string]string{}
	}
	return ds, nil
}

func (s *ConfigStore) SaveDeltaState(ds DeltaState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ds.SectionDigests == nil {
		ds.SectionDigests = map[string]string{}
	}
	data, err := json.MarshalIndent(ds, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.deltaStatePath(), data, 0600)
}

func DefaultConfig() Config {
	return Config{
		Enabled: false,
		// Everything, which is what a backup is for.
		//
		// This was tier1+tier2, and tier3 is where the sweep lives — the step
		// that takes every file in the data directory rather than the ones
		// somebody remembered to name. So nothing requested it, and a backup
		// carried a hand-written list: the identity database, the login
		// relationships, the root seed, the duress policy. Everything else a
		// running agent holds — three further databases, the DIDComm keys, the
		// assets, the tokens, the workspaces, the certificates — was absent
		// from every archive, and would stay absent for anything added next.
		//
		// The tests that prove the sweep works pass tier3 explicitly, so the
		// safety net was demonstrably correct and demonstrably disconnected.
		//
		// Size is not the reason to leave it off: a real agent's data
		// directory measures in the low megabytes, and the bulk that could
		// grow without bound — sandbox payloads, caches, archives this agent
		// wrote — is excluded by name with a reason beside it.
		DefaultTiers:   EveryTier(),
		Destinations:   []Destination{},
		ScheduleDaily:  true,
		WifiOnlyTier23: true,
		RecoveryPreset: "seed",
	}
}

func (s *ConfigStore) LoadConfig() (Config, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadConfigLocked()
}

func (s *ConfigStore) loadConfigLocked() (Config, error) {
	data, err := os.ReadFile(s.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.DefaultTiers = EveryTier()
	return cfg, nil
}

// SaveConfig writes cfg whole. What changes part of a configuration that is
// in use goes through ChangeConfig.
func (s *ConfigStore) SaveConfig(cfg Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveConfigLocked(cfg)
}

// ChangeConfig reads the configuration, has change change it, and writes it,
// with no other writer in between. Loaded and saved apart, a change made in
// between is undone: a destination's result noted while the owners change
// would put back the keys of the owners before. change is short and calls
// nothing of the store; where it answers an error nothing is written.
func (s *ConfigStore) ChangeConfig(change func(*Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.loadConfigLocked()
	if err != nil {
		return err
	}
	if err := change(&cfg); err != nil {
		return err
	}
	return s.saveConfigLocked(cfg)
}

func (s *ConfigStore) saveConfigLocked(cfg Config) error {
	cfg.DefaultTiers = EveryTier()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.configPath(), data, 0600)
}

func (s *ConfigStore) LoadHistory() ([]HistoryEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := os.ReadFile(s.historyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []HistoryEntry{}, nil
		}
		return nil, err
	}
	var hist []HistoryEntry
	if err := json.Unmarshal(data, &hist); err != nil {
		return nil, err
	}
	return hist, nil
}

func (s *ConfigStore) AppendHistory(entry HistoryEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	hist, _ := s.loadHistoryLocked()
	hist = append([]HistoryEntry{entry}, hist...)
	if len(hist) > 30 {
		hist = hist[:30]
	}
	data, err := json.MarshalIndent(hist, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(s.historyPath(), data, 0600)
}

func (s *ConfigStore) loadHistoryLocked() ([]HistoryEntry, error) {
	data, err := os.ReadFile(s.historyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []HistoryEntry{}, nil
		}
		return nil, err
	}
	var hist []HistoryEntry
	if err := json.Unmarshal(data, &hist); err != nil {
		return nil, err
	}
	return hist, nil
}

func RedundancyWarnings(dests []Destination) string {
	enabled := 0
	for _, d := range dests {
		if d.Enabled {
			enabled++
		}
	}
	if enabled < 2 {
		return "Recommend at least two backup destinations on different devices."
	}
	return ""
}

func AntiDeadlockWarning(dests []Destination) string {
	if len(dests) == 0 {
		return ""
	}
	allGated := true
	for _, d := range dests {
		if d.Enabled && !d.IAGated {
			allGated = false
			break
		}
	}
	if allGated {
		return "Every destination requires a working Identity Agent to retrieve. Add at least one copy on hardware you own."
	}
	return ""
}

func (s *ConfigStore) BuildStatus(cfg Config, hist []HistoryEntry, failures int) StatusResponse {
	// hist[0].Success was the old reading of "last backup", so a single failed
	// run at the top hid every successful one beneath it. FactsFrom scans.
	facts := FactsFrom(hist, cfg.Destinations, s.dir, failures)
	return StatusResponse{
		Enabled:             cfg.Enabled,
		LastBackupAt:        facts.LastBackupAt,
		LastVerifiedAt:      facts.LastVerifiedAt,
		LastOffDeviceAt:     facts.LastOffDeviceAt,
		VerifiedBy:          facts.VerifiedBy,
		Protection:          facts.Protection,
		LocalDisaster:       facts.LocalDisaster,
		Health:              facts.Health,
		Destinations:        cfg.Destinations,
		RedundancyWarning:   RedundancyWarnings(cfg.Destinations),
		AntiDeadlockWarning: AntiDeadlockWarning(cfg.Destinations),
		MessagingWarning:    messagingKeysWarning(s.dir),
		RecoveryByApproval:  newestRecoveryByApproval(hist),
		History:             hist,
		ConsecutiveFailures: failures,
	}
}

// newestRecoveryByApproval is what the newest successful complete run said of
// a restore by an owner's approval. History is newest first.
func newestRecoveryByApproval(hist []HistoryEntry) string {
	for _, h := range hist {
		if h.Success && h.SelfSufficient && h.RecoveryByApproval != "" {
			return h.RecoveryByApproval
		}
	}
	return ""
}

// UpsertDestination adds or updates a destination by ID.
func UpsertDestination(cfg *Config, dest Destination) {
	for i, d := range cfg.Destinations {
		if d.ID == dest.ID {
			cfg.Destinations[i] = dest
			return
		}
	}
	cfg.Destinations = append(cfg.Destinations, dest)
}

// ValidateDestination returns an error for invalid destination config.
func ValidateDestination(dest Destination) error {
	switch dest.Type {
	case DestLocalPath:
		if dest.LocalPath == "" {
			return fmt.Errorf("local_path destination requires local_path")
		}
	case DestPairedAgent:
		if dest.PairedURL == "" {
			return fmt.Errorf("paired_agent destination requires paired_url")
		}
	case DestCloudUser:
		if dest.CloudProvider == "" {
			return fmt.Errorf("cloud_user_managed destination requires cloud_provider")
		}
		if dest.CredentialID == "" {
			return fmt.Errorf("cloud_user_managed destination requires credential_id")
		}
	case DestCloudHosted:
		return fmt.Errorf("cloud_hosted is a commercial service — not yet available")
	default:
		return nil
	}
	return nil
}

// SealsWithOwnerBytes reports whether any key this Identity Agent seals to
// has its owner identity's bytes.
func (c Config) SealsWithOwnerBytes() bool {
	for _, b := range c.SealToOwnerBytesB64 {
		if b != "" {
			return true
		}
	}
	return false
}

// SetSealRecipients sets the keys this Identity Agent seals to and the owner
// bytes beside them, together, so the two lists never go out of step.
func (c *Config) SetSealRecipients(keys, ownerBytes []string) {
	c.SealToPublicKeysB64 = keys
	c.SealToOwnerBytesB64 = nil
	for _, b := range ownerBytes {
		if b != "" {
			c.SealToOwnerBytesB64 = ownerBytes
			break
		}
	}
}

// WhoItSealsTo names the set of keys this Identity Agent seals its backups
// to, with the owner bytes beside each: a digest, the same for the same set in
// any order, and empty where there are none. It is compared for equality, to
// tell an archive or a volume made for this set from one made for another.
func (c Config) WhoItSealsTo() string {
	if len(c.SealToPublicKeysB64) == 0 {
		return ""
	}
	entries := make([]string, len(c.SealToPublicKeysB64))
	for i, k := range c.SealToPublicKeysB64 {
		b := ""
		if i < len(c.SealToOwnerBytesB64) {
			b = c.SealToOwnerBytesB64[i]
		}
		entries[i] = k + ":" + b
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// madeBeforeArchivesWereSigned reports whether an archive made at at (RFC
// 3339) was made before this Identity Agent's archives were signed by its
// identity, so that no restore takes it. The two are compared as times, not
// as text: a fraction of a second or an offset other than Z orders wrongly as
// text. A time that cannot be read counts as before, which costs only a full
// archive where a delta would have done.
func (c Config) madeBeforeArchivesWereSigned(at string) bool {
	since, err := time.Parse(time.RFC3339, c.ArchivesSignedSince)
	if err != nil {
		return true
	}
	made, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return true
	}
	return made.Before(since)
}
