package backup

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	SnapshotFull  = "full"
	SnapshotDelta = "delta"
)

// DeltaState tracks section digests and incremental backup chain metadata.
type DeltaState struct {
	SectionDigests   map[string]string `json:"section_digests"`
	LastFullAt       string            `json:"last_full_at"`
	ChainDigestQB64  string            `json:"chain_digest_blake3_qb64"`
	DeltaChainLen    int               `json:"delta_chain_len"`
	LastCompactionAt string            `json:"last_compaction_at,omitempty"`
	// OwnerOnlySince is when a full archive on a machine with owners was
	// first sealed to them alone. A destination whose last full archive is
	// older is sent a new one.
	OwnerOnlySince string `json:"owner_only_since,omitempty"`
	// SealedTo names the owners' keys the full archive at OwnerOnlySince was
	// sealed to (Config.WhoItSealsTo). Once the owners are others, that
	// archive is one a new owner cannot open, so it counts as none.
	SealedTo string `json:"sealed_to,omitempty"`
	// HoldsEveryTier is that the full archive at LastFullAt was made since
	// every backup is collected with every tier. One made before may lack some, and no
	// destination is asked what it holds: it counts as none.
	HoldsEveryTier bool `json:"holds_every_tier,omitempty"`
}

// Sections every archive carries, whether or not they changed.
//
// root_seed is here for a reason worth stating: it is the one section that
// NEVER changes, so a rule of "include what changed" excluded it from every
// delta backup — and a delta is what the scheduler produces most days. An
// archive with no key material restores nothing, and the failure surfaces only
// when somebody tries to recover from the most recent backup they have.
//
// Correctness beats size here and it is not close. The seed is 64 bytes.
var tier1SectionNames = map[string]bool{
	"identity_state":          true,
	"kel_events":              true,
	"sqlite_identity_db":      true,
	"login_relationships":     true,
	"login_forgotten_parties": true,
	"root_seed":               true,
}

// isTier2Or3Section reports whether a section belongs to the tiers a delta may
// leave out when unchanged.
//
// Anything that is not tier 1 is. This used to name the tier 2 and 3 sections,
// which meant a section nobody had added to the list was dropped from every
// delta backup — present in full ones, silently missing from the rest, and
// noticed on the day of a restore. Naming tier 1 is safe in the way naming the
// others was not: getting tier 1 wrong includes too much, and the failure of
// the old list was including too little.
func isTier2Or3Section(name string) bool {
	return !tier1SectionNames[name]
}

// ComputeDeltaStateDigest returns Blake3-256 qb64 of canonical delta state (excluding chain digest).
func ComputeDeltaStateDigest(ds DeltaState) (string, error) {
	payload, err := deltaStateCanonicalJSON(ds)
	if err != nil {
		return "", err
	}
	return DigestSection(payload)
}

func deltaStateCanonicalJSON(ds DeltaState) ([]byte, error) {
	type canonical struct {
		SectionDigests   map[string]string `json:"section_digests"`
		LastFullAt       string            `json:"last_full_at"`
		DeltaChainLen    int               `json:"delta_chain_len"`
		LastCompactionAt string            `json:"last_compaction_at,omitempty"`
		OwnerOnlySince   string            `json:"owner_only_since,omitempty"`
		SealedTo         string            `json:"sealed_to,omitempty"`
		HoldsEveryTier   bool              `json:"holds_every_tier,omitempty"`
	}
	keys := make([]string, 0, len(ds.SectionDigests))
	for k := range ds.SectionDigests {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make(map[string]string, len(keys))
	for _, k := range keys {
		ordered[k] = ds.SectionDigests[k]
	}
	return json.Marshal(canonical{
		SectionDigests:   ordered,
		LastFullAt:       ds.LastFullAt,
		DeltaChainLen:    ds.DeltaChainLen,
		LastCompactionAt: ds.LastCompactionAt,
		OwnerOnlySince:   ds.OwnerOnlySince,
		SealedTo:         ds.SealedTo,
		HoldsEveryTier:   ds.HoldsEveryTier,
	})
}

// VerifyChain checks that the pinned chain digest matches recomputed Blake3-256 state.
func (ds *DeltaState) VerifyChain() error {
	if ds == nil {
		return fmt.Errorf("nil delta state")
	}
	computed, err := ComputeDeltaStateDigest(*ds)
	if err != nil {
		return err
	}
	if ds.ChainDigestQB64 == "" {
		return fmt.Errorf("missing chain digest")
	}
	if computed != ds.ChainDigestQB64 {
		return fmt.Errorf("delta chain digest mismatch")
	}
	return nil
}

// Reasons a person gives for an archive, as opposed to the schedule's.
const (
	// ReasonAskedFor is a backup a person asked for now, written to this
	// device only.
	ReasonAskedFor = "asked_for"
	// ReasonToCarry is an archive made only to be handed to the caller.
	//
	// Neither goes to a destination, so both leave the delta chain as it was:
	// a chain based on an archive no destination received would have nothing
	// under it.
	ReasonToCarry = "to_carry"
)

// ReasonFirstSigned is the run an Identity Agent asks for at its first start
// after its archives began to be signed by their identity, for a destination
// that holds none that is.
const ReasonFirstSigned = "first_signed_archive"

// DecideSnapshotType picks full vs delta based on schedule and chain health.
func DecideSnapshotType(ds DeltaState, reason string, forceFull bool) (string, bool) {
	if forceFull {
		return SnapshotFull, false
	}
	// An archive a person asked for is one they may keep on its own, and a
	// delta restores nothing on its own. So it is always full, whatever the
	// schedule would have made.
	if reason == ReasonAskedFor || reason == ReasonToCarry {
		return SnapshotFull, false
	}
	now := time.Now().UTC()

	if ds.ChainDigestQB64 != "" {
		if err := ds.VerifyChain(); err != nil {
			return SnapshotFull, true
		}
	}

	if ds.LastCompactionAt != "" {
		if t, err := time.Parse(time.RFC3339, ds.LastCompactionAt); err == nil {
			if now.Sub(t) >= 30*24*time.Hour {
				return SnapshotFull, false
			}
		}
	} else if ds.LastFullAt != "" {
		// First compaction baseline from first full snapshot.
		if t, err := time.Parse(time.RFC3339, ds.LastFullAt); err == nil {
			if now.Sub(t) >= 30*24*time.Hour {
				return SnapshotFull, false
			}
		}
	}

	if ds.LastFullAt == "" {
		return SnapshotFull, false
	}
	if t, err := time.Parse(time.RFC3339, ds.LastFullAt); err == nil {
		if now.Sub(t) >= 7*24*time.Hour {
			return SnapshotFull, false
		}
	}

	switch reason {
	case ReasonDailyTimer, string(EventKeyRotation), string(EventCredential),
		string(EventContactVerified), string(EventProfileChange), string(EventManual), "":
		if ds.LastFullAt == "" {
			return SnapshotFull, false
		}
		return SnapshotDelta, false
	default:
		if strings.HasPrefix(reason, "event_") {
			return SnapshotDelta, false
		}
		return SnapshotFull, false
	}
}

// FilterDeltaBundle returns tier1 sections plus changed tier2/3 sections for delta archives.
func FilterDeltaBundle(full *PayloadBundle, prev *DeltaState, tiers []string) *PayloadBundle {
	if full == nil {
		return &PayloadBundle{Sections: map[string][]byte{}, Ordered: []PayloadSection{}}
	}
	includeTier23 := tierSetIncludes23(tiers)
	out := &PayloadBundle{Sections: map[string][]byte{}, Ordered: []PayloadSection{}}
	prevDigests := map[string]string{}
	if prev != nil && prev.SectionDigests != nil {
		prevDigests = prev.SectionDigests
	}

	for _, sec := range full.Ordered {
		dig := DigestSectionMust(sec.Data)
		if tier1SectionNames[sec.Name] {
			out.addSection(sec.Name, sec.Data)
			continue
		}
		if !includeTier23 || !isTier2Or3Section(sec.Name) {
			continue
		}
		if prevDigests[sec.Name] != dig {
			out.addSection(sec.Name, sec.Data)
		}
	}
	return out
}

func tierSetIncludes23(tiers []string) bool {
	for _, t := range tiers {
		if t == TierImportant || t == TierFull {
			return true
		}
	}
	return false
}

// UpdateDeltaStateAfterBackup advances chain digests from the full collected bundle.
func UpdateDeltaStateAfterBackup(ds *DeltaState, full *PayloadBundle, snapshotType string, compaction bool) error {
	if ds == nil {
		return fmt.Errorf("nil delta state")
	}
	if ds.SectionDigests == nil {
		ds.SectionDigests = map[string]string{}
	}
	recorded := map[string]string{}
	if full != nil {
		for _, sec := range full.Ordered {
			recorded[sec.Name] = DigestSectionMust(sec.Data)
		}
	}
	return advanceDeltaState(ds, recorded, snapshotType, compaction)
}

// advanceDeltaState advances the chain from each section's digest, for an
// archive whose sections were never held whole.
func advanceDeltaState(ds *DeltaState, recorded map[string]string, snapshotType string, compaction bool) error {
	if ds == nil {
		return fmt.Errorf("nil delta state")
	}
	if ds.SectionDigests == nil {
		ds.SectionDigests = map[string]string{}
	}
	for name, dig := range recorded {
		ds.SectionDigests[name] = dig
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if snapshotType == SnapshotFull {
		ds.LastFullAt = now
		ds.DeltaChainLen = 0
		if compaction || ds.LastCompactionAt == "" {
			ds.LastCompactionAt = now
		}
	} else {
		ds.DeltaChainLen++
	}
	dig, err := ComputeDeltaStateDigest(*ds)
	if err != nil {
		return err
	}
	ds.ChainDigestQB64 = dig
	return nil
}

// ResetDeltaState returns a zeroed chain (used on mismatch fail-safe).
func ResetDeltaState() DeltaState {
	return DeltaState{SectionDigests: map[string]string{}}
}
