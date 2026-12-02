package backup

import (
	"errors"
	"time"

	"identity-agent-core/devicekind"
)

// What a backup's status may say, and when no backup is written (ADR-029
// Amendment 10).
//
// "Verified" used to mean that the archive just written was reopened with the
// key that had just locked it. That proves something only where the key is
// one a person can bring to another device. A device whose root seed no
// recovery words make reopened its own archives, called them verified, and
// was the only thing that could ever open them.
//
// So what status says depends on the declared kind of device, and means
// "opened with only what a fresh device would have":
//
//   - A person's device says an archive is verified when it reopens and
//     matches what was collected, and the root seed stored here makes the
//     identity's key in force. On a person's device nothing but the seed the
//     recovery words produce can be stored, so that seed is the words', and a
//     fresh device given the words opens the archive.
//   - An Identity Agent with owners cannot open its own backups, so it never
//     says it did. Its status is "written, not yet opened by an owner" until
//     an owner's device has opened one, and "verified by an owner" with the
//     date from then.
//   - Anything else never says verified.
//
// And an Identity Agent that has an identity, has no owner to seal to, and is
// not a person's device whose seed makes its identity's key, writes no
// archive at all (ErrNothingElseCouldOpenIt): the only thing that could open
// one is the device that wrote it, and a device lost would be everything
// lost under a status that said otherwise. That is a server that founded
// itself with no owner, whose seed no words make, and a person's device whose
// identity was founded by a build from before the stored seed had to make
// the identity's key.

// CodeNothingElseCouldOpenIt is the code of a backup that is not written
// because nothing but the device writing it could open it.
const CodeNothingElseCouldOpenIt = "nothing_else_could_open_it"

// WhyNothingElseCouldOpenIt is the sentence that goes with the code.
const WhyNothingElseCouldOpenIt = "this Identity Agent has no owner whose key a backup could be sealed to, " +
	"and it is not a person's device whose root seed makes its identity's key, so a backup it wrote " +
	"could be opened by nothing but this device: neither recovery words nor another device would open it"

// ErrNothingElseCouldOpenIt refuses a backup or export that nothing but the
// device writing it could open. No archive is written.
var ErrNothingElseCouldOpenIt = errors.New("no backup is written: " + WhyNothingElseCouldOpenIt)

// NotBackedUp is what status says where this Identity Agent writes no backup.
type NotBackedUp struct {
	// Code is CodeNothingElseCouldOpenIt.
	Code string `json:"code"`
	// Reason is why, in a sentence.
	Reason string `json:"reason"`
}

// What an owner has checked of the backups of an Identity Agent they own.
const (
	// WrittenNotYetOpenedByAnOwner: backups are written and sealed to the
	// owners, and no owner's device has opened one.
	WrittenNotYetOpenedByAnOwner = "written_not_yet_opened_by_an_owner"
	// VerifiedByAnOwner: an owner's device has opened one, at OwnersCheck.At.
	VerifiedByAnOwner = "verified_by_an_owner"
)

// VerifiedByAnOwnersDevice is how status says a backup was verified on an
// Identity Agent with owners: an owner's device opened one.
const VerifiedByAnOwnersDevice = "an-owners-device"

// OwnersCheck is what status says, on an Identity Agent with owners, of
// whether an owner has opened one of its backups.
type OwnersCheck struct {
	// State is WrittenNotYetOpenedByAnOwner or VerifiedByAnOwner.
	State string `json:"state"`
	// At is when an owner's device opened one, for VerifiedByAnOwner.
	At string `json:"at,omitempty"`
}

// isAPersonsDeviceWhoseSeedMakesItsKey reports whether this is a person's
// device whose stored root seed makes its identity's key in force.
func (s *Service) isAPersonsDeviceWhoseSeedMakesItsKey() bool {
	return s.Kind == devicekind.PersonsDevice && s.TheSeedMakesTheIdentitysKey != nil && s.TheSeedMakesTheIdentitysKey()
}

// sealsToAnOwner reports whether this Identity Agent has an owner's key to
// seal its backups to.
func (s *Service) sealsToAnOwner(cfg Config) bool {
	return len(cfg.SealToPublicKeysB64) > 0
}

// nothingElseCouldOpenWhatItWrites reports whether a backup this Identity
// Agent wrote now could be opened by nothing but this device: it has no
// owner's key to seal to, and it is not a person's device whose seed makes
// its identity's key.
func (s *Service) nothingElseCouldOpenWhatItWrites(cfg Config) bool {
	return !s.sealsToAnOwner(cfg) && !s.isAPersonsDeviceWhoseSeedMakesItsKey()
}

// notBackedUp is what status says now where this Identity Agent would write
// no backup, or nil: where it would write one, and where there is nothing to
// say yet because no identity is founded.
func (s *Service) notBackedUp(cfg Config) *NotBackedUp {
	if s.BeingFounded() || !s.nothingElseCouldOpenWhatItWrites(cfg) {
		return nil
	}
	return &NotBackedUp{Code: CodeNothingElseCouldOpenIt, Reason: WhyNothingElseCouldOpenIt}
}

// withNoRunVerified is hist with no run shown as verified. The record on disk
// is left as it was written.
func withNoRunVerified(hist []HistoryEntry) []HistoryEntry {
	out := make([]HistoryEntry, len(hist))
	copy(out, hist)
	for i := range out {
		out[i].Verified, out[i].VerifiedBy = false, ""
	}
	return out
}

// RecordOpenedByAnOwner records that an owner's device opened one of this
// Identity Agent's backups at at: what moves its status from "written, not
// yet opened by an owner" to "verified by an owner".
func (s *Service) RecordOpenedByAnOwner(at time.Time) error {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return err
	}
	cfg.OpenedByAnOwnerAt = at.UTC().Format(time.RFC3339)
	return s.ConfigStore.SaveConfig(cfg)
}

// ownersCheckIsStaleAfter is how old an owner's check may be before health no
// longer counts it: an owner checks inside the first week and then every 90
// days.
const ownersCheckIsStaleAfter = 90 * 24 * time.Hour
