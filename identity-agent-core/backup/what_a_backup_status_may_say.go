package backup

import (
	"errors"
	"time"

	"identity-agent-core/devicekind"
)

// What a backup's status may say, and when no backup is written (ADR-029
// Amendment 10).
//
// Reopening the archive just written with the key that locked it proves
// something only where that key is one a person can bring to another device.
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
// itself with no owner, whose seed no words make; a person's device whose
// identity's key its stored seed does not make; and a person's device whose
// seed an earlier version was handed, which made 12-word phrases, until the
// 24 words that make it are held there once (CodeWordsFromAnEarlierVersion).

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

// CodeWordsFromAnEarlierVersion is the code of a backup that is not written
// on a person's device whose root seed an earlier version was handed, which
// made 12-word recovery phrases.
const CodeWordsFromAnEarlierVersion = "words_from_an_earlier_version"

// WhyWordsFromAnEarlierVersion is the sentence that goes with the code.
const WhyWordsFromAnEarlierVersion = "this identity's root seed was given to this Identity Agent by an earlier " +
	"version, which made 12-word recovery phrases, and this version opens a backup only with 24 words, so it " +
	"cannot tell that a backup it wrote would open anywhere but here. If this identity's recovery words are 24, " +
	"give them to this Identity Agent to hold once: they are checked against its root seed, and it backs up " +
	"again. If they are 12, nothing this version writes opens with them, and the identity is founded again on 24 words"

// NotBackedUp is what status says where this Identity Agent writes no backup.
type NotBackedUp struct {
	// Code is CodeNothingElseCouldOpenIt, CodeWordsFromAnEarlierVersion or
	// CodeCannotSignAsTheIdentity.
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
// device whose stored root seed makes its identity's key in force, and is
// known to be a 24-word phrase's: what a fresh device given the words opens.
func (s *Service) isAPersonsDeviceWhoseSeedMakesItsKey() bool {
	return s.seedMakesTheKeyOnAPersonsDevice() && s.TheSeedIsATwentyFourWordPhrases != nil &&
		s.TheSeedIsATwentyFourWordPhrases()
}

// seedMakesTheKeyOnAPersonsDevice is isAPersonsDeviceWhoseSeedMakesItsKey
// whatever the words' count.
func (s *Service) seedMakesTheKeyOnAPersonsDevice() bool {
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
	if s.BeingFounded() {
		return nil
	}
	if s.nothingElseCouldOpenWhatItWrites(cfg) {
		return s.whyNothingElseCouldOpenIt()
	}
	// It would write one, and cannot sign it as its identity: none is
	// written, since no restore takes an archive that is not signed.
	if s.cannotSignAsTheIdentity() {
		return &NotBackedUp{Code: CodeCannotSignAsTheIdentity, Reason: WhyCannotSignAsTheIdentity}
	}
	return nil
}

// whyNothingElseCouldOpenIt is the code and reason of ErrNothingElseCouldOpenIt
// on this Identity Agent: a person's device whose seed makes its key and is
// not known to be a 24-word phrase's is told that, and anything else the
// general reason.
func (s *Service) whyNothingElseCouldOpenIt() *NotBackedUp {
	if s.seedMakesTheKeyOnAPersonsDevice() {
		return &NotBackedUp{Code: CodeWordsFromAnEarlierVersion, Reason: WhyWordsFromAnEarlierVersion}
	}
	return &NotBackedUp{Code: CodeNothingElseCouldOpenIt, Reason: WhyNothingElseCouldOpenIt}
}

// WhyNoBackupIsWritten is the code and reason to answer ErrNothingElseCouldOpenIt
// with, on this Identity Agent.
func (s *Service) WhyNoBackupIsWritten() NotBackedUp { return *s.whyNothingElseCouldOpenIt() }

// WhyItCannotSign is the code and reason to answer ErrCannotSignAsTheIdentity
// with.
func WhyItCannotSign() NotBackedUp {
	return NotBackedUp{Code: CodeCannotSignAsTheIdentity, Reason: WhyCannotSignAsTheIdentity}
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
