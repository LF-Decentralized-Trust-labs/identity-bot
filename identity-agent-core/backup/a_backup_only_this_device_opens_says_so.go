package backup

import (
	"bytes"

	"identity-agent-core/secureenclave"
)

// A backup only the device that wrote it can open, said as that.
//
// An archive is opened before it counts (verifyArchiveOpens), with the key
// this device holds. That proves something only when the key is one somebody
// can bring to another device: the seed a recovery phrase produces, or an
// owner's key the archive is sealed to. A device whose root seed is its own,
// with no owner, has neither. Its seed is random, lives under this device's
// hardware and is carried nowhere but inside the archives it locks. Reopening
// such an archive with that same seed passed, and the backup was recorded as
// verified, while nothing but this device could ever open it: a device lost
// was everything lost, with a status that said otherwise.
//
// The archive is still written. A copy on this device protects against a
// damaged store, and writing nothing would be worse. It is not recorded as
// verified, and status says, with a code a front end can match, that it opens
// only here and why.

// CodeOpensOnlyOnThisDevice is the code status carries for a backup that only
// the device that wrote it can open.
const CodeOpensOnlyOnThisDevice = "opens_only_on_this_device"

// WhyItOpensOnlyOnThisDevice is the sentence that goes with the code.
const WhyItOpensOnlyOnThisDevice = "this device's root seed is not recorded as the one a " +
	"recovery phrase produces, and this Identity Agent has no owner whose key its backups " +
	"are sealed to, so a backup it writes is opened only by this device: neither a recovery " +
	"phrase nor another device opens it"

// OpensOnlyHere is what status says of a backup only this device can open.
type OpensOnlyHere struct {
	// Code is CodeOpensOnlyOnThisDevice.
	Code string `json:"code"`
	// Reason is why, in a sentence.
	Reason string `json:"reason"`
}

// onlyThisDevicesSeedOpensWhatItWrites reports whether an archive this
// Identity Agent writes with nothing given but its stored root seed can be
// opened only here: no owner is sealed in, it has no key to seal to, and its
// seed is not recorded as from a recovery phrase. This is the same record the
// writer's mark is chosen from (markWhoWroteIt), so the two never disagree.
func (s *Service) onlyThisDevicesSeedOpensWhatItWrites(sealTo int) bool {
	if sealTo > 0 || (s.HasAnOwner != nil && s.HasAnOwner()) {
		return false
	}
	return !secureenclave.SeedCameFromAPhrase(s.DataDir)
}

// opensOnlyHere is what status says now of a backup this Identity Agent
// would write, or nil where one can be opened elsewhere, or where there is
// nothing to say yet: no identity is founded, or no seed is stored.
func (s *Service) opensOnlyHere(cfg Config) *OpensOnlyHere {
	if s.BeingFounded() || !s.onlyThisDevicesSeedOpensWhatItWrites(len(cfg.SealToPublicKeysB64)) {
		return nil
	}
	if !secureenclave.ARootSeedIsStored(s.DataDir) {
		return nil
	}
	return &OpensOnlyHere{Code: CodeOpensOnlyOnThisDevice, Reason: WhyItOpensOnlyOnThisDevice}
}

// notVerifiedByThisDevicesKey is hist with every run that was verified by
// reopening it with this device's key shown as not verified. The record on
// disk is left as it was written.
func notVerifiedByThisDevicesKey(hist []HistoryEntry) []HistoryEntry {
	out := make([]HistoryEntry, len(hist))
	copy(out, hist)
	for i := range out {
		if out[i].Verified && out[i].VerifiedBy != VerifiedByContentKeyAtCreation {
			out[i].Verified, out[i].VerifiedBy = false, ""
		}
	}
	return out
}

// theSeedStoredHereIs reports whether seed, which an archive was locked
// under, is the root seed this device stores. A seed the request gave instead
// (the one a recovery phrase produces, say) is one somebody else can bring,
// so an archive locked under it is not one only this device opens.
func theSeedStoredHereIs(dataDir string, seed []byte) bool {
	stored, err := secureenclave.LoadRootSeed(dataDir)
	return err == nil && len(seed) > 0 && bytes.Equal(stored, seed)
}
