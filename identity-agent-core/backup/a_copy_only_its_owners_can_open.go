package backup

import "errors"

// A copy of the backup for the owner's own computer.
//
// An Identity Agent on a machine its owner rents is driven from the owner's
// desktop, a controller of it, and the owner wants its backup on a device of
// their own. An archive is the identity to whoever can open it, so a controller
// may carry one only when it cannot open it: every way in is sealed to an
// owner's key, which only that owner's recovery phrase reaches (ADR-029).

// ErrNoOwnerToSealTo means this machine was never given an owner's key to seal
// to, so any archive it made would open with something it holds itself.
var ErrNoOwnerToSealTo = errors.New("this machine has no owner's key to seal a backup to, " +
	"so a backup it made could be opened with what it holds itself")

// ErrOpenableWithoutTheOwner means the archive has a way in other than an
// owner's sealed key: the machine's own seed, a passphrase, or a share holder.
var ErrOpenableWithoutTheOwner = errors.New("this backup can be opened by something other " +
	"than an owner's own recovery phrase")

// OnlyOwnersCanOpen reports whether every way into an archive is sealed to an
// owner's key.
//
// Read from the clear header, so the one who carries it can check it too. A
// slot of any other type is a way in that does not need the owner, and an
// archive with no slot at all is refused rather than called safe.
func OnlyOwnersCanOpen(m Manifest) bool {
	if len(m.KeySlots) == 0 || m.AndWrappedBEKB64 != "" {
		return false
	}
	for _, slot := range m.KeySlots {
		if slot.Type != SlotSealedX25519 {
			return false
		}
	}
	return true
}

// ExportForTheOwnersDevice makes a complete archive that only an owner can
// open, to be handed to the caller.
//
// It is given no seed, words or passphrase, so the only ways in it can have
// are the owners' sealed keys. It goes to no destination and leaves the delta
// chain alone (ReasonToCarry). The header is checked afterwards anyway, so a
// later change that adds a way in is refused here rather than handed over.
func (s *Service) ExportForTheOwnersDevice() (*ExportResult, error) {
	owners, err := s.sealRecipients()
	if err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		return nil, ErrNoOwnerToSealTo
	}
	result, err := s.exportWithReason("", "", "", "", nil, ReasonToCarry)
	if err != nil {
		return nil, err
	}
	if !OnlyOwnersCanOpen(result.Manifest) {
		return nil, ErrOpenableWithoutTheOwner
	}
	return result, nil
}
