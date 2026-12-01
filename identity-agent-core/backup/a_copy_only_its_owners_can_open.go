package backup

import (
	"errors"
	"fmt"
)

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

// ErrNotComplete means the archive made is not one that restores on its own.
var ErrNotComplete = errors.New("the archive made is not a complete one that restores on its own")

// ExportForTheOwnersDevice makes a complete archive that only an owner can
// open, to be handed to the caller.
//
// It is given no seed, words or passphrase, so the only ways in it can have
// are the owners' sealed keys. It goes to no destination and leaves the delta
// chain alone (ReasonToCarry). Before it is handed over, the bytes themselves
// are checked, not the record of what was meant to be written: they must be a
// full archive that restores on its own and that only an owner can open. A
// later change that breaks either is refused here rather than handed over.
func (s *Service) ExportForTheOwnersDevice() (*ExportResult, error) {
	result, err := s.exportWithReason("", "", "", "", nil, ReasonToCarry)
	if err != nil {
		return nil, err
	}
	if err := checkTheOwnersCopy(result.Bytes, s.ArchiveSigner); err != nil {
		return nil, err
	}
	return result, nil
}

// checkTheOwnersCopy reads the header from the bytes to be sent and refuses
// anything but a complete archive only an owner can open.
func checkTheOwnersCopy(raw []byte, signer ArchiveSigner) error {
	if len(raw) == 0 {
		return ErrNotComplete
	}
	arch, err := DecodeArchive(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotComplete, err)
	}
	if arch.Manifest.SnapshotType != SnapshotFull || !arch.Manifest.SelfSufficient {
		return ErrNotComplete
	}
	if !OnlyOwnersCanOpen(arch.Manifest) {
		return ErrOpenableWithoutTheOwner
	}
	return theIdentitysSignatureHolds(arch, signer)
}

// theIdentitysSignatureHolds checks, from the bytes about to leave, an
// archive's signature by its identity where it carries one. The content key is
// gone by then; it was checked against the commitment at creation.
func theIdentitysSignatureHolds(arch *ArchiveFile, signer ArchiveSigner) error {
	if !CarriesTheIdentitysSignature(arch.Manifest) {
		return nil
	}
	if err := checkTheIdentitySigned(arch, nil, signer); err != nil {
		return fmt.Errorf("the archive's signature by its identity does not check, so it is not sent: %w", err)
	}
	return nil
}

// mayLeaveAnOwnedMachine refuses, on a machine with owners, any archive whose
// header, read from the bytes to be sent, shows a way in other than an
// owner's sealed key. A machine with no owners seals with its own seed and is
// not checked here.
func mayLeaveAnOwnedMachine(owned bool, raw []byte, signer ArchiveSigner) error {
	if !owned {
		return nil
	}
	arch, err := DecodeArchive(raw)
	if err != nil || !OnlyOwnersCanOpen(arch.Manifest) {
		return ErrOpenableWithoutTheOwner
	}
	return theIdentitysSignatureHolds(arch, signer)
}
