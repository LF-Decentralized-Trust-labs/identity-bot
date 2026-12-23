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

// What makes the copy and hands it over is ExportForTheOwnersDevice
// (a_copy_to_carry_leaves_through_a_file.go).

// mayLeaveAnOwnedMachine refuses, on a machine with owners, any archive whose
// header, read from the bytes to be sent, shows a way in other than an
// owner's sealed key. A machine with no owners seals with its own seed and is
// not checked here.
func mayLeaveAnOwnedMachine(owned bool, finished aFinishedArchive, signer ArchiveSigner) error {
	if !owned {
		return nil
	}
	arch, err := finished.header()
	if err != nil || !OnlyOwnersCanOpen(arch.Manifest) {
		return ErrOpenableWithoutTheOwner
	}
	if _, err := checkTheIdentitySignedIn(finished, nil, signer); err != nil {
		return fmt.Errorf("the archive's signature by its identity does not check, so it is not sent: %w", err)
	}
	return nil
}
