package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"identity-agent-core/backup"
)

// NOBODY BECOMES AN OWNER WITHOUT GIVING A BACKUP KEY.
//
// An owned Identity Agent seals its backups to a key each owner's device makes
// and gives it, and cannot open them itself (ADR-029). One founded without any
// writes no backup, and ends with the machine it runs on. So the three requests
// that make somebody an owner here, or put a new machine in an owned one's
// place, are refused without that key: the redeem of a signer invite, the
// request to prepare a founding, and the request to replace a machine.
//
// Each is refused before it changes anything, so the owner tries again with the
// same invite or code.
//
// The key is the public half of one the device derives for this one Identity
// Agent. It is never the owner's recovery words, nor anything that opens
// something else.

// errNoBackupKeyGiven is told to the person whose device sent no backup key, or
// one without its owner bytes. A current version sends both, so what helps is
// an update of the device.
var errNoBackupKeyGiven = errors.New("the device that scanned the code sent no usable key for the organization's backups, " +
	"so nobody could bring the organization back with it if its machine were lost. " +
	"Update the Identity Agent on that device and scan the code again: this try did not use it up")

// aBackupKeyIsGiven refuses a request that gives no backup key, more than a
// restore tries, or one that cannot be used.
func aBackupKeyIsGiven(keysB64, ownerBytesB64 []string) error {
	if len(keysB64) == 0 || len(ownerBytesB64) == 0 || slices.Contains(ownerBytesB64, "") {
		return errNoBackupKeyGiven
	}
	if len(keysB64) > backup.MaxSealedSlots {
		return fmt.Errorf("%d backup keys given, and a restore tries at most %d", len(keysB64), backup.MaxSealedSlots)
	}
	return backup.CheckOwnersSealKeys(keysB64, ownerBytesB64)
}

// refuseWithoutABackupKey answers a request to a machine that
// aBackupKeyIsGiven refuses, and reports whether it did. Where no key was
// sent, or one without its owner bytes, the code tells the owner's device that it is the one to update.
func refuseWithoutABackupKey(w http.ResponseWriter, keysB64, ownerBytesB64 []string) bool {
	err := aBackupKeyIsGiven(keysB64, ownerBytesB64)
	switch {
	case err == nil:
		return false
	case errors.Is(err, errNoBackupKeyGiven):
		writeCoded(w, http.StatusBadRequest, "No key for the backups", reasonUpdateNeeded, err.Error())
	default:
		writeError(w, http.StatusBadRequest, "The backup seal keys and their owner bytes cannot be used", err.Error())
	}
	return true
}

// aRedeemGivesABackupKey is aBackupKeyIsGiven for the redeem of a signer invite.
func aRedeemGivesABackupKey(a SignerAcceptance) error {
	if a.BackupSealPublicKeyB64 == "" {
		return noBackupKeyInARedeem{}
	}
	err := aBackupKeyIsGiven([]string{a.BackupSealPublicKeyB64}, []string{a.BackupSealOwnerBytesB64})
	if errors.Is(err, errNoBackupKeyGiven) {
		return noBackupKeyInARedeem{}
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRedeemMalformed, err)
	}
	return nil
}

// noBackupKeyInARedeem is answered as a redeem that cannot be used is
// (ErrRedeemMalformed, 400), in its own words: the owner's device shows them
// to the person as they come.
type noBackupKeyInARedeem struct{}

func (noBackupKeyInARedeem) Error() string        { return errNoBackupKeyGiven.Error() }
func (noBackupKeyInARedeem) Is(target error) bool { return target == ErrRedeemMalformed }

// recordTheFirstOwnersBackupKey records the key a gave as the one this
// Identity Agent seals its backups to.
func (s *CoreServer) recordTheFirstOwnersBackupKey(a SignerAcceptance) error {
	return s.recordAnOwnersBackupKeys(a.PairwiseAID, []string{a.BackupSealPublicKeyB64}, []string{a.BackupSealOwnerBytesB64})
}

// theFoundersBackupKeyIsRecorded records the key a founder gives when they ask
// again, where none is recorded: this Identity Agent stopped, or could not
// write, between sealing its owner and recording their key. The caller has
// checked that a is the founder's (theFounderAsksAgain). It
// reports whether it recorded it.
func (s *CoreServer) theFoundersBackupKeyIsRecorded(a SignerAcceptance) (recorded bool, err error) {
	return s.recordAnOwnersBackupKeysWhereNoneAre(a.PairwiseAID, []string{a.BackupSealPublicKeyB64}, []string{a.BackupSealOwnerBytesB64})
}

// theBackupKeyWasNotKept is what a founder is told where their backup key
// could not be recorded. The cause names files here, so it is logged only.
func theBackupKeyWasNotKept(cause error) error {
	log.Printf("[signer] the founder's backup key could not be recorded: %v", cause)
	return errors.New("the key for the organization's backups could not be kept; try again")
}

// recordAnOwnersBackupKeysWhereNoneAre is recordAnOwnersBackupKeys for a
// founding that is finished later than it was made, and reports whether it
// recorded them. Keys recorded since then stay: they are those of the owners
// an ownership ceremony left, and this owner may no longer be one.
func (s *CoreServer) recordAnOwnersBackupKeysWhereNoneAre(ownerAID string, keysB64, ownerBytesB64 []string) (bool, error) {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return false, fmt.Errorf("the backup key recorded here cannot be read: %w", err)
	}
	if len(cfg.SealToPublicKeysB64) > 0 {
		// This owner's keys with nothing saying whose they are: an earlier try
		// stopped between the two, so it is done again, whole.
		_, err := os.Stat(filepath.Join(s.DataDir, ownersBackupKeysFile))
		if !errors.Is(err, fs.ErrNotExist) || !slices.Equal(cfg.SealToPublicKeysB64, keysB64) {
			return false, nil
		}
	}
	if err := s.recordAnOwnersBackupKeys(ownerAID, keysB64, ownerBytesB64); err != nil {
		return false, err
	}
	return true, nil
}
