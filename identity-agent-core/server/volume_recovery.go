package server

import (
	"context"
	"errors"
	"fmt"
	"log"

	"identity-agent-core/childenv"
	"identity-agent-core/volume"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Asking this instance's own binary to add the owner's way back into the
// encrypted volume.
//
// Out of process rather than inline, and that is deliberate. The work needs the
// key the processor derives, and adding a key slot needs cryptsetup — neither
// belongs in the middle of an HTTP handler serving an adoption. Running it as a
// separate command keeps the key out of a long-lived process's memory, and
// keeps the handler's failure modes to "it worked" or "it did not".
//
// Silently absent where there is no encrypted volume, which is every agent on a
// machine its user owns. Nothing to recover means nothing to arrange.
//
// Each owner is one argument: its seal key in base64, followed, where its owner
// identity has bytes, by a colon and those bytes in base64 (volume.OwnerArg).
type volumeRecoveryRunner func(ownersArgs []string) error

// tenantVolumeDevice is the volume an agent's data lives on where one exists.
const tenantVolumeDevice = "/dev/vdb"

// recoveryChildEnv marks the process addVolumeRecoveryVia starts. A binary that
// does not know the command would run the Identity Agent again, reach this
// code again, and start another, without end; the mark stops the second.
const recoveryChildEnv = "IDENTITY_AGENT_VOLUME_RECOVERY_CHILD"

var (
	errRecoveryChild     = errors.New("this is already the recovery command's process, so it will not start another")
	errRecoveryUnderTest = errors.New("a test reached the real volume; set CoreServer.volumeRecovery")
)

// volumeOwnerArgs is one argument per owner, as the recovery commands take it.
func volumeOwnerArgs(keysB64, ownerBytesB64 []string) []string {
	owners := make([]string, len(keysB64))
	for i, k := range keysB64 {
		b := ""
		if i < len(ownerBytesB64) {
			b = ownerBytesB64[i]
		}
		owners[i] = volume.OwnerArg(k, b)
	}
	return owners
}

func (s *CoreServer) addVolumeRecovery(keysB64, ownerBytesB64 []string) error {
	owners := volumeOwnerArgs(keysB64, ownerBytesB64)
	if s.volumeRecovery != nil {
		return s.volumeRecovery(owners)
	}
	return addVolumeRecoveryVia(tenantVolumeDevice, owners)
}

func addVolumeRecoveryVia(device string, owners []string) error {
	return volumeRecoveryVia("add-owner-recovery", device, owners)
}

// volumeRecoveryVia runs command, add-owner-recovery or
// replace-owner-recovery, on device for owners.
func volumeRecoveryVia(command, device string, keysB64 []string) error {
	if _, err := os.Stat(device); err != nil {
		// No encrypted volume on this machine. Ordinary, and not a failure.
		return nil
	}
	if len(keysB64) == 0 {
		return fmt.Errorf("no owner keys, so there is nobody to give a way back in to")
	}

	if os.Getenv(recoveryChildEnv) != "" {
		return errRecoveryChild
	}
	// Under go test, os.Executable is the test binary, which does not know the
	// command and would run the whole suite again, to reach here again. A test
	// that means to arrange recovery sets CoreServer.volumeRecovery.
	if testing.Testing() {
		return errRecoveryUnderTest
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("could not find this binary to run its recovery command: %w", err)
	}

	args := append([]string{command, device}, keysB64...)
	cmd := exec.Command(self, args...)
	cmd.Env = append(childenv.Environ(), recoveryChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// theOwnersKeepAWayIntoTheVolume makes the owners' recovery slot of a sealed
// machine's volume open for the owners whose keys this machine seals its
// backups to, and for no other owner.
//
// Those keys are this machine's current backup recipients: the owners' keys
// given at founding, or as later set by a restore or by an ownership ceremony,
// kept inside the sealed volume, so nothing the host supplies chooses who can
// open it.
//
// The slot is made again where it is not known to be for that set
// (backup.Config.VolumeSealedTo): the owners changed, or nothing recorded whom
// it was made for. Nothing on the volume says so: its record names nobody.
// Where it is for that set it is only added if missing. It is lost when a
// development volume is moved from the key it was made with: its secret is
// held only by the owners, so it cannot be carried over.
//
// It runs at every start of a machine with a volume and recorded keys, and
// when the owners change, and does nothing anywhere else. A slot that could
// not be made again is tried again at the next start.
func (s *CoreServer) theOwnersKeepAWayIntoTheVolume() {
	if s.volumeRecoveryAgain == nil {
		if _, err := os.Stat(tenantVolumeDevice); err != nil {
			return
		}
	}
	// One at a time, each for the owners as they are when its turn comes.
	s.volumeRecoveryMu.Lock()
	defer s.volumeRecoveryMu.Unlock()
	cfg, err := s.backupService().LoadConfig()
	if err != nil || len(cfg.SealToPublicKeysB64) == 0 {
		return
	}
	sealsTo := cfg.WhoItSealsTo()
	if cfg.VolumeSealedTo == sealsTo {
		if err := s.addVolumeRecovery(cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64); err != nil {
			log.Printf("[identity-agent-core] the volume has no owners' recovery slot and it could not be added again: %v", err)
		}
		return
	}
	owners := volumeOwnerArgs(cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64)
	if s.volumeRecoveryAgain != nil {
		err = s.volumeRecoveryAgain(owners)
	} else {
		err = volumeRecoveryVia("replace-owner-recovery", tenantVolumeDevice, owners)
	}
	if err != nil {
		log.Printf("[identity-agent-core] WARNING: the volume's recovery slot could not be made again for its owners now, "+
			"and is tried again when this Identity Agent next starts: %v", err)
		return
	}
	// Read again: making the slot takes a moment, and the configuration may
	// have been written since.
	if cfg, err = s.backupService().LoadConfig(); err == nil {
		cfg.VolumeSealedTo = sealsTo
		err = s.backupService().SaveConfig(cfg)
	}
	if err != nil {
		log.Printf("[identity-agent-core] whom the volume's recovery slot is for could not be recorded, "+
			"so it is made again at the next start: %v", err)
	}
}

// theOwnersKeepAWayIntoTheVolumeInBackground is the same, for a caller that
// answers a request: making a slot takes seconds.
func (s *CoreServer) theOwnersKeepAWayIntoTheVolumeInBackground() {
	s.inBackground(func(context.Context) { s.theOwnersKeepAWayIntoTheVolume() })
}
