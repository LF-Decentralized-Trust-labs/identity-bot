package volume

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"identity-agent-core/secureenclave"
)

// seal prepares the volume an Identity Agent's data lives on, so that the
// machine's operator cannot read it.
//
// Run before anything mounts that volume. It asks the processor for a key
// derived from this software's launch measurement and its launch policy
// (secureenclave.DeriveKey), and uses it to open the volume — or to create it,
// the first time.
//
// The key is never written down, never printed, and never passed as an
// argument. It exists in this process's memory for as long as it takes to hand
// it to cryptsetup on a pipe, and is asked for again on the next boot. There is
// nothing for an operator to find, because there is nothing stored: the
// processor will only hand this key to software that measures the same and was
// launched with the same policy, and the operator cannot ask for it at all.
//
// What this protects: the disk, at rest and in the operator's hands, against
// any other launch on any processor — other software, or this software started
// with a different policy, debugging allowed included.
// What it does not protect: an operator who launches this exact software the
// same way on the same processor and lets it decrypt the volume itself. Then
// the software is what stands between the operator and the data.
//
//	identity-agent-core seal-volume /dev/vdb tenant-data
func seal(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: identity-agent-core seal-volume <device> [mapper-name]")
	}
	device := args[0]
	name := "tenant-data"
	if len(args) > 1 && args[1] != "" {
		name = args[1]
	}

	if _, err := os.Stat(device); err != nil {
		return fmt.Errorf("no volume at %s to prepare: %w", device, err)
	}

	// Bound to the measurement and the launch policy, so only this software,
	// launched this way, can open the volume. Any other launch on the same
	// machine derives a different key and cannot read it. One key is asked for,
	// and nothing else is ever tried.
	key, err := launchKey()
	if err != nil {
		return fmt.Errorf("could not derive the volume key, so this volume cannot be "+
			"protected from the machine's operator: %w", err)
	}
	defer zero(key)

	formatted, err := isLUKS(device)
	if err != nil {
		return err
	}
	if !formatted {
		// First boot. An unformatted volume is the only safe moment to do this:
		// formatting one that already carries data destroys an identity, so the
		// check above is what stands between a new instance and a wiped one.
		// The key derivation is pinned rather than benchmarked.
		//
		// cryptsetup defaults to Argon2id and sizes it against the memory it
		// finds free at the time. Two problems in a 256MB instance. It is not
		// reproducible — the same image on a larger machine writes a higher
		// cost into the header, and every later unlock has to afford it, so a
		// volume can become unopenable by moving. And it is the wrong defence
		// here: Argon2's memory hardness exists to make dictionary attacks on
		// human-chosen passphrases expensive, and neither key on this volume is
		// one. Both are 32 bytes of randomness — one derived from the launch
		// measurement, one the recovery secret — so no dictionary exists to
		// slow down, and the cost buys nothing while spending the whole guest.
		if err := run(key, "cryptsetup", "luksFormat", "--type", "luks2",
			"--pbkdf", pbkdfAlgorithm, "--pbkdf-memory", pbkdfMemoryKB,
			"--batch-mode", "--key-file", "-", device); err != nil {
			return fmt.Errorf("could not encrypt the volume: %w", err)
		}
		if err := run(key, "cryptsetup", "open", "--key-file", "-", device, name); err != nil {
			return fmt.Errorf("could not open the volume just created: %w", err)
		}
		if out, err := exec.Command("mkfs.ext4", "-q", "/dev/mapper/"+name).CombinedOutput(); err != nil {
			return fmt.Errorf("could not put a filesystem on the encrypted volume: %w (%s)",
				err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	if err := run(key, "cryptsetup", "open", "--key-file", "-", device, name); err != nil {
		return notOpenedBy(device, err)
	}
	return nil
}

// volumeKeyPurpose names the key a data volume is sealed with. It is part of
// what the key is derived from, so it never changes in place
// (secureenclave's TestThePurposeStringsHaveNotChanged).
const volumeKeyPurpose = "tenant-data-volume-v2"

// launchKey is the key this launch seals its data volume with. A test in this
// package stands a different launch in its place.
var launchKey = func() ([]byte, error) { return secureenclave.DeriveKey(volumeKeyPurpose) }

// cryptsetupBadPassphrase is cryptsetup's exit status for "no key available
// with this passphrase" (cryptsetup(8), RETURN CODES: 2).
const cryptsetupBadPassphrase = 2

// notOpenedBy says why this launch could not open an existing volume.
//
// The instinct on a volume that will not open is to reformat it, and that
// destroys the identity it holds, so the answer says plainly that the data is
// intact, why this launch cannot reach it, and how the identity is reached: by
// a restore from its backup onto a new machine. Where the owners were given a
// recovery slot it says the volume carries one, and nothing more.
func notOpenedBy(device string, err error) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != cryptsetupBadPassphrase {
		return fmt.Errorf("could not open the encrypted volume at %s. Its data has not been "+
			"touched, and it must not be reformatted: %w", device, err)
	}
	slot := ""
	if has, herr := hasOwnerRecovery(device); herr == nil && has {
		slot = " The volume also carries its owners' recovery slot."
	}
	return fmt.Errorf("this launch derives a different key from the one this volume was "+
		"sealed with, so it cannot open it: the software, its launch policy, host data or ID "+
		"block, the processor, or the platform's firmware level differs from when the volume "+
		"was sealed. Its data is intact and must not be reformatted.%s The identity on it "+
		"is reached by restoring it onto a new machine from its backup (%w)", slot, err)
}

// isLUKS reports whether a volume has already been prepared.
func isLUKS(device string) (bool, error) {
	err := exec.Command("cryptsetup", "isLuks", device).Run()
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// A clean "no" from cryptsetup. Any other failure is not an answer and
		// must not be read as one, because reading it as "no" reformats.
		return false, nil
	}
	return false, fmt.Errorf("could not tell whether %s is already encrypted, and "+
		"guessing would risk reformatting a volume that holds an identity: %w", device, err)
}

// run passes the key on a pipe.
//
// Not an argument and not a file: an argument is visible in the process list to
// every process on the machine, and a file is visible to whoever can read the
// filesystem — which on the volume's own disk is the operator.
func run(key []byte, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(key)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// zero overwrites a key once it is no longer needed.
//
// Not a guarantee — Go may have copied it during a garbage collection — but the
// copy this code holds is the one it can do something about.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// How the volume's keys are stretched.
//
// Both are 32 bytes of randomness rather than anything a person chose, so the
// only job left for a key derivation function is to be present and consistent.
// Pinned so that every instance writes the same cost into its header and any
// instance can open a volume any other instance created.
//
// 32MB fits alongside a running agent in the smallest instance. The default
// sized itself against free memory and, at adoption, took the whole guest with
// it: the kernel's out-of-memory killer took cryptsetup mid-operation while it
// was adding the owner's recovery slot, so the volume was left encrypted to the
// launch measurement and to nothing else.
const (
	pbkdfAlgorithm = "argon2id"
	pbkdfMemoryKB  = "32768"
)
