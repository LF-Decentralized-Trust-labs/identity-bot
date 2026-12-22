package volume

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"identity-agent-core/volume/luks2"
)

// seal prepares the volume an Identity Agent's data lives on, so that the
// machine's operator cannot read it.
//
// Run before anything mounts that volume. It asks the processor for a key
// derived from this software's launch measurement and its launch policy
// (secureenclave.DeriveKey), and with it opens the volume, or creates it the
// first time.
//
// The data device is supplied by the machine's host, so nothing on it is used
// before this software has checked it. The volume's header is read into
// memory and checked against the shape this software formats (package luks2);
// the launch's keyslot is unwrapped here, from that checked copy, to the
// volume key; and the volume is opened with that key and that copy of the
// header, so what was checked is what is used. A device that carries anything
// else is neither opened nor formatted.
//
// The launch key is never written down, never printed, and never passed as an
// argument. It is asked for again on the next boot. There is nothing for an
// operator to find, because there is nothing stored: the processor will only
// hand this key to software that measures the same and was launched with the
// same policy, and the operator cannot ask for it at all.
//
// What this protects: the disk, at rest and in the operator's hands, against
// any other launch on any processor — other software, or this software started
// with a different policy, debugging allowed included.
// What it does not protect: an operator who launches this exact software the
// same way on the same processor and lets it decrypt the volume itself. Then
// the software is what stands between the operator and the data. Nor does it
// protect the data's integrity or freshness: an earlier copy of the volume
// opens as well as the current one (ADR-043 Amendment 2).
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
	unlock, err := lockDevice(device)
	if err != nil {
		return err
	}
	defer unlock()

	// Nothing is derived while a swap area is active.
	if err := noSwapIsActive(); err != nil {
		return err
	}

	// Bound to the measurement and the launch policy, so only this software,
	// launched this way, can open the volume. One key is asked for, and nothing
	// else is ever tried.
	key, err := launchKey()
	if err != nil {
		return fmt.Errorf("could not derive the volume key, so this volume cannot be "+
			"protected from the machine's operator: %w", err)
	}
	defer zero(key)

	// What is on the device decides, read here and nowhere else: nothing on
	// it is parsed by anything but this software's own check.
	region, err := readHeaderRegion(device)
	if err != nil {
		return err
	}
	fresh := false
	switch {
	case allZero(region):
		// First boot. The device is blank: every byte of the header region
		// this software would write is zero. It is formatted with this
		// software's parameters (luks2.FormatArgs), then read back and checked
		// like any other boot's, so the same check holds from the first boot.
		// The device can change between the format and the re-read; the
		// re-read is what is checked and used, so a change there ends in a
		// refusal, or in a volume that does not open for this launch: the
		// host can deny the volume, never hand the machine one it chose. A
		// launcher must supply a new data device that reads as zeros, as a
		// new sparse or qcow2 image does.
		if err := formatVolume(device, key); err != nil {
			return fmt.Errorf("could not encrypt the volume: %w", err)
		}
		fresh = true
	case !carriesLUKSMagic(region):
		return fmt.Errorf("%s is not blank and does not carry a volume this software made, so "+
			"nothing is written to it: a format would destroy whatever it holds", device)
	}

	hdr, err := readCheckedHeader(device)
	if err != nil {
		// A development build moves a development volume made before this
		// release to a header it accepts (moveEarlierVolume); any other
		// build, and any other volume, is refused as it was.
		moved, merr := moveEarlierVolume(device, key)
		if merr != nil {
			return fmt.Errorf("%w; and it could not be moved from the key it was made with: %v", err, merr)
		}
		if !moved {
			return err
		}
		if hdr, err = readCheckedHeader(device); err != nil {
			return err
		}
	}
	if err := clearMoveLeftovers(device, hdr); err != nil {
		return fmt.Errorf("could not clear what a moved volume's earlier header left: %w", err)
	}
	volumeKey, err := luks2.Unwrap(hdr, luks2.LaunchSlot, key)
	if errors.Is(err, luks2.ErrWrongKey) {
		return differentLaunch(hdr)
	}
	if err != nil {
		return err
	}
	defer zero(volumeKey)

	if err := activate(hdr.Region, volumeKey, device, name); err != nil {
		return fmt.Errorf("could not open the encrypted volume at %s. Its data has not been "+
			"touched, and it must not be reformatted: %w", device, err)
	}
	opened, err := checkOpened(name, device, hdr)
	if err != nil {
		if cerr := closeMapping(name); cerr != nil {
			return fmt.Errorf("%w; and the mapping could not be closed: %v", err, cerr)
		}
		return err
	}
	if err := recordOpened(opened); err != nil {
		return fmt.Errorf("could not record the volume this boot opened: %w", err)
	}

	if fresh {
		// The filesystem is made on the mapping this boot opened, from the
		// header this boot formatted and then checked.
		// 4 KiB blocks, never left to mke2fs's size classes: below 512 MiB
		// it picks 1 KiB blocks, and a filesystem with 1 KiB blocks grows
		// online only to about 32 GiB (grow.go, onlineLimitBlocks).
		if out, err := exec.Command("mkfs.ext4", "-q", "-b", "4096", "/dev/mapper/"+name).CombinedOutput(); err != nil {
			return fmt.Errorf("could not put a filesystem on the encrypted volume: %w (%s)",
				err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// volumeKeyPurpose names the key a data volume is sealed with. It is part of
// what the key is derived from, so it never changes in place
// (secureenclave's TestThePurposeStringsHaveNotChanged).
const volumeKeyPurpose = "tenant-data-volume-v2"

// formatVolume formats a blank device with this software's parameters, the
// launch key in the launch slot. A test in this package stands another
// formatter in its place.
var formatVolume = func(device string, key []byte) error {
	return run(key, "cryptsetup", luks2.FormatArgs(device)...)
}

// differentLaunch says why this launch could not open a volume of this
// software's shape.
//
// The instinct on a volume that will not open is to reformat it, and that
// destroys the identity it holds, so the answer says plainly that the data is
// intact, why this launch cannot reach it, and how the identity is reached: by
// a restore from its backup onto a new machine. Where the owners were given a
// recovery slot it says the volume carries one, and nothing more.
func differentLaunch(hdr *luks2.Header) error {
	slot := ""
	if hdr.HasRecovery() {
		slot = " The volume also carries its owners' recovery slot."
	}
	return fmt.Errorf("this launch derives a different key from the one this volume was "+
		"sealed with, so it cannot open it: the software, its launch policy, host data or ID "+
		"block, the processor, or the platform's firmware level differs from when the volume "+
		"was sealed. Its data is intact and must not be reformatted.%s The identity on it "+
		"is reached by restoring it onto a new machine from its backup", slot)
}

// The LUKS header magics: "LUKS" BA BE for a primary header, at offset 0, and
// "SKUL" BA BE for a LUKS2 secondary header, which sits at one of the offsets
// the LUKS2 on-disk format allows for it (16 KiB doubling to 4 MiB).
var (
	luksPrimaryMagic   = []byte{'L', 'U', 'K', 'S', 0xBA, 0xBE}
	luksSecondaryMagic = []byte{'S', 'K', 'U', 'L', 0xBA, 0xBE}
	luksSecondaryAt    = []int64{0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000}
)

// carriesLUKSMagic reports whether a header region carries a LUKS magic at
// any offset the on-disk format places one (table 1).
func carriesLUKSMagic(region []byte) bool {
	if bytes.HasPrefix(region, luksPrimaryMagic) {
		return true
	}
	for _, off := range luksSecondaryAt {
		if int(off)+len(luksSecondaryMagic) <= len(region) &&
			bytes.Equal(region[off:int(off)+len(luksSecondaryMagic)], luksSecondaryMagic) {
			return true
		}
	}
	return false
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// readHeaderRegion reads the region of device this software's header
// occupies, refusing a device too small to hold this software's volume.
func readHeaderRegion(device string) ([]byte, error) {
	f, err := os.Open(device)
	if err != nil {
		return nil, fmt.Errorf("could not read the volume at %s: %w", device, err)
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("could not tell the size of %s: %w", device, err)
	}
	if size < luks2.DataOffset+1<<20 {
		return nil, fmt.Errorf("%s is %d bytes, too small to hold this software's volume, so nothing "+
			"is written to it", device, size)
	}
	region := make([]byte, luks2.DataOffset)
	if n, err := f.ReadAt(region, 0); n != len(region) {
		return nil, fmt.Errorf("could not read the start of %s: %w", device, err)
	}
	return region, nil
}

// procSwaps lists the swap areas the kernel has active.
var procSwaps = "/proc/swaps"

// noSwapIsActive refuses to go on while any swap area is active. Keys this
// software holds in memory must stay in the guest's memory, and a swap area
// is a disk the host supplies.
func noSwapIsActive() error {
	b, err := os.ReadFile(procSwaps)
	if err != nil {
		return fmt.Errorf("could not tell whether any swap is active, so the volume is not opened: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		if f := strings.Fields(line); len(f) > 0 {
			return fmt.Errorf("swap is active (%s), so the volume is not opened: its keys would be "+
				"held where memory can be written to a disk", f[0])
		}
	}
	return nil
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
