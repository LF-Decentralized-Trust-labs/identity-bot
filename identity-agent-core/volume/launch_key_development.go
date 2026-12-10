//go:build devsealedvolume

package volume

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"identity-agent-core/secureenclave"
	"identity-agent-core/volume/luks2"
)

// A development build seals its data volume with the development key
// (secureenclave.DeriveDevelopmentKey): bound to the development launch policy
// and not to the software, so the next development image opens the volume.
// Its purpose string is its own, so it never equals a production volume key.

// developmentVolumeKeyPurpose names the development volume key. It is part of
// what the key is derived from, so it never changes in place.
const developmentVolumeKeyPurpose = "tenant-data-volume-dev-v1"

// launchKey is the key this launch seals its data volume with. A test in this
// package stands a different launch in its place.
var launchKey = func() ([]byte, error) {
	return secureenclave.DeriveDevelopmentKey(developmentVolumeKeyPurpose)
}

// earlierKey is the key a development volume made before this release is
// sealed with. A test in this package stands another in its place.
var earlierKey = secureenclave.DeriveEarlierDevelopmentVolumeKey

// MOVING A DEVELOPMENT VOLUME MADE BEFORE THIS RELEASE.
//
// Such a volume opens with the earlier key, and its header was formatted with
// benchmarked costs, so the header check refuses it. It is moved once, keeping
// its volume key and so its data, to a header of the shape a new development
// volume has, with the development key in the launch slot. Only a development
// build does this, only on a development launch (the earlier key is refused
// otherwise), only for a volume its development host has labelled as a
// development machine's (luks2.DevelopmentLabel), and the next release removes
// it.
//
// Everything that can refuse is decided before anything is written: the
// label, the layout (the data where, and encrypted how, the new header puts
// it), the volume key (unwrapped here from a keyslot), the new header
// (formatted in memory, checked, its launch slot unwrapped to the same volume
// key), and where the development keyslot will go (clear of the new launch
// slot's area). Then, each step
// synced, and the volume opening with the development key at every point:
//
//  1. If no keyslot clear of the new launch slot's area opens with the
//     development key, one is added there, authorised by the earlier key.
//  2. The new launch slot's area is written; then every other keyslot area
//     but the development keyslot's is cleared (the earlier launch slot's and
//     the owners' recovery slot's material); then the secondary header, then
//     the primary; then the development keyslot's old area is cleared.
//
// A machine stopped between the two header writes is finished by the next
// boot's header read (matchTheCopies): the earlier primary carries a label, so
// the check takes the new secondary and writes the primary from it. Either
// copy opens with the development key, so which one cryptsetup itself would
// take does not matter. The development keyslot's old area that write leaves
// is cleared then (clearMoveLeftovers).
//
// The owners' recovery slot is not carried over: its secret is held only by
// the owners. The Identity Agent adds it again when it next starts, from the
// owners' keys it seals its backups to.

// earlierRun runs cryptsetup on the device with keys on pipes and returns its
// standard output. A test in this package stands another in its place.
var earlierRun = func(keys [][]byte, args ...string) ([]byte, error) {
	cmd := exec.Command("cryptsetup", args...)
	for _, key := range keys {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		go func(w *os.File, key []byte) {
			w.Write(key)
			w.Close()
		}(w, key)
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cryptsetup %s: %w (%s)", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

var errNotLabelled = fmt.Errorf("it does not carry its development host's label, so it is not " +
	"taken for a development machine's volume and is not moved")

// launchArea is the bytes the new header's launch slot occupies.
var launchArea = [2]uint64{2 * luks2.HeaderSize, 2*luks2.HeaderSize + luks2.AreaSize}

func overlaps(a, b [2]uint64) bool { return a[0] < b[1] && b[0] < a[1] }

// unwrapAny tries key on every keyslot clear of the new launch slot's area,
// and returns the volume key and the keyslot that gave it.
func unwrapAny(layout *luks2.EarlierLayout, region, key []byte, clearOfLaunch bool) ([]byte, string) {
	for slot, area := range layout.Areas {
		if clearOfLaunch && overlaps(area, launchArea) {
			continue
		}
		if vk, err := layout.UnwrapEarlier(region, slot, key); err == nil {
			return vk, slot
		}
	}
	return nil, ""
}

// earlierLayout reads the header as cryptsetup reads it, without letting
// cryptsetup change anything on the device.
func earlierLayout(device string) (*luks2.EarlierLayout, []byte, error) {
	meta, err := earlierRun(nil, "luksDump", "--disable-locks", "--dump-json-metadata", device)
	if err != nil {
		return nil, nil, err
	}
	layout, err := luks2.ReadEarlierLayout(meta)
	if err != nil {
		return nil, nil, err
	}
	region, err := readHeaderRegion(device)
	if err != nil {
		return nil, nil, err
	}
	return layout, region, nil
}

// nextFreeArea is where cryptsetup puts a new keyslot's area: the lowest gap
// in the keyslot area that holds it.
func nextFreeArea(layout *luks2.EarlierLayout) [2]uint64 {
	at := uint64(2 * luks2.HeaderSize)
	for {
		next := [2]uint64{at, at + luks2.AreaSize}
		moved := false
		for _, a := range layout.Areas {
			if overlaps(next, a) {
				at = (a[1] + 4095) / 4096 * 4096
				moved = true
			}
		}
		if !moved {
			return next
		}
	}
}

func moveEarlierVolume(device string, key []byte) (bool, error) {
	region, err := readHeaderRegion(device)
	if err != nil || !carriesLUKSMagic(region) {
		return false, nil
	}
	if !luks2.CarriesDevelopmentLabel(region) {
		return false, errNotLabelled
	}
	layout, region, err := earlierLayout(device)
	if err != nil {
		return false, err
	}

	volumeKey, devSlot := unwrapAny(layout, region, key, true)
	var earlier []byte
	if volumeKey == nil {
		if earlier, err = earlierKey(); err != nil {
			return false, err
		}
		defer zero(earlier)
		if volumeKey, _ = unwrapAny(layout, region, earlier, false); volumeKey == nil {
			// Not a volume made before this release, or not this machine's.
			return false, nil
		}
		if overlaps(nextFreeArea(layout), launchArea) {
			return false, fmt.Errorf("the development key's keyslot would lie in the new launch slot's area, so nothing is written")
		}
	}
	defer zero(volumeKey)

	newRegion, err := formatInMemory(volumeKey, key, luks2.HeaderUUID(region))
	if err != nil {
		return false, err
	}
	hdr, err := luks2.Check(newRegion)
	if err != nil {
		return false, fmt.Errorf("the new header did not pass the check: %w", err)
	}
	got, err := luks2.Unwrap(hdr, luks2.LaunchSlot, key)
	if err != nil {
		return false, fmt.Errorf("the new header's launch slot does not open with the development key: %w", err)
	}
	same := subtle.ConstantTimeCompare(got, volumeKey) == 1
	zero(got)
	if !same {
		return false, fmt.Errorf("the new header's launch slot holds another volume key")
	}
	// Step 1.
	if devSlot == "" {
		args := append(append([]string{"luksAddKey"}, luks2.SlotArgs()...),
			"--batch-mode", "--key-file", "/dev/fd/3", device, "/dev/fd/4")
		if _, err := earlierRun([][]byte{earlier, key}, args...); err != nil {
			return false, fmt.Errorf("could not give the volume the development key: %w", err)
		}
		if layout, region, err = earlierLayout(device); err != nil {
			return false, err
		}
		vk, slot := unwrapAny(layout, region, key, true)
		match := vk != nil && subtle.ConstantTimeCompare(vk, volumeKey) == 1
		zero(vk)
		if !match {
			return false, fmt.Errorf("the development key's new keyslot is not clear of the new launch slot's area, " +
				"or holds another volume key; the volume still opens with the earlier key")
		}
		devSlot = slot
	}

	// Step 2.
	if err := writeMovedHeader(device, newRegion, layout, devSlot); err != nil {
		return false, err
	}
	return true, nil
}

// formatInMemory formats a new header for volumeKey with key in the launch
// slot, in a file in memory, and returns its header region.
func formatInMemory(volumeKey, key []byte, uuid string) ([]byte, error) {
	if err := isMemoryBacked(headerCopyDir); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(headerCopyDir, "moved-header-")
	if err != nil {
		return nil, fmt.Errorf("could not make a place for the new header: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "volume")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return nil, err
	}
	if err := os.Truncate(path, luks2.DataOffset+1<<20); err != nil {
		return nil, err
	}
	if _, err := earlierRun([][]byte{volumeKey, key},
		luks2.FormatWithVolumeKeyArgs(path, "/dev/fd/3", "/dev/fd/4", uuid)...); err != nil {
		return nil, fmt.Errorf("could not format the new header: %w", err)
	}
	return readHeaderRegion(path)
}

// stopMoveAfter stops writeMovedHeader after that many writes, as a machine
// that stopped there would; a test in this package sets it. -1 stops nowhere.
var stopMoveAfter = -1

var errMoveStopped = fmt.Errorf("stopped part-way through writing the new header")

// writeMovedHeader writes the new header over the earlier one, in the order
// that keeps the volume open with the development key at every point (see
// above), and reads it back.
func writeMovedHeader(device string, region []byte, layout *luks2.EarlierLayout, devSlot string) error {
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("could not open %s to write its new header: %w", device, err)
	}
	defer f.Close()

	type write struct {
		at   uint64
		data []byte
	}
	var writes []write
	writes = append(writes, write{launchArea[0], region[launchArea[0]:launchArea[1]]})
	devArea := layout.Areas[devSlot]
	// Every byte of the keyslot area outside the new launch slot and the
	// development keyslot is cleared, before the headers that stop naming it.
	for from := launchArea[1]; from < luks2.DataOffset; {
		to := uint64(luks2.DataOffset)
		if from < devArea[0] {
			to = devArea[0]
		} else if from < devArea[1] {
			from = devArea[1]
			continue
		}
		writes = append(writes, write{from, make([]byte, to-from)})
		from = to
	}
	writes = append(writes,
		write{luks2.HeaderSize, region[luks2.HeaderSize : 2*luks2.HeaderSize]},
		write{0, region[0:luks2.HeaderSize]},
	)
	if devArea[0] >= launchArea[1] {
		writes = append(writes, write{devArea[0], make([]byte, devArea[1]-devArea[0])})
	}
	for i, w := range writes {
		if i == stopMoveAfter {
			return errMoveStopped
		}
		if _, err := f.WriteAt(w.data, int64(w.at)); err != nil {
			return fmt.Errorf("could not write the new header to %s at %d: %w", device, w.at, err)
		}
		if err := f.Sync(); err != nil {
			return fmt.Errorf("could not write the new header to %s: %w", device, err)
		}
	}
	want := bytes.Clone(region)
	clear(want[launchArea[1]:])
	back := make([]byte, luks2.DataOffset)
	if _, err := f.ReadAt(back, 0); err != nil {
		return err
	}
	if !bytes.Equal(back, want) {
		return fmt.Errorf("the header read back from %s is not the one written", device)
	}
	return nil
}

// clearMoveLeftovers zeroes whatever is left in the keyslot area outside the
// checked header's keyslots. A move stopped between its two header writes is
// finished by the next header read (matchTheCopies), which knows nothing of
// the development keyslot's old area; this clears it, and anything else an
// earlier header left there. It writes only where a byte is not zero.
func clearMoveLeftovers(device string, hdr *luks2.Header) error {
	var dirty [][2]uint64
	for _, r := range hdr.UnusedKeyslotArea() {
		if !bytes.Equal(hdr.Region[r[0]:r[1]], make([]byte, r[1]-r[0])) {
			dirty = append(dirty, r)
		}
	}
	if len(dirty) == 0 {
		return nil
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, r := range dirty {
		if _, err := f.WriteAt(make([]byte, r[1]-r[0]), int64(r[0])); err != nil {
			return err
		}
		clear(hdr.Region[r[0]:r[1]])
	}
	return f.Sync()
}
