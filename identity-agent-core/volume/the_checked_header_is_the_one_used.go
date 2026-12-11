package volume

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"identity-agent-core/secureenclave"
	"identity-agent-core/volume/luks2"
)

// The data device is not trusted. Everything this software does with the
// volume's header starts from a copy read into memory and checked
// (luks2.Check), and goes on from that copy: the volume is opened with it, a
// keyslot is added to it, and only a copy that passes the check again is
// written back to the device.

// readCheckedHeader reads the volume header from device and checks it.
func readCheckedHeader(device string) (*luks2.Header, error) {
	f, err := os.Open(device)
	if err != nil {
		return nil, fmt.Errorf("could not read the volume at %s: %w", device, err)
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("could not tell the size of %s: %w", device, err)
	}
	hdr, err := luks2.Read(f, size)
	if err != nil {
		if fixed, ferr := matchTheCopies(device); ferr != nil {
			return nil, fmt.Errorf("%w; and its two header copies could not be made to match: %v", err, ferr)
		} else if fixed != nil {
			hdr, err = fixed, nil
		}
	}
	if errors.Is(err, luks2.ErrNotOurs) {
		return nil, fmt.Errorf("%s does not carry a volume this software made, so it is neither "+
			"opened nor formatted, and its contents are left as they are: %w", device, err)
	}
	return hdr, err
}

// matchTheCopies settles a header whose two copies differ, or one of which is
// torn, as cryptsetup would (luks2.MatchingCopies): where the copy it would use
// passes the check with the other made from it, that other copy alone is
// written, and the checked header returned. Otherwise nothing is written and
// it returns nil. Nothing is written that the check has not accepted: the host
// could have written the same bytes itself.
func matchTheCopies(device string) (*luks2.Header, error) {
	region, err := readHeaderRegion(device)
	if err != nil {
		return nil, nil
	}
	fixed, at, err := luks2.MatchingCopies(region)
	if err != nil || at < 0 {
		return nil, err
	}
	hdr, err := luks2.Check(fixed)
	if err != nil {
		return nil, nil
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.WriteAt(fixed[at:at+luks2.HeaderSize], int64(at)); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	return hdr, nil
}

// headerCopyDir is where a checked header is written for cryptsetup to use.
// It must be memory, inside the guest: /run/cryptsetup is the one place on
// /run both the volume commands and the sandboxed Identity Agent may write.
var headerCopyDir = "/run/cryptsetup"

// withHeaderCopy writes region to a new file in memory, runs use on it, and
// removes it.
func withHeaderCopy(region []byte, use func(path string) error) error {
	if err := isMemoryBacked(headerCopyDir); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(headerCopyDir, "checked-header-")
	if err != nil {
		return fmt.Errorf("could not make a place for the checked header: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "header")
	if err := os.WriteFile(path, region, 0o600); err != nil {
		return fmt.Errorf("could not write the checked header: %w", err)
	}
	return use(path)
}

// activate opens the volume from its checked header copy with the volume key,
// so cryptsetup reads no keyslot and no header from the device. A test in this
// package stands another in its place.
var activate = func(region, volumeKey []byte, device, name string) error {
	return withHeaderCopy(region, func(header string) error {
		return runWithKeys([][]byte{volumeKey}, "cryptsetup", "open", "--type", "luks2",
			"--header", header, "--volume-key-file", "/dev/fd/3", device, name)
	})
}

// runWithKeys runs a command with each key on its own pipe, as /dev/fd/3,
// /dev/fd/4 and so on: never an argument, which every process can read, and
// never a file.
func runWithKeys(keys [][]byte, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	for _, key := range keys {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		defer r.Close()
		go func(w *os.File, key []byte) {
			w.Write(key)
			w.Close()
		}(w, key)
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// opened is the mapping this boot made: its device number and its
// device-mapper UUID.
type opened struct{ mapping, uuid string }

// checkOpened confirms that the mapping named name is the one this boot just
// made from the checked header: a single crypt target with the header's
// cipher and a 64-byte key, IV offset 0, over the data device from the data
// segment's offset to the device's end, with no optional parameters; and that
// its device-mapper UUID names the header's UUID. A test in this package
// stands another in its place.
var checkOpened = func(name, device string, hdr *luks2.Header) (opened, error) {
	out, err := exec.Command("dmsetup", "table", name).Output()
	if err != nil {
		return opened{}, fmt.Errorf("could not read the mapping %s: %w", name, err)
	}
	backing, err := deviceNumber(device)
	if err != nil {
		return opened{}, err
	}
	size, err := deviceSize(device)
	if err != nil {
		return opened{}, err
	}
	if err := mappingIsTheOneOpened(string(out), backing, size); err != nil {
		return opened{}, fmt.Errorf("the mapping %s is not the volume this boot opened: %w", name, err)
	}
	mapping, err := deviceNumber("/dev/mapper/" + name)
	if err != nil {
		return opened{}, err
	}
	uuid, err := os.ReadFile(filepath.Join("/sys/dev/block", mapping, "dm", "uuid"))
	if err != nil {
		return opened{}, fmt.Errorf("could not read the mapping's UUID: %w", err)
	}
	want := "CRYPT-LUKS2-" + strings.ReplaceAll(hdr.UUID, "-", "") + "-" + name
	if got := strings.TrimSpace(string(uuid)); got != want {
		return opened{}, fmt.Errorf("the mapping %s's UUID is %q, want %q", name, got, want)
	}
	return opened{mapping: mapping, uuid: want}, nil
}

// mappingIsTheOneOpened checks one line of "dmsetup table" output (the kernel's
// dm-crypt table format) against the volume this boot opened.
func mappingIsTheOneOpened(table, backing string, deviceSize int64) error {
	lines := strings.Split(strings.TrimSpace(table), "\n")
	if len(lines) != 1 {
		return fmt.Errorf("it has %d targets, want 1", len(lines))
	}
	f := strings.Fields(lines[0])
	// start length crypt cipher key iv_offset device offset [#opt_params params...]
	if len(f) != 8 {
		return fmt.Errorf("its table has %d fields, want 8 and no optional parameters", len(f))
	}
	wantLen := strconv.FormatInt((deviceSize-luks2.DataOffset)/512, 10)
	switch {
	case f[0] != "0" || f[1] != wantLen:
		return fmt.Errorf("it covers sectors %s+%s, want 0+%s", f[0], f[1], wantLen)
	case f[2] != "crypt":
		return fmt.Errorf("its target is %q, want crypt", f[2])
	case f[3] != luks2.Cipher:
		return fmt.Errorf("its cipher is %q, want %s", f[3], luks2.Cipher)
	case !keyOfSize(f[4], luks2.VolumeKeySize):
		return fmt.Errorf("its key is not %d bytes", luks2.VolumeKeySize)
	case f[5] != "0":
		return fmt.Errorf("its IV offset is %s, want 0", f[5])
	case f[6] != backing:
		return fmt.Errorf("it is over device %s, want %s", f[6], backing)
	case f[7] != strconv.Itoa(luks2.DataOffset/512):
		return fmt.Errorf("it starts at sector %s, want %d", f[7], luks2.DataOffset/512)
	}
	return nil
}

// keyOfSize reads a dm-crypt key field: a key held in the kernel keyring
// (":<size>:logon:<description>") or the key in hex.
func keyOfSize(field string, size int) bool {
	if strings.HasPrefix(field, ":") {
		parts := strings.SplitN(field[1:], ":", 3)
		return len(parts) == 3 && parts[0] == strconv.Itoa(size) && parts[1] == "logon"
	}
	return len(field) == 2*size
}

// closeMapping closes a mapping this boot opened and then refused. A test in
// this package stands another in its place.
var closeMapping = func(name string) error {
	if out, err := exec.Command("cryptsetup", "close", name).CombinedOutput(); err != nil {
		return fmt.Errorf("cryptsetup close: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// recordOpened records, for the Identity Agent, which mapping this boot opened
// and checked, so its data directory can be held to that one mapping
// (secureenclave's storage check). A test in this package stands another in
// its place.
var recordOpened = func(o opened) error { return secureenclave.RecordSealedVolume(o.mapping, o.uuid) }

// writeBackHeader writes a checked header region to the device, keyslot area
// first, then the secondary header, then the primary, each synced before the
// next, and reads it back to confirm.
func writeBackHeader(device string, region []byte) error {
	if _, err := luks2.Check(region); err != nil {
		return fmt.Errorf("the header to be written did not pass the check: %w", err)
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("could not open %s to write its header: %w", device, err)
	}
	defer f.Close()
	for _, part := range [][2]int{
		{2 * luks2.HeaderSize, luks2.DataOffset},
		{luks2.HeaderSize, 2 * luks2.HeaderSize},
		{0, luks2.HeaderSize},
	} {
		if _, err := f.WriteAt(region[part[0]:part[1]], int64(part[0])); err != nil {
			return fmt.Errorf("could not write the header to %s: %w", device, err)
		}
		if err := f.Sync(); err != nil {
			return fmt.Errorf("could not write the header to %s: %w", device, err)
		}
	}
	back := make([]byte, len(region))
	if _, err := f.ReadAt(back, 0); err != nil || !bytes.Equal(back, region) {
		return fmt.Errorf("the header read back from %s is not the one written", device)
	}
	return nil
}
