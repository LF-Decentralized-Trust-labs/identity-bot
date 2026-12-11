package volume

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

// A format destroys whatever a volume holds, so seal formats only a blank
// device: one whose whole header region, the first 16 MiB this software would
// write, is zero. A device carrying a LUKS magic goes to the header check and
// is opened only if it passes; anything else is refused. In every case but a
// blank device, nothing is written.

func formatsNothing(t *testing.T, h *host, before []byte, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("seal went ahead")
	}
	if h.formats != 0 || len(h.opened) != 0 {
		t.Fatal("the device was formatted or opened")
	}
	if !bytes.Equal(before, h.contents(t)) {
		t.Fatal("the device was changed")
	}
}

func writeAt(t *testing.T, device string, b []byte, at int64) {
	t.Helper()
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
}

// A device that cannot be read is not guessed at.
func TestADeviceThatCannotBeReadFormatsNothing(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	dir := t.TempDir() // a directory: it opens, and reading it fails
	err := seal([]string{dir})
	if err == nil {
		t.Fatal("seal went ahead on a device it could not read")
	}
	if h.formats != 0 || len(h.opened) != 0 {
		t.Fatal("the device was formatted or opened")
	}
}

func TestADeviceTooSmallForTheVolumeFormatsNothing(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := os.Truncate(h.device, luks2.DataOffset); err != nil {
		t.Fatal(err)
	}
	before := h.contents(t)
	err := seal([]string{h.device})
	formatsNothing(t, h, before, err)
	if !strings.Contains(err.Error(), "too small") {
		t.Errorf("the refusal does not say the device is too small:\n%v", err)
	}
}

// A LUKS magic at the start or where a LUKS2 secondary header sits (on-disk
// format table 1), on an otherwise empty region, is a header to check, and it
// fails the check: it is neither formatted nor opened.
func TestADeviceCarryingALUKSHeaderIsNotFormatted(t *testing.T) {
	for _, c := range []struct {
		name  string
		at    int64
		magic []byte
	}{
		{"primary header", 0, luksPrimaryMagic},
		{"secondary header at 16 KiB", 0x4000, luksSecondaryMagic},
		{"secondary header at 4 MiB", 0x400000, luksSecondaryMagic},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := sealedHost(t)
			launch(t, 0xA1)
			writeAt(t, h.device, c.magic, c.at)
			before := h.contents(t)
			err := seal([]string{h.device})
			formatsNothing(t, h, before, err)
			if !errors.Is(err, luks2.ErrNotOurs) {
				t.Errorf("the refusal does not say the device does not carry this software's volume:\n%v", err)
			}
		})
	}
}

// A device that is not blank and carries no LUKS magic is not formatted: data
// of another kind, or a volume whose magics are zero.
func TestADeviceThatIsNotBlankIsNotFormatted(t *testing.T) {
	for _, c := range []struct {
		name  string
		write func(t *testing.T, device string)
	}{
		{"one byte inside the header region", func(t *testing.T, device string) {
			writeAt(t, device, []byte{1}, luks2.DataOffset-1)
		}},
		{"a filesystem's superblock", func(t *testing.T, device string) {
			writeAt(t, device, []byte{0x53, 0xEF}, 1024+0x38)
		}},
		{"this software's volume with its magics zeroed", func(t *testing.T, device string) {
			hdr := luks2test.New(t, bytes.Repeat([]byte{0xA1}, 32))
			copy(hdr.Region[0:6], make([]byte, 6))
			copy(hdr.Region[luks2.HeaderSize:luks2.HeaderSize+6], make([]byte, 6))
			writeAt(t, device, hdr.Region, 0)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := sealedHost(t)
			launch(t, 0xA1)
			c.write(t, h.device)
			before := h.contents(t)
			err := seal([]string{h.device})
			formatsNothing(t, h, before, err)
			if !strings.Contains(err.Error(), "is not blank and does not carry a volume this software made") {
				t.Errorf("the refusal does not say what the device is:\n%v", err)
			}
		})
	}
}

// A blank device is formatted, whatever lies after the header region.
func TestABlankDeviceIsFormatted(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	writeAt(t, h.device, []byte("after the header region"), luks2.DataOffset)
	if err := seal([]string{h.device}); err != nil {
		t.Fatalf("a blank device was not formatted: %v", err)
	}
	if h.formats != 1 {
		t.Fatalf("formatted %d times, want 1", h.formats)
	}
}

// The purpose is part of what every volume's key is derived from.
func TestTheVolumeAsksForTheCurrentPurpose(t *testing.T) {
	if volumeKeyPurpose != "tenant-data-volume-v2" {
		t.Fatalf("the volume key purpose is %q; changing it closes every sealed volume", volumeKeyPurpose)
	}
}
