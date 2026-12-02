package volume

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

// A sealed volume opens for the launch that sealed it and for no other, from a
// header this software checked, and a launch that cannot open it says so
// truthfully and tries nothing else.
//
// seal runs for real here. What stands in: the launch's key (launchKey), since
// no test machine has the processor that derives it; the format (formatVolume),
// written by luks2test the way cryptsetup writes it; the activation, the
// mapping check and its record, which need the kernel; the list of active swap
// areas; and mkfs, as a shell script. Real cryptsetup is exercised by the luks2
// package's test and by TestOwnerRecoveryAgainstARealVolume.

// host is what a test sees of one machine's volume commands.
type host struct {
	device    string
	formatted *luks2test.Header
	formats   int
	opened    []openCall
	mkfs      string
	record    []opened
	openErr   error
	checkErr  error
	closed    []string
	swaps     string
}

type openCall struct {
	region, volumeKey []byte
	device, name      string
}

// sealedHost stands a machine with a blank data device of 18 MiB, and returns
// what it records.
func sealedHost(t *testing.T) *host {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in cryptsetup is a POSIX shell script")
	}
	h := &host{}
	bin := t.TempDir()
	h.mkfs = filepath.Join(bin, "mkfs-calls")
	for name, body := range map[string]string{
		"mkfs.ext4": "#!/bin/sh\necho \"$@\" >> " + h.mkfs + "\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	h.device = filepath.Join(t.TempDir(), "vdb")
	if err := os.WriteFile(h.device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(h.device, 18<<20); err != nil {
		t.Fatal(err)
	}

	h.swaps = filepath.Join(t.TempDir(), "swaps")
	if err := os.WriteFile(h.swaps, []byte("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pf, pa, pc, pr, pcl, ps := formatVolume, activate, checkOpened, recordOpened, closeMapping, procSwaps
	procSwaps = h.swaps
	closeMapping = func(name string) error { h.closed = append(h.closed, name); return nil }
	formatVolume = func(device string, key []byte) error {
		h.formats++
		h.formatted = luks2test.New(t, key)
		return writeRegion(device, h.formatted.Region)
	}
	activate = func(region, volumeKey []byte, device, name string) error {
		h.opened = append(h.opened, openCall{bytes.Clone(region), bytes.Clone(volumeKey), device, name})
		return h.openErr
	}
	checkOpened = func(name, device string, hdr *luks2.Header) (opened, error) {
		if h.checkErr != nil {
			return opened{}, h.checkErr
		}
		return opened{mapping: "253:0", uuid: "CRYPT-LUKS2-" + strings.ReplaceAll(hdr.UUID, "-", "") + "-" + name}, nil
	}
	recordOpened = func(o opened) error { h.record = append(h.record, o); return nil }
	t.Cleanup(func() {
		formatVolume, activate, checkOpened, recordOpened, closeMapping, procSwaps = pf, pa, pc, pr, pcl, ps
	})
	return h
}

func writeRegion(device string, region []byte) error {
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt(region, 0)
	return err
}

func (h *host) contents(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(h.device)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *host) mkfsCalls(t *testing.T) int {
	t.Helper()
	b, _ := os.ReadFile(h.mkfs)
	return strings.Count(string(b), "\n")
}

// launch stands in for the key a launch derives, and counts how often it is
// asked.
func launch(t *testing.T, key byte) *int {
	t.Helper()
	asked := 0
	prev := launchKey
	launchKey = func() ([]byte, error) {
		asked++
		return bytes.Repeat([]byte{key}, 32), nil
	}
	t.Cleanup(func() { launchKey = prev })
	return &asked
}

// The first boot formats a blank device, checks what it formatted and opens it
// with the key unwrapped from that checked copy; the next boot opens it the
// same way and makes no filesystem.
func TestTheSameLaunchOpensTheVolumeItSealed(t *testing.T) {
	h := sealedHost(t)
	asked := launch(t, 0xA1)

	if err := seal([]string{h.device}); err != nil {
		t.Fatalf("first boot could not seal the volume: %v", err)
	}
	if h.formats != 1 || h.mkfsCalls(t) != 1 {
		t.Fatalf("first boot formatted %d times and made %d filesystems, want 1 and 1", h.formats, h.mkfsCalls(t))
	}
	if err := seal([]string{h.device}); err != nil {
		t.Fatalf("the launch that sealed the volume could not open it on the next boot: %v", err)
	}
	if h.formats != 1 || h.mkfsCalls(t) != 1 {
		t.Fatal("the second boot formatted the volume or made a filesystem on it")
	}
	if *asked != 2 {
		t.Fatalf("the launch's key was asked for %d times over two boots, want once per boot", *asked)
	}
	if len(h.opened) != 2 {
		t.Fatalf("opened %d times, want 2", len(h.opened))
	}
	region := h.contents(t)[:luks2.DataOffset]
	for i, o := range h.opened {
		if !bytes.Equal(o.volumeKey, h.formatted.VolumeKey) {
			t.Fatalf("boot %d opened with a key other than the volume key", i+1)
		}
		if !bytes.Equal(o.region, region) {
			t.Fatalf("boot %d opened with a header other than the one it read and checked", i+1)
		}
		if o.device != h.device || o.name != "tenant-data" {
			t.Fatalf("boot %d opened %s as %s", i+1, o.device, o.name)
		}
	}
	if len(h.record) != 2 || !strings.HasPrefix(h.record[0].uuid, "CRYPT-LUKS2-"+strings.ReplaceAll(luks2test.UUID, "-", "")) {
		t.Fatalf("the opened mapping was not recorded as checked: %+v", h.record)
	}
}

// A different measurement or a different launch policy is, to this code, a
// different key from the processor. It must not open the volume, must not
// touch it, and must say why without inviting a reformat.
func TestADifferentLaunchCannotOpenTheVolume(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatal(err)
	}
	before := h.contents(t)

	asked := launch(t, 0xB2)
	err := seal([]string{h.device})
	if err == nil {
		t.Fatal("a different launch opened the volume")
	}
	for _, says := range []string{"derives a different key from the one this volume was sealed with",
		"the processor", "firmware level", "intact", "must not be reformatted",
		"restoring it onto a new machine from its backup"} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("the refusal does not say %q:\n%v", says, err)
		}
	}
	if strings.Contains(err.Error(), "recovery slot") {
		t.Errorf("the refusal mentions a recovery slot the volume does not carry:\n%v", err)
	}
	if *asked != 1 {
		t.Errorf("the refused boot asked for %d keys; it asks for its own once and tries nothing else", *asked)
	}
	if len(h.opened) != 1 {
		t.Error("a launch whose key did not unwrap the launch slot opened the volume")
	}
	if !bytes.Equal(before, h.contents(t)) {
		t.Fatal("the volume was changed by a launch that could not open it")
	}

	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatalf("the sealing launch could no longer open its volume: %v", err)
	}
}

// Where the owners were given a recovery slot, the refusal says the volume
// carries it, and says only that.
func TestARefusedLaunchMentionsTheOwnersRecoverySlot(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatal(err)
	}
	h.formatted.AddRecovery(t, bytes.Repeat([]byte{0x5C}, 32))
	if err := writeRegion(h.device, h.formatted.Region); err != nil {
		t.Fatal(err)
	}

	launch(t, 0xB2)
	err := seal([]string{h.device})
	if err == nil {
		t.Fatal("a different launch opened the volume")
	}
	if !strings.Contains(err.Error(), "also carries its owners' recovery slot") {
		t.Errorf("the refusal does not mention the owners' recovery slot:\n%v", err)
	}
}

// A device that carries a LUKS2 header of any shape but this software's is
// neither opened nor formatted, and is left as it is.
func TestADeviceNotCarryingThisSoftwaresVolumeIsNeitherOpenedNorFormatted(t *testing.T) {
	for _, c := range []struct {
		name   string
		region func(t *testing.T, formatted *luks2test.Header) []byte
	}{
		{"a keyslot area that is not encrypted", func(t *testing.T, f *luks2test.Header) []byte {
			return luks2test.WithAnUnencryptedKeyslot(t, f.Region, luks2test.Random(t, luks2.VolumeKeySize))
		}},
		{"an extra keyslot", func(t *testing.T, f *luks2test.Header) []byte {
			f.AddSlot(t, "2", []byte("another key"), 2*luks2.HeaderSize+luks2test.AreaSize)
			f.Write(t)
			return f.Region
		}},
		{"a requirement set", func(t *testing.T, f *luks2test.Header) []byte {
			f.Obj("config")["requirements"] = []any{"online-reencrypt-v2"}
			f.Write(t)
			return f.Region
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := sealedHost(t)
			launch(t, 0xA1)
			if err := seal([]string{h.device}); err != nil {
				t.Fatal(err)
			}
			if err := writeRegion(h.device, c.region(t, h.formatted)); err != nil {
				t.Fatal(err)
			}
			before := h.contents(t)

			err := seal([]string{h.device})
			if !errors.Is(err, luks2.ErrNotOurs) || !strings.Contains(err.Error(), "neither opened nor formatted") {
				t.Fatalf("want a refusal saying the device does not carry this software's volume, got %v", err)
			}
			if len(h.opened) != 1 || h.formats != 1 {
				t.Fatal("the device was opened or formatted")
			}
			if !bytes.Equal(before, h.contents(t)) {
				t.Fatal("the device was changed")
			}
		})
	}
}

// A failure to activate is not reported as a different launch.
func TestAnActivationFailureIsNotCalledADifferentLaunch(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatal(err)
	}
	h.openErr = errors.New("device busy")
	err := seal([]string{h.device})
	if err == nil {
		t.Fatal("a failed activation was reported as opened")
	}
	if strings.Contains(err.Error(), "derives a different key") {
		t.Errorf("a failed activation was reported as a different key:\n%v", err)
	}
	if !strings.Contains(err.Error(), "must not be reformatted") {
		t.Errorf("the failure does not warn against a reformat:\n%v", err)
	}
	if len(h.record) != 1 {
		t.Error("a mapping that failed to activate was recorded as opened")
	}
}

// The mapping check refuses anything but the one crypt target this boot made.
func TestOnlyTheMappingThisBootMadeIsAccepted(t *testing.T) {
	size := int64(18 << 20)
	good := "0 4096 crypt aes-xts-plain64 :64:logon:cryptsetup:CRYPT-VK-x 0 254:16 32768\n"
	if err := mappingIsTheOneOpened(good, "254:16", size); err != nil {
		t.Fatalf("the mapping this boot made was refused: %v", err)
	}
	hexKey := "0 4096 crypt aes-xts-plain64 " + strings.Repeat("00", 64) + " 0 254:16 32768\n"
	if err := mappingIsTheOneOpened(hexKey, "254:16", size); err != nil {
		t.Fatalf("a mapping with its key in hex was refused: %v", err)
	}
	for name, table := range map[string]string{
		"a linear target":     "0 4096 linear 254:16 32768\n",
		"another cipher":      "0 4096 crypt cipher_null-ecb :64:logon:x 0 254:16 32768\n",
		"a 32-byte key":       "0 4096 crypt aes-xts-plain64 :32:logon:x 0 254:16 32768\n",
		"another device":      "0 4096 crypt aes-xts-plain64 :64:logon:x 0 254:17 32768\n",
		"another offset":      "0 4096 crypt aes-xts-plain64 :64:logon:x 0 254:16 0\n",
		"another length":      "0 2048 crypt aes-xts-plain64 :64:logon:x 0 254:16 32768\n",
		"another IV offset":   "0 4096 crypt aes-xts-plain64 :64:logon:x 8 254:16 32768\n",
		"optional parameters": "0 4096 crypt aes-xts-plain64 :64:logon:x 0 254:16 32768 1 integrity:28:aead\n",
		"two targets":         good + "4096 8 linear 254:16 0\n",
		"no target":           "",
	} {
		if err := mappingIsTheOneOpened(table, "254:16", size); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A mapping the check refuses is closed again before seal returns.
func TestAMappingTheCheckRefusesIsClosed(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	h.checkErr = errors.New("the mapping tenant-data is not the volume this boot opened")
	if err := seal([]string{h.device}); err == nil {
		t.Fatal("a refused mapping was accepted")
	}
	if len(h.closed) != 1 || h.closed[0] != "tenant-data" {
		t.Fatalf("closed %v, want tenant-data", h.closed)
	}
	if len(h.record) != 0 || h.mkfsCalls(t) != 0 {
		t.Fatal("a refused mapping was recorded or given a filesystem")
	}
}

// With any swap area active, nothing is derived, opened or formatted.
func TestNothingIsOpenedWhileSwapIsActive(t *testing.T) {
	h := sealedHost(t)
	swaps := "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/vdc                                partition\t1048572\t\t0\t\t-2\n"
	if err := os.WriteFile(h.swaps, []byte(swaps), 0o644); err != nil {
		t.Fatal(err)
	}
	asked := launch(t, 0xA1)
	before := h.contents(t)
	err := seal([]string{h.device})
	if *asked != 0 {
		t.Fatal("the launch key was derived while swap was active")
	}
	if err == nil || !strings.Contains(err.Error(), "swap is active (/dev/vdc)") {
		t.Fatalf("want a refusal naming the active swap, got %v", err)
	}
	if h.formats != 0 || len(h.opened) != 0 || !bytes.Equal(before, h.contents(t)) {
		t.Fatal("the volume was formatted, opened or changed while swap was active")
	}
}

// Adding the owners' recovery slot derives nothing while swap is active.
func TestNoRecoverySlotIsAddedWhileSwapIsActive(t *testing.T) {
	h := sealedHost(t)
	launch(t, 0xA1)
	if err := seal([]string{h.device}); err != nil {
		t.Fatal(err)
	}
	swaps := "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/vdc                                partition\t1048572\t\t0\t\t-2\n"
	if err := os.WriteFile(h.swaps, []byte(swaps), 0o644); err != nil {
		t.Fatal(err)
	}
	asked := launch(t, 0xA1)
	before := h.contents(t)
	_, pub := ownerKey(t)
	err := addOwnerRecoveryCommand([]string{h.device, pub})
	if err == nil || !strings.Contains(err.Error(), "swap is active (/dev/vdc)") {
		t.Fatalf("want a refusal naming the active swap, got %v", err)
	}
	if *asked != 0 {
		t.Fatal("the launch key was derived while swap was active")
	}
	if !bytes.Equal(before, h.contents(t)) {
		t.Fatal("the volume was changed while swap was active")
	}
}
