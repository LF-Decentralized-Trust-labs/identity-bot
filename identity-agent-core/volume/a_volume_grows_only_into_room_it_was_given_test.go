package volume

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The host grows a stopped machine's volume file; the guest then grows its
// filesystem into the room, online, and only into the room. These tests hold
// the decision (planGrow) to that, on superblocks read by dumpe2fs from real
// filesystems made by mke2fs 1.47.2 (testdata), and the command (grow) to
// acting on the decision and nothing else.

func superblock(t *testing.T, name string) fsFacts {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := parseSuperblock(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	mib = int64(1) << 20
	gib = int64(1) << 30
)

func TestTheSuperblockIsReadAsDumpe2fsPrintsIt(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-1k-blocks.txt")
	if f.blockSize != 1024 || f.blockCount != 262144 || f.firstBlock != 1 || f.blocksPerGroup != 8192 ||
		f.reservedGDT != 256 || f.descSize != 64 || f.state != "clean" ||
		!f.features["resize_inode"] || !f.features["64bit"] || f.features["meta_bg"] {
		t.Fatalf("read %+v", f)
	}
	if f.bytes() != 256*mib {
		t.Fatalf("a 256 MiB filesystem read as %d bytes", f.bytes())
	}
}

func TestASuperblockMissingAFieldIsRefused(t *testing.T) {
	b, err := os.ReadFile("testdata/dumpe2fs-256m-4k-blocks.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Block size", "Block count", "First block", "Blocks per group", "Filesystem features", "Filesystem state"} {
		var kept []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, field+":") {
				kept = append(kept, l)
			}
		}
		if _, err := parseSuperblock(strings.Join(kept, "\n")); err == nil {
			t.Errorf("a superblock without %q was accepted", field)
		}
	}
}

// A filesystem made at 256 MiB with 1 KiB blocks keeps room for 256 more
// descriptor blocks, so it grows online to 32 GiB and a little, never past it:
// 258 descriptor blocks of 16 groups of 8 MiB, after the first block.
func TestASmallFilesystemWithSmallBlocksGrowsOnlineToItsOwnLimit(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-1k-blocks.txt")
	if got, want := f.onlineLimitBlocks(), int64(1+258*16*8192); got != want {
		t.Fatalf("limit %d blocks, want %d", got, want)
	}
	p := planGrow(2*gib, f)
	if p.refuse != "" || p.toBlocks != 2*gib/1024 {
		t.Fatalf("to 2 GiB: %+v", p)
	}
	p = planGrow(64*gib, f)
	if p.refuse != "" || p.toBlocks != f.onlineLimitBlocks() || !strings.Contains(p.why, "by restore") {
		t.Fatalf("to 64 GiB: %+v, want the limit and why", p)
	}
	// A grow turns reserved descriptor blocks into used ones, so at the
	// limit all 258 are used and none is reserved.
	at := f
	at.blockCount = f.onlineLimitBlocks()
	at.reservedGDT = 0
	if p := planGrow(64*gib, at); p.refuse != "" || p.toBlocks != 0 {
		t.Fatalf("a filesystem at its limit: %+v, want nothing to do", p)
	}
}

func TestAFilesystemWith4KiBBlocksGrowsToTheDefaultsAndFar(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-4k-blocks.txt")
	for _, size := range []int64{2 * gib, 4 * gib, 16 * gib, 256 * gib} {
		p := planGrow(size, f)
		if p.refuse != "" || p.toBlocks != size/4096 {
			t.Fatalf("to %d: %+v", size, p)
		}
	}
}

func TestOnlyRoomOfMoreThanAMebibyteIsGrownInto(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-4k-blocks.txt")
	for _, size := range []int64{256 * mib, 256*mib + 4096, 257 * mib} {
		if p := planGrow(size, f); p.refuse != "" || p.toBlocks != 0 {
			t.Fatalf("device %d: %+v, want nothing to do", size, p)
		}
	}
	if p := planGrow(257*mib+4096, f); p.toBlocks != (257*mib+4096)/4096 {
		t.Fatalf("just past a mebibyte: %+v", p)
	}
}

// A device smaller than its filesystem means somebody shrank it. Nothing is
// done: the filesystem runs past its device, and ext4 refuses to mount it.
func TestADeviceSmallerThanItsFilesystemIsRefused(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-4k-blocks.txt")
	if p := planGrow(128*mib, f); p.refuse == "" || p.toBlocks != 0 {
		t.Fatalf("%+v", p)
	}
}

// The kernel refuses an online grow of a filesystem marked with errors, and
// the refusal says so in words an operator can act on.
func TestAFilesystemMarkedWithErrorsIsRefusedDistinctly(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-4k-blocks.txt")
	for _, state := range []string{"clean with errors", "not clean with errors"} {
		f.state = state
		p := planGrow(2*gib, f)
		if p.toBlocks != 0 || !strings.Contains(p.refuse, "errors") || !strings.Contains(p.refuse, "check") {
			t.Fatalf("state %q: %+v", state, p)
		}
	}
	f.state = "not clean"
	if p := planGrow(2*gib, f); p.refuse != "" || p.toBlocks == 0 {
		t.Fatalf("a mounted filesystem's ordinary state was refused: %+v", p)
	}
}

func TestWithoutReservedRoomOrMetaBGOnlyTheLastDescriptorBlockFills(t *testing.T) {
	f := superblock(t, "dumpe2fs-256m-4k-blocks.txt")
	delete(f.features, "resize_inode")
	// 2 groups, one descriptor block holding 64.
	if got := f.onlineLimitBlocks(); got != 64*32768 {
		t.Fatalf("limit %d", got)
	}
	f.features["meta_bg"] = true
	if got := f.onlineLimitBlocks(); got < 1<<40 {
		t.Fatalf("meta_bg limit %d", got)
	}
	delete(f.features, "64bit")
	if got := f.onlineLimitBlocks(); got != 1<<32-1 {
		t.Fatalf("without 64bit, limit %d", got)
	}
}

// grow, with the commands it runs stood in for.
type growHost struct {
	device  int64
	sb      string
	resized []int64
	said    []string
}

func (h *growHost) install(t *testing.T) {
	t.Helper()
	oldRead, oldResize, oldSay, oldSize, oldMounted := readSuperblock, resize, say, deviceSizeOf, mountedOn
	t.Cleanup(func() {
		readSuperblock, resize, say, deviceSizeOf, mountedOn = oldRead, oldResize, oldSay, oldSize, oldMounted
	})
	mountedOn = func(string, string) error { return nil }
	deviceSizeOf = func(string) (int64, error) { return h.device, nil }
	readSuperblock = func(string) (string, error) { return h.sb, nil }
	resize = func(_ string, blocks int64) error {
		h.resized = append(h.resized, blocks)
		h.sb = strings.Replace(h.sb, "Block count:              262144", fmt.Sprintf("Block count:              %d", blocks), 1)
		return nil
	}
	say = func(format string, a ...interface{}) { h.said = append(h.said, fmt.Sprintf(format, a...)) }
}

func TestGrowResizesOnceToTheDeviceAndSaysSo(t *testing.T) {
	b, err := os.ReadFile("testdata/dumpe2fs-256m-1k-blocks.txt")
	if err != nil {
		t.Fatal(err)
	}
	h := &growHost{device: 2 * gib, sb: string(b)}
	h.install(t)
	if err := grow([]string{"/dev/mapper/tenant-data", "/var/lib/identity-agent"}); err != nil {
		t.Fatal(err)
	}
	if len(h.resized) != 1 || h.resized[0] != 2*gib/1024 {
		t.Fatalf("resized %v", h.resized)
	}
	if !strings.Contains(strings.Join(h.said, "\n"), fmt.Sprint(2*gib)) {
		t.Fatalf("said %q", h.said)
	}
	// The next boot: the filesystem fills its device, so nothing is run.
	h.resized = nil
	if err := grow([]string{"/dev/mapper/tenant-data", "/var/lib/identity-agent"}); err != nil || len(h.resized) != 0 {
		t.Fatalf("second boot: %v, resized %v", err, h.resized)
	}
}

func TestGrowRunsNothingWhenRefused(t *testing.T) {
	b, err := os.ReadFile("testdata/dumpe2fs-256m-1k-blocks.txt")
	if err != nil {
		t.Fatal(err)
	}
	h := &growHost{device: 128 * mib, sb: string(b)}
	h.install(t)
	if err := grow([]string{"/dev/mapper/tenant-data", "/var/lib/identity-agent"}); err == nil {
		t.Fatal("a shrunk device was not refused")
	}
	h.device = 2 * gib
	h.sb = strings.Replace(h.sb, "Filesystem state:         clean", "Filesystem state:         clean with errors", 1)
	if err := grow([]string{"/dev/mapper/tenant-data", "/var/lib/identity-agent"}); err == nil || !strings.Contains(err.Error(), "errors") {
		t.Fatalf("a filesystem with errors: %v", err)
	}
	mountedOn = func(string, string) error { return fmt.Errorf("not mounted") }
	h.sb = string(b)
	if err := grow([]string{"/dev/mapper/tenant-data", "/var/lib/identity-agent"}); err == nil {
		t.Fatal("a filesystem that is not mounted from the mapping was grown")
	}
	if len(h.resized) != 0 {
		t.Fatalf("resized %v", h.resized)
	}
	if err := grow([]string{"/dev/mapper/tenant-data"}); err == nil {
		t.Fatal("a missing argument was accepted")
	}
}
