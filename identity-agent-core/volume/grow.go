package volume

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// grow lets the filesystem on an opened data volume use a device the host has
// made larger.
//
// The host grows a stopped machine's volume file (it never shrinks one). The
// next boot opens the volume exactly as before: the header's data segment is
// "dynamic", so the mapping seal-volume opens covers the whole, larger device,
// and its length check (mappingIsTheOneOpened) expects exactly that. Nothing
// here writes the header or a keyslot. What is left is the filesystem, which
// still has the size it was made with. This grows it, online, on the mounted
// filesystem, with resize2fs: ext4 adds block groups in journaled steps, so a
// crash leaves it whole at the old size or the new one, and the next boot
// finishes the grow.
//
// It runs after the volume is opened and mounted and before the Identity Agent
// starts. It never formats and never shrinks, and a failure here never stops
// the boot: the Identity Agent starts on the size it had. So every refusal is
// said plainly and returned, and the unit that runs this ignores the result.
//
//	identity-agent-core grow-volume /dev/mapper/tenant-data /var/lib/identity-agent
func grow(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: identity-agent-core grow-volume <opened-mapping> <mount-point>")
	}
	mapping, mountPoint := args[0], args[1]

	// Only a filesystem this boot opened and mounted is grown: the mount point
	// must be on the mapping, which seal-volume opened after checking its
	// header (R4). A filesystem that is not mounted is not touched.
	if err := mountedOn(mountPoint, mapping); err != nil {
		return fmt.Errorf("not growing anything: %w", err)
	}
	device, err := deviceSizeOf(mapping)
	if err != nil {
		return fmt.Errorf("not growing anything: could not read the size of %s: %w", mapping, err)
	}
	out, err := readSuperblock(mapping)
	if err != nil {
		return fmt.Errorf("not growing anything: could not read the filesystem on %s: %w", mapping, err)
	}
	fs, err := parseSuperblock(out)
	if err != nil {
		return fmt.Errorf("not growing anything: %w", err)
	}

	p := planGrow(device, fs)
	if p.refuse != "" {
		return fmt.Errorf("the filesystem on %s was not grown: %s", mapping, p.refuse)
	}
	if p.toBlocks == 0 {
		say("grow-volume: nothing to grow (%s)", p.why)
		return nil
	}
	say("grow-volume: growing the filesystem on %s from %d to %d bytes (%s)",
		mapping, fs.bytes(), p.toBlocks*fs.blockSize, p.why)
	if err := resize(mapping, p.toBlocks); err != nil {
		return fmt.Errorf("the filesystem on %s could not be grown, and stays at %d bytes: %w", mapping, fs.bytes(), err)
	}
	after, err := readSuperblock(mapping)
	if err == nil {
		var now fsFacts
		if now, err = parseSuperblock(after); err == nil {
			say("grow-volume: the filesystem on %s is now %d bytes", mapping, now.bytes())
			if now.blockCount != p.toBlocks {
				return fmt.Errorf("resize2fs finished but the filesystem on %s has %d blocks, not %d", mapping, now.blockCount, p.toBlocks)
			}
		}
	}
	return nil
}

// growSlack is how much larger than the filesystem the device must be before
// a grow is worth a resize: less than this is rounding, not a grown volume.
const growSlack = 1 << 20

// fsFacts is what grow needs from an ext4 superblock.
type fsFacts struct {
	blockSize      int64
	blockCount     int64
	firstBlock     int64
	blocksPerGroup int64
	reservedGDT    int64
	descSize       int64
	features       map[string]bool
	state          string
}

func (f fsFacts) bytes() int64 { return f.blockCount * f.blockSize }

// growPlan is what grow decides: refuse (and why), nothing to do, or grow to
// toBlocks.
type growPlan struct {
	refuse   string
	toBlocks int64
	why      string
}

// planGrow decides what to do with a filesystem of the given facts on a
// device of the given size. It is the whole decision, kept apart from the
// commands so every case can be tested.
func planGrow(deviceBytes int64, fs fsFacts) growPlan {
	if fs.blockSize <= 0 || fs.blockCount <= 0 || fs.blocksPerGroup <= 0 {
		return growPlan{refuse: "its superblock does not give a block size, block count and blocks per group"}
	}
	if strings.Contains(fs.state, "error") {
		// The kernel refuses an online grow of a filesystem marked with
		// errors (ext4_resize_begin). Said distinctly: such a volume needs
		// its filesystem checked, which this command never does.
		return growPlan{refuse: fmt.Sprintf("the filesystem is marked as having errors (state %q), so it cannot be grown online; it needs a filesystem check first", fs.state)}
	}
	if fs.bytes() > deviceBytes {
		// The device is smaller than the filesystem: something shrank it.
		// Nothing is written to a filesystem that runs past its device.
		return growPlan{refuse: fmt.Sprintf("the filesystem (%d bytes) is larger than its device (%d bytes); a volume is never shrunk, so this device is not the one the filesystem was made on", fs.bytes(), deviceBytes)}
	}
	if deviceBytes-fs.bytes() <= growSlack {
		return growPlan{why: fmt.Sprintf("the filesystem already fills its device of %d bytes", deviceBytes)}
	}
	want := deviceBytes / fs.blockSize
	limit := fs.onlineLimitBlocks()
	why := fmt.Sprintf("the device is %d bytes", deviceBytes)
	if want > limit {
		want = limit
		why = fmt.Sprintf("the device is %d bytes, and this filesystem grows online only to %d bytes; past that it moves to a fresh volume by restore", deviceBytes, limit*fs.blockSize)
	}
	if want <= fs.blockCount {
		return growPlan{why: fmt.Sprintf("the filesystem is at the most it can grow online, %d bytes", fs.bytes())}
	}
	return growPlan{toBlocks: want, why: why}
}

// onlineLimitBlocks is the largest block count this filesystem can be grown
// to online without converting it to meta_bg, which this design does not rely
// on.
//
// Without meta_bg, every block group's descriptor lives in the group
// descriptor table at the start of the filesystem, and a grow can only add
// descriptor blocks where the filesystem kept room for them: the reserved GDT
// blocks of the resize_inode feature. mke2fs reserves at most blocksize/4 of
// them, so a filesystem made small with 1 KiB blocks grows online to about
// 32 GiB. With meta_bg, descriptors live with their groups and the limit is the
// block number's width. A filesystem without 64bit addresses at most 2^32
// blocks either way.
func (f fsFacts) onlineLimitBlocks() int64 {
	max32 := int64(1)<<32 - 1
	descSize := f.descSize
	if descSize <= 0 {
		descSize = 32
	}
	perBlock := f.blockSize / descSize
	var limit int64
	if f.features["meta_bg"] {
		limit = int64(1)<<48 - 1
	} else {
		groups := (f.blockCount - f.firstBlock + f.blocksPerGroup - 1) / f.blocksPerGroup
		gdt := (groups + perBlock - 1) / perBlock
		room := gdt
		if f.features["resize_inode"] {
			room += f.reservedGDT
		}
		limit = f.firstBlock + room*perBlock*f.blocksPerGroup
	}
	if !f.features["64bit"] && limit > max32 {
		limit = max32
	}
	return limit
}

// parseSuperblock reads the fields grow needs from dumpe2fs -h's output.
func parseSuperblock(out string) (fsFacts, error) {
	f := fsFacts{features: map[string]bool{}}
	num := map[string]*int64{
		"Block size":            &f.blockSize,
		"Block count":           &f.blockCount,
		"First block":           &f.firstBlock,
		"Blocks per group":      &f.blocksPerGroup,
		"Reserved GDT blocks":   &f.reservedGDT,
		"Group descriptor size": &f.descSize,
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if p, ok := num[k]; ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return f, fmt.Errorf("the superblock's %q is %q, not a number", k, v)
			}
			*p = n
			seen[k] = true
			continue
		}
		switch k {
		case "Filesystem features":
			for _, w := range strings.Fields(v) {
				f.features[w] = true
			}
			seen[k] = true
		case "Filesystem state":
			f.state = v
			seen[k] = true
		}
	}
	for _, k := range []string{"Block size", "Block count", "First block", "Blocks per group", "Filesystem features", "Filesystem state"} {
		if !seen[k] {
			return f, fmt.Errorf("the superblock does not say its %q", k)
		}
	}
	return f, nil
}

// mountedOn, deviceSizeOf, readSuperblock, resize and say are what grow
// reads and runs, and where it speaks. A test in this package stands others in their place.
var (
	mountedOn      = mountedFrom
	deviceSizeOf   = deviceSize
	readSuperblock = func(device string) (string, error) {
		out, err := exec.Command("dumpe2fs", "-h", device).Output()
		if err != nil {
			return "", fmt.Errorf("dumpe2fs: %w", err)
		}
		return string(out), nil
	}
	resize = func(device string, blocks int64) error {
		// A count with no unit is in the filesystem's own blocks. The
		// filesystem is mounted, so resize2fs grows it online through the
		// kernel; it never shrinks a mounted one.
		out, err := exec.Command("resize2fs", device, strconv.FormatInt(blocks, 10)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("resize2fs: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	say = func(format string, a ...interface{}) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
)
