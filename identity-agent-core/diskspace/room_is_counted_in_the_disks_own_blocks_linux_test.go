package diskspace

import (
	"syscall"
	"testing"
)

// A file system that would rather be read in pieces larger than its blocks
// does not have its size or its room overstated.
func TestRoomIsCountedInTheFileSystemsOwnBlocks(t *testing.T) {
	st := syscall.Statfs_t{Frsize: 512, Bsize: 128 << 10, Blocks: 100, Bfree: 40, Bavail: 30}
	want := Room{Total: 100 * 512, Free: 40 * 512, Available: 30 * 512}
	if got := roomOf(&st); got != want {
		t.Fatalf("100 blocks of 512 bytes, 40 free and 30 for everybody, are read as %+v", got)
	}
}
