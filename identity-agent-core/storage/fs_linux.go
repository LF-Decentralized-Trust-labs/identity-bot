//go:build linux

package storage

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// space is the volume's size and its free room. Free counts every free block,
// the ones ext4 keeps for root included: the Identity Agent runs as root, so
// those blocks are no reserve for it.
func space(dir string) (Space, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return Space{}, fmt.Errorf("could not read the data volume's free space: %w", err)
	}
	bs := int64(st.Bsize)
	return Space{Total: int64(st.Blocks) * bs, Free: int64(st.Bfree) * bs}, nil
}

// allocated is how much of the volume the reserve holds: its blocks within its
// length. Its blocks alone would count the filesystem's own bookkeeping for a
// file in many pieces, so a reserve at its target would seem a little over it
// and be cut back to the same length every time it is looked at; its length
// alone would count a hole a failed fallocate left.
func allocated(path string) (int64, error) {
	var st unix.Stat_t
	err := unix.Stat(path, &st)
	if errors.Is(err, unix.ENOENT) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("could not read the reserve: %w", err)
	}
	if held := st.Blocks * 512; held < st.Size {
		return held, nil
	}
	return st.Size, nil
}

// resizeReserve makes the reserve hold want bytes: fallocate to grow it, so
// the blocks are the file's and nobody else's, and truncate to give them back.
func resizeReserve(path string, held, want int64) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("could not open the reserve: %w", err)
	}
	defer f.Close()
	if want > held {
		if err := unix.Fallocate(int(f.Fd()), 0, 0, want); err != nil {
			// A partly made reserve is still a reserve; Step sizes it again
			// next time.
			return fmt.Errorf("could not make the reserve %d bytes: %w", want, err)
		}
	} else if err := f.Truncate(want); err != nil {
		return fmt.Errorf("could not give back the reserve's room: %w", err)
	}
	return f.Sync()
}
