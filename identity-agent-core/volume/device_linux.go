//go:build linux

package volume

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// isMemoryBacked refuses a directory that is not on tmpfs or ramfs: a checked
// header copy belongs in the guest's memory, never on a disk.
func isMemoryBacked(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("could not tell what %s is on: %w", dir, err)
	}
	if st.Type != unix.TMPFS_MAGIC && st.Type != unix.RAMFS_MAGIC {
		return fmt.Errorf("%s is not in memory, so no header copy is written there", dir)
	}
	return nil
}

// deviceNumber is a block device's major:minor.
func deviceNumber(path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return "", fmt.Errorf("could not read %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return "", fmt.Errorf("%s is not a block device", path)
	}
	return fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))), nil
}

// mountedFrom refuses unless mountPoint is the root of a filesystem mounted
// from the block device at device.
func mountedFrom(mountPoint, device string) error {
	want, err := deviceNumber(device)
	if err != nil {
		return err
	}
	var st, parent unix.Stat_t
	if err := unix.Stat(mountPoint, &st); err != nil {
		return fmt.Errorf("could not read %s: %w", mountPoint, err)
	}
	if got := fmt.Sprintf("%d:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev))); got != want {
		return fmt.Errorf("%s is not on %s (it is on device %s, not %s)", mountPoint, device, got, want)
	}
	if err := unix.Stat(mountPoint+"/..", &parent); err != nil {
		return fmt.Errorf("could not read the parent of %s: %w", mountPoint, err)
	}
	if parent.Dev == st.Dev {
		return fmt.Errorf("%s is on %s but is not where it is mounted", mountPoint, device)
	}
	return nil
}

func deviceSize(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Seek(0, io.SeekEnd)
}

// lockDevice holds an exclusive lock on the data device until the returned
// function is called, so two of this binary's commands (sealing the volume,
// adding the owners' recovery slot) never change its header at once.
func lockDevice(device string) (func(), error) {
	f, err := os.Open(device)
	if err != nil {
		return nil, fmt.Errorf("could not open %s to lock it: %w", device, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("could not lock %s: %w", device, err)
	}
	return func() { unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
}
