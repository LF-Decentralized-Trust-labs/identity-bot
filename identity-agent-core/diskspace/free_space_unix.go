//go:build !windows

package diskspace

import "syscall"

// FreeBytes is the space free to this process on the file system holding dir.
//
// Split by platform because syscall.Statfs does not exist on Windows, and
// Windows is one of the platforms this runs on. Without the split the whole
// module failed to build there — the failure was invisible on a Unix machine,
// which is where it was written.
func FreeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
