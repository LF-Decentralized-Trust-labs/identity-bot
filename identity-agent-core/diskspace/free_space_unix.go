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
	r, err := RoomAt(dir)
	return r.Available, err
}

// Room is a file system's size and what is free on it, in bytes. Free counts
// every free block, Available only those a process that is not root may use:
// ext4 keeps some back for root.
type Room struct {
	Total, Free, Available int64
}

// RoomAt is the room on the file system holding dir.
func RoomAt(dir string) (Room, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return Room{}, err
	}
	return roomOf(&st), nil
}

func roomOf(st *syscall.Statfs_t) Room {
	bs := blockBytes(st)
	return Room{Total: int64(st.Blocks) * bs, Free: int64(st.Bfree) * bs, Available: int64(st.Bavail) * bs}
}
