//go:build windows

package diskspace

import (
	"golang.org/x/sys/windows"
)

// FreeBytes is the space free to this process on the file system holding dir.
//
// GetDiskFreeSpaceExW reports the free space available to the calling user,
// which is the number that matters: a quota can leave a volume with room on it
// and none for us.
func FreeBytes(dir string) (int64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var availableToCaller, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &availableToCaller, &total, &free); err != nil {
		return 0, err
	}
	return int64(availableToCaller), nil
}
