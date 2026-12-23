//go:build windows

package backup

import (
	"errors"
	"syscall"
)

// Windows' codes for a volume with no room left.
const (
	errorHandleDiskFull syscall.Errno = 39
	errorDiskFull       syscall.Errno = 112
)

// volumeIsFull is whether err is the operating system saying the volume has
// no room left.
func volumeIsFull(err error) bool {
	return errors.Is(err, errorDiskFull) || errors.Is(err, errorHandleDiskFull)
}

// errAFullVolume is the error volumeIsFull knows, for what stands in for a
// full volume in tests.
var errAFullVolume error = errorDiskFull
