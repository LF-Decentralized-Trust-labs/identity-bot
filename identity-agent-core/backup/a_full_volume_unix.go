//go:build !windows

package backup

import (
	"errors"
	"syscall"
)

// volumeIsFull is whether err is the operating system saying the volume, or
// the quota on it, has no room left.
func volumeIsFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// errAFullVolume is the error volumeIsFull knows, for what stands in for a
// full volume in tests.
var errAFullVolume error = syscall.ENOSPC
