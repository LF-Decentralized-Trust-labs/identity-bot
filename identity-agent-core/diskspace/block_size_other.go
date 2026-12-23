//go:build !linux && !windows

package diskspace

import "syscall"

// blockBytes is the size of the blocks st's counts are in: f_bsize here, where
// there is no f_frsize.
func blockBytes(st *syscall.Statfs_t) int64 { return int64(st.Bsize) }
