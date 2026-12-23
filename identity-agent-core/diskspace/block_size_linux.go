package diskspace

import "syscall"

// blockBytes is the size of the blocks st's counts are in. On Linux that is
// f_frsize. f_bsize, the size the file system would rather be read in, is the
// same on ext4 and XFS but may be larger on a FUSE file system.
func blockBytes(st *syscall.Statfs_t) int64 { return int64(st.Frsize) }
