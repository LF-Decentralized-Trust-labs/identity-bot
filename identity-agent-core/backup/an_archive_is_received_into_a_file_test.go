package backup

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// An archive that fits is kept, though less room is left at its end than one
// step between two looks at it. One that does not fit is stopped when it has
// reached the reserve, and nothing of it stays, although its size was not said.
func TestAnArchiveIsStoppedOnlyWhereItReachesTheReserve(t *testing.T) {
	const reserve, room = 1 << 30, 29 << 20
	svc, root := serviceWithOffer(t, Offer{Accepting: true, AcceptingNewIdentities: true, ReserveBytes: reserve})
	received := func() (files int, size int64) {
		_ = filepath.WalkDir(filepath.Join(root, "backup_receive"), func(_ string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if fi, err := d.Info(); err == nil {
					files, size = files+1, size+fi.Size()
				}
			}
			return nil
		})
		return files, size
	}
	old := freeBytes
	t.Cleanup(func() { freeBytes = old })
	freeBytes = func(string) (int64, error) {
		_, size := received()
		return reserve + room - size, nil
	}
	const aid = "EKfriend000000000000000000000000000000000001"
	arriving := func(n int64) io.Reader { return io.LimitReader(bytes.NewReader(make([]byte, 80<<20)), n) }

	path, err := svc.ReceiveArchiveFrom(aid, 0, arriving(70<<20))
	var refused *RefusedToHold
	if files, _ := received(); !errors.As(err, &refused) || files != 0 {
		t.Fatalf("one of 70 MiB with room for 29: kept as %q, %v, %d files", path, err, files)
	}
	for _, size := range []int64{18 << 20, 0} {
		path, err := svc.ReceiveArchiveFrom(aid, size, arriving(18<<20))
		if err != nil {
			t.Fatalf("one of 18 MiB with room for 29, its size given as %d: %v", size, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}
