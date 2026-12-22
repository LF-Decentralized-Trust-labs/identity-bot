//go:build linux

package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The reserve holds its room as blocks (fallocate), not as a length, and
// gives them back by truncating.
func TestTheReserveHoldsBlocksAndGivesThemBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), ReserveFile)
	if held, err := allocated(path); err != nil || held != 0 {
		t.Fatalf("no reserve yet: %d %v", held, err)
	}
	if err := resizeReserve(path, 0, 16*mib); err != nil {
		t.Skipf("this filesystem cannot preallocate: %v", err)
	}
	// Exactly its length, never the filesystem's bookkeeping on top, so a
	// reserve at its target is left alone.
	if held, err := allocated(path); err != nil || held != 16*mib {
		t.Fatalf("made 16 MiB, holds %d %v", held, err)
	}
	if err := resizeReserve(path, 16*mib, 8*mib); err != nil {
		t.Fatal(err)
	}
	if held, err := allocated(path); err != nil || held > 8*mib+64*1024 {
		t.Fatalf("gave back to 8 MiB, holds %d %v", held, err)
	}
	if sp, err := space(filepath.Dir(path)); err != nil || sp.Total <= 0 || sp.Free < 0 {
		t.Fatalf("space %+v %v", sp, err)
	}
}

// A first look that fails does not switch the keeper off: it looks again, so
// a reserve is made (and later given back) once the volume can be read.
func TestAFirstLookThatFailsIsTriedAgain(t *testing.T) {
	was := Every
	Every = 20 * time.Millisecond
	defer func() { Every = was }()
	base := t.TempDir()
	if err := resizeReserve(filepath.Join(base, "probe"), 0, mib); err != nil {
		t.Skipf("this filesystem cannot preallocate: %v", err)
	}
	dir := filepath.Join(base, "not-yet")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	Keep(ctx, dir, t.Logf)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if held, _ := allocated(filepath.Join(dir, ReserveFile)); held > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no reserve was made after the volume could be read: the keeper stopped at its first failed look")
}
