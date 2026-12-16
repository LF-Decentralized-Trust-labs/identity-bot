//go:build linux

package storage

import (
	"path/filepath"
	"testing"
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
	if held, err := allocated(path); err != nil || held < 16*mib {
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
