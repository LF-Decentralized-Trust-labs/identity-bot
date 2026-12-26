package secureenclave

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Where its folder cannot be searched, whether a root seed is stored is not known, and
// one is taken to be.
func TestWhereItCannotBeToldASeedIsTakenToBeStored(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder nobody may search cannot be made here")
	}
	dir := t.TempDir()
	if ARootSeedIsStored(dir) {
		t.Error("one is said to be stored where none is")
	}
	folder := filepath.Join(dir, "secureenclave")
	if err := os.Mkdir(folder, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
	if !ARootSeedIsStored(dir) {
		t.Error("none is said to be stored where that cannot be told")
	}
}
