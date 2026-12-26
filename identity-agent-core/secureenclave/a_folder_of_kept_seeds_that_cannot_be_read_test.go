package secureenclave

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A folder that cannot be read may hold a kept copy of a root seed, which a change of the
// gate key would leave under the key that goes. So the change is refused before it begins,
// as it is for a copy that cannot be read. A folder that is not there holds none.
func TestAFolderThatCannotBeReadIsNotAnEmptyOne(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder nobody may read cannot be made here")
	}
	t.Cleanup(UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} }))
	t.Cleanup(UseSeedWrapper(fakeWrap{works: true}))
	aCopyIsKeptAt(t, "kept/*.before/aside/*/seed")
	open, seal := xorGate(3)
	dir := t.TempDir()
	if err := GateHeldSecretsCanMove(dir, open, seal); err != nil {
		t.Errorf("nothing is kept: %v", err)
	}
	aside := filepath.Join(dir, "kept", "a.before", "aside")
	if err := errors.Join(os.MkdirAll(filepath.Join(aside, "1"), 0o700), os.WriteFile(filepath.Join(aside, "1", "seed"), bytes.Repeat([]byte{2}, 64), 0o600),
		os.WriteFile(filepath.Join(aside, "a file"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := GateHeldSecretsCanMove(dir, open, seal); err != nil {
		t.Errorf("all can be read: %v", err)
	}
	for _, folder := range []string{aside, filepath.Dir(aside), filepath.Dir(filepath.Dir(aside))} {
		if err := os.Chmod(folder, 0); err != nil {
			t.Fatal(err)
		}
		if err := GateHeldSecretsCanMove(dir, open, seal); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s cannot be read: %v", filepath.Base(folder), err)
		}
		_ = os.Chmod(folder, 0o700)
	}
}
