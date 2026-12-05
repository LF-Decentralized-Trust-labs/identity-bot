package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The gate's folder (ADR-074: the lock of this identity on this device) is
// neither carried by a backup nor written by a restore, nor are this computer's
// own keys beside the seed. Each is left out and said to be; the rest of the
// data directory is carried as before.
func TestTheGateIsNotCarried(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "gate"), 0o700); err != nil {
		t.Fatal(err)
	}
	gateFiles := []string{"gate/gate.json", "gate/gate-copy.key", "gate/device-held.key", "gate/attempts.json",
		"gate/spent-nonces.json", "gate/change.journal"}
	ownKeys := []string{"secureenclave/controller_key.json", "secureenclave/software_signer.key"}
	if err := os.MkdirAll(filepath.Join(dir, "secureenclave"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range append(append([]string{"providers.json"}, gateFiles...), ownKeys...) {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(`{"v":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &Collector{DataDir: dir}
	bundle := &PayloadBundle{Sections: map[string][]byte{}}
	skipped, err := c.collectEveryOtherFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bundle.Sections[FileSectionPrefix+"providers.json"]; !ok {
		t.Fatal("a file beside the gate was not carried")
	}
	for _, name := range append(gateFiles, ownKeys...) {
		if _, ok := bundle.Sections[FileSectionPrefix+name]; ok {
			t.Fatalf("%s was carried", name)
		}
		found := false
		for _, s := range skipped {
			found = found || s.Path == name
		}
		if !found {
			t.Fatalf("%s was left out without saying so", name)
		}
	}
}

// An archive that carries the gate's files (one an earlier build made) does not
// get them written: FilesToRestore leaves them out and says so, and RestoreFile
// refuses them by any spelling and by any other path to the folder. The gate the
// recovering device made is left as it was.
func TestARestoreKeepsTheGateTheDeviceMade(t *testing.T) {
	dir := t.TempDir()
	gate := filepath.Join(dir, "gate")
	if err := os.MkdirAll(gate, 0o700); err != nil {
		t.Fatal(err)
	}
	own := []byte("this device's own device-held key")
	held := filepath.Join(gate, "device-held.key")
	if err := os.WriteFile(held, own, 0o600); err != nil {
		t.Fatal(err)
	}

	files, left, err := FilesToRestore(map[string][]byte{
		FileSectionPrefix + "gate/device-held.key": []byte("another device's"),
		FileSectionPrefix + "gate/gate.json":       []byte("another device's"),
		FileSectionPrefix + "providers.json":       []byte("{}"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(filepath.ToSlash(f.Rel), "gate/") {
			t.Fatalf("FilesToRestore would write %s", f.Rel)
		}
	}
	if len(files) != 1 || len(left) != 2 {
		t.Fatalf("want providers.json restored and two gate files left out, got %d restored, %d left", len(files), len(left))
	}

	if runtime.GOOS != "windows" {
		if err := os.Symlink(gate, filepath.Join(dir, "another-name")); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{
		"gate/device-held.key",
		"gate/gate-copy.key",
		"gate/gate.json",
		"gate/attempts.json",
		"Gate/Device-Held.KEY",
		"gate./device-held.key ",
		`gate\device-held.key`,
		"gate/a-new-file",
		"gate",
		"Gate.",
		"another-name/device-held.key",
		"another-name/a-new-file",
	} {
		if runtime.GOOS == "windows" && filepath.Dir(rel) == "another-name" {
			continue
		}
		if err := RestoreFile(dir, rel, []byte("another device's")); err == nil {
			t.Fatalf("a restore wrote %q", rel)
		}
	}
	if got, _ := os.ReadFile(held); !bytes.Equal(got, own) {
		t.Fatalf("the device's own gate was written: %q", got)
	}
	// A file whose name only starts like the folder's is restored as before.
	if err := RestoreFile(dir, "gateway.json", []byte("{}")); err != nil {
		t.Fatalf("a file named like the folder: %v", err)
	}
}
