package secureenclave

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A registered pattern stands for the files it finds, in a data directory of any
// name, and for no file of its own spelling, which some platforms cannot even ask
// for.
func TestAPatternOfKeyFilesFindsEveryCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a [name] of any kind")
	pattern := filepath.Join("copies-*", "a.key")
	RegisterGateSealedKeyFile(pattern, "test")
	t.Cleanup(func() {
		gateKeyFilesMu.Lock()
		defer gateKeyFilesMu.Unlock()
		delete(gateKeyFiles, filepath.ToSlash(pattern))
	})
	want := []string{filepath.Join("copies-1", "a.key"), filepath.Join("copies-2", "a.key")}
	for _, rel := range want {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, rel), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for rel, file := range gateKeyFilesAt(dir) {
		if file.what == "test" {
			got = append(got, rel)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}
