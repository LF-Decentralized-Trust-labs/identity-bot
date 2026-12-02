package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A restore writes no file that is the root seed's, the record of where it
// came from, or the recovery words',
// by any spelling: case, a trailing dot or space (which Windows drops), the
// other separator, or another path the file system resolves to the same
// file. What can be shown on this machine is shown here: the spellings, and
// a second path to the same folder. A Windows short (8.3) name is the same
// file by the file system's own identity, which the comparison asks, and is
// not tried here.
func TestARestoreNeverWritesTheSeedsOwnFiles(t *testing.T) {
	dir := t.TempDir()
	folder := filepath.Join(dir, "secureenclave")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(folder, "root_seed.key")
	held := []byte("the stored seed's envelope")
	if err := os.WriteFile(seed, held, 0o600); err != nil {
		t.Fatal(err)
	}
	origin := filepath.Join(folder, "root_seed.origin")
	if err := os.WriteFile(origin, []byte("phrase-24"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(folder, filepath.Join(dir, "another-name")); err != nil {
			t.Fatal(err)
		}
	}
	// A second name of each file itself, in another folder.
	for _, own := range []string{"root_seed.key", "root_seed.origin"} {
		if err := os.Link(filepath.Join(folder, own), filepath.Join(dir, "second-name-of-"+own)); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{
		"secureenclave/root_seed.key",
		"SecureEnclave/Root_Seed.KEY",
		"secureenclave/root_seed.key.",
		"secureenclave./root_seed.key ",
		`secureenclave\root_seed.key`,
		"secureenclave/recovery_phrase.key",
		"secureenclave/recovery_phrase_moving_to.key...",
		"another-name/root_seed.key",
		"another-name/recovery_phrase.key",
		"secureenclave/root_seed.origin",
		"SecureEnclave/ROOT_SEED.Origin",
		"secureenclave/root_seed.origin. ",
		"another-name/root_seed.origin",
		"second-name-of-root_seed.key",
		"second-name-of-root_seed.origin",
	} {
		if runtime.GOOS == "windows" && filepath.Dir(rel) == "another-name" {
			continue
		}
		if err := RestoreFile(dir, rel, []byte("an archive's seed")); err == nil {
			t.Fatalf("a restore wrote %q", rel)
		}
	}
	if got, _ := os.ReadFile(seed); !bytes.Equal(got, held) {
		t.Fatalf("the seed's file was written: %q", got)
	}
	if got, _ := os.ReadFile(origin); string(got) != "phrase-24" {
		t.Fatalf("the record of where the seed came from was written: %q", got)
	}
	if _, err := os.Stat(filepath.Join(folder, "recovery_phrase.key")); err == nil {
		t.Fatal("a file of the recovery words was written")
	}
	// Another file of that folder is restored as before.
	if err := RestoreFile(dir, "secureenclave/attestation.json", []byte("{}")); err != nil {
		t.Fatalf("another file of the folder: %v", err)
	}
}
