package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"identity-agent-core/activitylog"
	"identity-agent-core/store"
)

// A name left out is left out however it is spelt, by either separator, with a
// trailing dot or space, and with a character that shows nothing in it.
func TestWhatIsLeftOutIsLeftOutByEverySpelling(t *testing.T) {
	dir := t.TempDir()
	names := []string{"backup_newest_seen.json", "restore_wait.json", "login_relationships.json", "ai-memory.db-shm",
		SetAsideByARestoreDir + "/x", store.WitnessingKeyFile}
	spellings := map[string]func(string) string{
		"upper case":   strings.ToUpper,
		"long s":       func(n string) string { return strings.ReplaceAll(n, "s", "\u017f") },
		"sharp s":      func(n string) string { return strings.ReplaceAll(n, "ss", "\u00df") },
		"kelvin sign":  func(n string) string { return strings.ReplaceAll(n, "k", "\u212a") },
		"ligature":     func(n string) string { return strings.ReplaceAll(n, "st", "\ufb06") },
		"dotless i":    func(n string) string { return strings.ReplaceAll(n, "i", "\u0131") },
		"dotted i":     func(n string) string { return strings.ReplaceAll(n, "i", "\u0130") },
		"dots":         func(n string) string { return strings.ReplaceAll(n, "/", "./") + ". ." },
		"backslash":    func(n string) string { return strings.ReplaceAll(n, "/", "\\") },
		"dot, unshown": func(n string) string { return n + ".\u200b" },
	}
	for _, name := range names {
		if NotRestoredHere(dir, name) == "" {
			t.Errorf("%s is restored", name)
		}
		for how, spelt := range spellings {
			if rel := spelt(name); NotRestoredHere(dir, rel) == "" {
				t.Errorf("%s is told apart from its %s spelling %q", name, how, rel)
			}
		}
	}
	for _, name := range []string{"ai-memory.db", "notes/stra\u00dfe.txt", activitylog.FileName, "notes/gate/x",
		"\u0131\u015f\u0131k.txt", "notes/\u2764\ufe0f.txt", "\u0646\u0627\u0645\u0647\u200c\u0647\u0627.txt"} {
		if why := NotRestoredHere(dir, name); why != "" {
			t.Errorf("%s is not restored: %s", name, why)
		}
	}
}

// Every character Unicode lets a program pass over is passed over in a name,
// wherever it is inserted, and no other is. The table is held to what Unicode
// derives the property from, as this Go knows it, and to the characters HFS+
// ignores.
func TestACharacterThatShowsNothingIsPassedOver(t *testing.T) {
	const name = "restore_wait.json"
	hfs := map[rune]bool{0x200c: true, 0x200d: true, 0x200e: true, 0x200f: true, 0x202a: true, 0x202b: true, 0x202c: true,
		0x202d: true, 0x202e: true, 0x206a: true, 0x206b: true, 0x206c: true, 0x206d: true, 0x206e: true, 0x206f: true, 0xfeff: true}
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r < 0xe000 {
			continue
		}
		derived := unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Cf, unicode.Variation_Selector) &&
			!unicode.In(r, unicode.White_Space, unicode.Prepended_Concatenation_Mark) &&
			(r < 0xfff9 || r > 0xfffb) && (r < 0x13430 || r > 0x13455)
		if (derived || hfs[r]) != unicode.Is(readAs.ignored, r) {
			t.Errorf("%U is ignored %t, and the table says otherwise", r, derived || hfs[r])
		}
		if !derived && !hfs[r] {
			continue
		}
		for _, at := range []int{0, 3, len("restore_wait"), len(name)} {
			if got := asAnyFileSystemReadsIt(name[:at] + string(r) + name[at:]); got != name {
				t.Fatalf("with %U at %d the name is compared as %q", r, at, got)
			}
		}
	}
}

// On this machine's own file system, no character outside ASCII opens a file
// named in plain letters except those the comparison knows.
func TestTheLettersReadAsPlainOnesAreAllOfThem(t *testing.T) {
	dir := t.TempDir()
	for _, plain := range "abcdefghijklmnopqrstuvwxyz0123456789._-" {
		if err := os.WriteFile(filepath.Join(dir, "x"+string(plain)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for r := rune(0x80); r < 0x20000; r++ {
		if r >= 0xd800 && r < 0xe000 {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "x"+string(r))); err == nil {
			if folded := asAnyFileSystemReadsIt("x" + string(r)); len(folded) != 2 {
				t.Errorf("%U opens a file named in plain letters, and is compared as %q", r, folded)
			}
		}
		// Inserted, where it stands for nothing.
		if _, err := os.Stat(filepath.Join(dir, "x"+string(r)+"a")); err == nil {
			if read := asAnyFileSystemReadsIt("x" + string(r) + "a"); read != "xa" {
				t.Errorf("%U in a name opens the file named without it, and is compared as %q", r, read)
			}
		}
	}
}

// A file reached by another name than its folder lists is compared by the name
// listed, and written by neither.
func TestAFileIsComparedByTheNameItsFolderLists(t *testing.T) {
	dir := t.TempDir()
	listed := filepath.Join(dir, "long_folder_name")
	if err := os.Mkdir(listed, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := listedAs(dir, "LONG_F~1"); got != "LONG_F~1" {
		t.Errorf("a name that names nothing is taken for %q", got)
	}
	if got := theNamesHere(dir, "notes~1/a~b.txt"); got != filepath.Join("notes~1", "a~b.txt") {
		t.Errorf("a name of its own became %q", got)
	}
	if got := listedAs(dir, "./long_folder_name"); got != "long_folder_name" {
		t.Errorf("another path to the folder is taken for %q", got)
	}
}
