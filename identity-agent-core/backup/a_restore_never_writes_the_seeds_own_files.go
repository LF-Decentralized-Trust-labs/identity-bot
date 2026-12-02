package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// A restore never writes the root seed's file, the record of where the seed
// came from, or the files that hold the recovery words, whatever an archive
// calls a file section.
//
// skipReason refuses them by name. A name is not the only way to reach a file:
// on a file system that does not tell case apart, on Windows a trailing dot or
// space that the system drops, and on Windows a short 8.3 name of the folder
// or the file, are other spellings of the same file. So the path a restore is
// about to write is also compared with the seed's file as the file system
// resolves it, and refused where it is the same file, or a file of the seed's
// name in the seed's folder.

// theSeedsOwnFile reports whether rel, spelt as Windows reads a name (case
// not told apart, a trailing dot or space dropped from each part), names the
// root seed's file, the record of where it came from, or a file of the
// recovery words.
func theSeedsOwnFile(rel string) bool {
	parts := strings.FieldsFunc(filepath.ToSlash(rel), func(r rune) bool { return r == '/' || r == '\\' })
	kept := parts[:0]
	for _, p := range parts {
		p = strings.ToLower(strings.TrimRight(p, ". "))
		if p == "" {
			continue
		}
		kept = append(kept, p)
	}
	norm := strings.Join(kept, "/")
	return norm == "secureenclave/root_seed.key" || norm == "secureenclave/root_seed.origin" ||
		strings.HasPrefix(norm, "secureenclave/recovery_phrase")
}

// refuseTheSeedsOwnFile answers an error where writing rel under dataDir
// would write the root seed's file, the record of where it came from, or a
// file of the recovery words, by any spelling the file system resolves to the
// same file.
func refuseTheSeedsOwnFile(dataDir, rel string) error {
	refused := fmt.Errorf("a restore does not write %s: it is the root seed's file, the record of where the "+
		"seed came from, or the recovery words', which a restore puts in place only by its own act", rel)
	if theSeedsOwnFile(rel) {
		return refused
	}
	dest := filepath.Join(dataDir, rel)
	folder := filepath.Join(dataDir, "secureenclave")
	for _, own := range []string{"root_seed.key", "root_seed.origin"} {
		if sameExistingFile(dest, filepath.Join(folder, own)) {
			return refused
		}
	}
	for _, words := range []string{"recovery_phrase.key", "recovery_phrase_moving_to.key"} {
		if sameExistingFile(dest, filepath.Join(folder, words)) {
			return refused
		}
	}
	// A file of the seed's name in a folder that is the seed's folder by
	// another spelling, the seed's file not there yet.
	if sameExistingFile(filepath.Dir(dest), folder) && theSeedsOwnFile("secureenclave/"+filepath.Base(dest)) {
		return refused
	}
	return nil
}

// sameExistingFile reports whether a and b both exist and are the same file.
func sameExistingFile(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}
