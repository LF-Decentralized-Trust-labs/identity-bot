package backup

import (
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// One name, whatever way it is spelt.
//
// A file system may open one file by several names. macOS and Windows do not
// tell case apart, and macOS compares names by full Unicode case folding.
// Windows drops a trailing dot or space from each part of a path and takes
// either separator, and may give a long name a short 8.3 one besides. Some
// pass over characters that show nothing. What is never carried or restored is
// named once, in plain letters, and every name is brought to that form before
// it is compared.

// readAs is what a character outside ASCII is compared as, where some file
// system reads a plain name in it. Everything it does not name is compared as
// it is, but for case. Its sources:
//   - the letters full case folding makes plain ones of: Unicode's
//     CaseFolding.txt, statuses C and F;
//   - the dotted and dotless i, which upper case or its table takes for I:
//     CaseFolding.txt, status T, and UnicodeData.txt;
//   - the characters passed over: Default_Ignorable_Code_Point in Unicode's
//     DerivedCoreProperties.txt, which holds every character HFS+ ignores
//     (Apple's Technical Note TN1150, as git's utf8.c lists them).
var readAs = struct {
	letters map[rune]string
	ignored *unicode.RangeTable
}{
	letters: map[rune]string{
		'\u00df': "ss", '\u1e9e': "ss", // sharp s
		'\u017f': "s",                // long s
		'\u212a': "k",                // the Kelvin sign
		'\u0130': "i", '\u0131': "i", // dotted and dotless i
		'\ufb00': "ff", '\ufb01': "fi", '\ufb02': "fl", '\ufb03': "ffi", '\ufb04': "ffl",
		'\ufb05': "st", '\ufb06': "st",
	},
	ignored: &unicode.RangeTable{
		R16: []unicode.Range16{
			{Lo: 0x00ad, Hi: 0x00ad, Stride: 1}, {Lo: 0x034f, Hi: 0x034f, Stride: 1}, {Lo: 0x061c, Hi: 0x061c, Stride: 1},
			{Lo: 0x115f, Hi: 0x1160, Stride: 1}, {Lo: 0x17b4, Hi: 0x17b5, Stride: 1}, {Lo: 0x180b, Hi: 0x180f, Stride: 1},
			{Lo: 0x200b, Hi: 0x200f, Stride: 1}, {Lo: 0x202a, Hi: 0x202e, Stride: 1}, {Lo: 0x2060, Hi: 0x206f, Stride: 1},
			{Lo: 0x3164, Hi: 0x3164, Stride: 1}, {Lo: 0xfe00, Hi: 0xfe0f, Stride: 1}, {Lo: 0xfeff, Hi: 0xfeff, Stride: 1},
			{Lo: 0xffa0, Hi: 0xffa0, Stride: 1}, {Lo: 0xfff0, Hi: 0xfff8, Stride: 1},
		},
		R32: []unicode.Range32{
			{Lo: 0x1bca0, Hi: 0x1bca3, Stride: 1}, {Lo: 0x1d173, Hi: 0x1d17a, Stride: 1}, {Lo: 0xe0000, Hi: 0xe0fff, Stride: 1},
		},
		LatinOffset: 1,
	},
}

// inPlainLetters is one part of a path with every character of readAs read as
// it says, in lower case.
func inPlainLetters(part string) string {
	var out strings.Builder
	for _, r := range part {
		if unicode.Is(readAs.ignored, r) {
			continue
		}
		if plain, ok := readAs.letters[r]; ok {
			out.WriteString(plain)
			continue
		}
		out.WriteRune(unicode.ToLower(r))
	}
	return out.String()
}

// asAnyFileSystemReadsIt is rel with forward slashes, in the one form of a
// name every spelling that some file system opens the same file by comes to.
func asAnyFileSystemReadsIt(rel string) string {
	parts := strings.FieldsFunc(filepath.ToSlash(rel), func(r rune) bool { return r == '/' || r == '\\' })
	kept := parts[:0]
	for _, p := range parts {
		if p = strings.TrimRight(inPlainLetters(p), ". "); p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "/")
}

// NotRestoredHere is NotRestored for rel under dataDir, asked of the names the
// files there have as well: a short 8.3 name of a file or folder on Windows is
// another name of it that no spelling gives away.
func NotRestoredHere(dataDir, rel string) string {
	if why := NotRestored(rel); why != "" {
		return why
	}
	return NotRestored(theNamesHere(dataDir, rel))
}

// theNamesHere is rel with each part that may be a short name, and names
// something under dataDir, replaced by the name its folder lists it under.
func theNamesHere(dataDir, rel string) string {
	at, parts := dataDir, strings.Split(filepath.ToSlash(rel), "/")
	for i, p := range parts {
		if strings.Contains(p, "~") {
			parts[i] = listedAs(at, p)
		}
		at = filepath.Join(at, parts[i])
	}
	return filepath.Join(parts...)
}

// listedAs is the name dir lists the file name under, or name where dir holds
// no such file or lists it by that name.
func listedAs(dir, name string) string {
	is, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return name
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return name
	}
	long := name
	for _, e := range entries {
		if e.Name() == name {
			return name
		}
		if info, err := e.Info(); err == nil && os.SameFile(is, info) {
			long = e.Name()
		}
	}
	return long
}
