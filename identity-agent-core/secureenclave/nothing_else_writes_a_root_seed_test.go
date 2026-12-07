package secureenclave

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A root seed reaches a device by one of three acts, and nothing else makes
// or replaces one (ADR-029 Amendment 10, decision 2). This fails the build
// when any other code in this module calls an act, writes the seed's file, or
// draws a new seed: a fourth maker could leave a device holding a seed its
// person's words do not make.
//
// It holds three lists.
//
//  1. Outside this package, the acts are called from four places.
//  2. Inside it, the functions that write the seed's file are called only by
//     the acts, and by the two that write back the seed they just read in
//     another wrapping.
//  3. The seed's file is named, by its path, in three files.

// theActs are the three functions that put a root seed on a device.
var theActs = []string{"StoreIdentityRootSeed", "MakeThisMachinesOwnSeed", "ReplaceThisMachinesSeedWithARestoredOne"}

// whereAnActIsCalled is, for each act, the file and function outside this
// package that may call it.
var whereAnActIsCalled = map[string]map[string]string{
	// Act 1: the handover route, and a restore from the recovery words.
	"StoreIdentityRootSeed": {
		filepath.Join("server", "root_seed_handlers.go"):                           "func (s *CoreServer) handleSetRootSeed(",
		filepath.Join("recovery", "a_restore_brings_a_seed_by_one_of_two_acts.go"): "func (s *Service) storeTheSeedByItsAct(",
	},
	// Act 2: the core's start, on a machine that waits to be owned.
	"MakeThisMachinesOwnSeed": {
		filepath.Join("server", "the_kind_of_device_is_declared_before_start.go"): "func (s *CoreServer) aMachineMakesItsOwnSeedAtItsFirstStart(",
	},
	// Act 3: a restore of an archive that carries a machine's seed.
	"ReplaceThisMachinesSeedWithARestoredOne": {
		filepath.Join("recovery", "a_restore_brings_a_seed_by_one_of_two_acts.go"): "func (s *Service) storeTheSeedByItsAct(",
	},
}

// whatTestsStandADeviceWith are the two files of test support that call an
// act to stand a device a test is of. Neither is reached outside a test: one
// holds this module's server fixtures, the other is this package's test
// support.
var whatTestsStandADeviceWith = map[string]bool{
	filepath.Join("server", "fixtures_for_tests.go"):                  true,
	filepath.Join("secureenclave", "seedwraptest", "seedwraptest.go"): true,
}

// whereTheSeedFileIsWritten is, inside this package, each function that may
// call one of the functions that write the seed's file.
var whereTheSeedFileIsWritten = []string{
	// The acts.
	"func StoreIdentityRootSeed(", "func MakeThisMachinesOwnSeed(", "func ReplaceThisMachinesSeedWithARestoredOne(",
	// The writers themselves, each a narrowing of the next.
	"func storeDeviceLocalSeed(", "func storeSeed(", "func storeSeedAs(",
	// The seed just read, written back in another wrapping: moved under the
	// hardware wrapper when one became usable, or sealed again when the lock
	// of its profile changed. Neither changes the seed.
	"func LoadRootSeed(", "func ReSealRootSeed(",
	// The stored envelope, put back under another hardware wrap with the seed
	// in it untouched (it may still be sealed, and is never passed to a writer
	// that takes a seed).
	"func theSeedsStoredWrap(",
}

// whereTheSeedFileIsNamed is each file, in this module, that names the
// seed's file by its path.
var whereTheSeedFileIsNamed = map[string]string{
	filepath.Join("secureenclave", "seedwrap.go"):              "the path itself",
	filepath.Join("recovery", "a_restore_can_be_abandoned.go"): "keeps the file before a restore and puts it back, or removes it, when the restore is abandoned",
	filepath.Join("backup", "everything_this_device_holds.go"): "says how a backup carries it",
	filepath.Join("backup", "a_restore_never_writes_the_seeds_own_files.go"): "refuses a restore that would write it, " +
		"by any spelling",
}

var (
	anActCalled      = regexp.MustCompile(`secureenclave\.(` + strings.Join(theActs, "|") + `)\(`)
	aSeedFileWriter  = regexp.MustCompile(`\b(storeSeed|storeSeedAs|storeSeedSealedBy|storeDeviceLocalSeed|putTheSeedsEnvelopeUnderAnotherWrap)\(`)
	aNewSeedDrawn    = regexp.MustCompile(`\bnewSeed\(`)
	theSeedFilesName = regexp.MustCompile(`root_seed\.key`)
	aFuncDeclaration = regexp.MustCompile(`^func (\([^)]*\) )?\w+\(`)
)

func TestNothingElseWritesARootSeed(t *testing.T) {
	root := ".."
	calls, writes, names := 0, 0, 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		src := sourceWithoutComments(string(raw))

		// 1. Who calls an act.
		for _, m := range anActCalled.FindAllStringSubmatchIndex(src, -1) {
			calls++
			act := src[m[2]:m[3]]
			if whatTestsStandADeviceWith[rel] {
				continue
			}
			within := theFuncAround(src, m[0])
			if want, ok := whereAnActIsCalled[act][rel]; !ok || !strings.HasPrefix(within, want) {
				t.Errorf("%s calls secureenclave.%s in %q, which is not one of the places a root seed may be put on a device",
					rel, act, within)
			}
		}

		// 3. Who names the seed's file.
		if theSeedFilesName.MatchString(src) {
			names++
			if _, ok := whereTheSeedFileIsNamed[rel]; !ok {
				t.Errorf("%s names the root seed's file by its path, and is not one of the files that may", rel)
			}
		}

		// 2. Inside this package, who writes the file and who draws a seed.
		if filepath.Dir(rel) != "secureenclave" {
			return nil
		}
		for _, m := range aSeedFileWriter.FindAllStringIndex(src, -1) {
			within := theFuncAround(src, m[0])
			if strings.HasPrefix(src[lineStart(src, m[0]):], "func ") {
				continue // the writer's own declaration
			}
			writes++
			if !startsWithOneOf(within, append(whereTheSeedFileIsWritten, "func storeSeedSealedBy(")) {
				t.Errorf("%s writes the root seed's file in %q, which is not an act or a re-wrapping of the seed just read",
					rel, within)
			}
		}
		for _, m := range aNewSeedDrawn.FindAllStringIndex(src, -1) {
			if within := theFuncAround(src, m[0]); !strings.HasPrefix(within, "func MakeThisMachinesOwnSeed(") {
				t.Errorf("%s draws a new root seed in %q: only a machine's first start makes one", rel, within)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The search still sees what it is for.
	if calls < 4+2 || writes < 5 || names != len(whereTheSeedFileIsNamed) {
		t.Fatalf("found %d calls of an act, %d writes of the seed's file and %d files naming it, so this search no longer sees them",
			calls, writes, names)
	}
}

// The search sees a call, a write and a draw where there is one.
func TestTheSearchForSeedWritersSeesThem(t *testing.T) {
	src := sourceWithoutComments("package x\n\nfunc elsewhere() {\n\t// secureenclave.StoreIdentityRootSeed(dir, seed) in a comment\n" +
		"\t_, _ = secureenclave.MakeThisMachinesOwnSeed(dir)\n\t_ = storeSeedAs(dir, seed, w, true, \"\")\n\ts, _ := newSeed()\n}\n")
	if got := anActCalled.FindAllString(src, -1); len(got) != 1 || got[0] != "secureenclave.MakeThisMachinesOwnSeed(" {
		t.Fatalf("calls of an act found: %q", got)
	}
	at := anActCalled.FindStringIndex(src)[0]
	if within := theFuncAround(src, at); within != "func elsewhere() {" {
		t.Fatalf("the call was placed in %q", within)
	}
	if !aSeedFileWriter.MatchString(src) || !aNewSeedDrawn.MatchString(src) {
		t.Fatal("a write of the seed's file, or a new seed drawn, was not seen")
	}
}

// sourceWithoutComments is Go source with its line comments blanked, keeping
// every offset, so a sentence about an act is not taken for a call of it.
func sourceWithoutComments(src string) string {
	lines := strings.Split(src, "\n")
	inRaw := false
	for i, line := range lines {
		if !inRaw {
			if at := strings.Index(line, "//"); at >= 0 && strings.Count(line[:at], "`")%2 == 0 && strings.Count(line[:at], "\"")%2 == 0 {
				lines[i] = line[:at] + strings.Repeat(" ", len(line)-at)
			}
		}
		if strings.Count(line, "`")%2 == 1 {
			inRaw = !inRaw
		}
	}
	return strings.Join(lines, "\n")
}

func lineStart(src string, at int) int { return strings.LastIndex(src[:at], "\n") + 1 }

// theFuncAround is the declaration line of the function that holds offset at.
func theFuncAround(src string, at int) string {
	for start := lineStart(src, at); ; start = lineStart(src, start-1) {
		end := strings.Index(src[start:], "\n")
		if end < 0 {
			end = len(src) - start
		}
		if line := src[start : start+end]; aFuncDeclaration.MatchString(line) {
			return line
		}
		if start == 0 {
			return ""
		}
	}
}

func startsWithOneOf(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
