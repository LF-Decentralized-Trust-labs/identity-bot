package drivers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The bytes of an event seal are fixed: other implementations read them, and
// every caller in the core gets them from here.
func TestAnEventSealHasItsFieldsInTheSpecifiedOrder(t *testing.T) {
	seal, err := EventSeal("EIdentifier", "1a", "EDigest")
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"i":"EIdentifier","s":"1a","d":"EDigest"}`; string(seal) != want {
		t.Fatalf("got %s, want %s", seal, want)
	}
	// A value cannot break out of the seal.
	seal, err = EventSeal(`E"x`, "0", `E\y`)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"i":"E\"x","s":"0","d":"E\\y"}`; string(seal) != want {
		t.Fatalf("got %s, want %s", seal, want)
	}
	for _, missing := range [][3]string{{"", "0", "E"}, {"E", "", "E"}, {"E", "0", ""}} {
		if _, err := EventSeal(missing[0], missing[1], missing[2]); err == nil {
			t.Errorf("a seal with an empty field was written: %q", missing)
		}
	}
}

// An owner seal is an event seal naming the owner's inception, whose digest is
// the owner's identifier. Its bytes are EventSeal's, so the seal every caller
// writes is the one the reader and other implementations expect.
func TestAnOwnerSealIsAnEventSealOfTheOwnersInception(t *testing.T) {
	owner := "E" + strings.Repeat("A", 43)
	seal, err := OwnerSeal(owner)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"i":"` + owner + `","s":"0","d":"` + owner + `"}`; string(seal) != want {
		t.Fatalf("got %s, want %s", seal, want)
	}
	// Only a self-addressing identifier of the length this core makes names an
	// inception by its identifier. Anything else would point at no event.
	for _, notAnOwner := range []string{"", "EFounder", "E" + strings.Repeat("A", 42),
		"E" + strings.Repeat("A", 44), "D" + strings.Repeat("A", 43)} {
		if _, err := OwnerSeal(notAnOwner); err == nil {
			t.Errorf("an owner seal was written naming %q", notAnOwner)
		}
	}
}

// There is one writer of seal bytes. Every hand-written seal in the core's
// history had its own checks, and they drifted: one of the three owner-seal
// writers refused an identifier of the wrong length and two did not. This
// reads every source file of the module and fails on any string that starts
// writing an event seal, {"i":, outside this package's EventSeal.
func TestNoSealIsWrittenByHand(t *testing.T) {
	const root = ".."
	const theWriter = "drivers/an_event_seal_is_written_in_one_place.go"
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (n == "vendor" || n == "testdata" || n == "node_modules" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if filepath.ToSlash(rel) == theWriter {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(strings.TrimSpace(s), `{"i":`) {
				t.Errorf("%s writes a seal by hand; call drivers.EventSeal or drivers.OwnerSeal",
					fset.Position(lit.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
