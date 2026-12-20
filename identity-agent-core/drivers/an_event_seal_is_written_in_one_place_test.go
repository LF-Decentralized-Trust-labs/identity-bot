package drivers

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
		"E" + strings.Repeat("A", 44), "D" + strings.Repeat("A", 43),
		// Not base64url, and a second spelling of the all-zero digest.
		"E" + strings.Repeat("A", 42) + "!", "E" + "Q" + strings.Repeat("A", 42)} {
		if _, err := OwnerSeal(notAnOwner); err == nil {
			t.Errorf("an owner seal was written naming %q", notAnOwner)
		}
	}
}

// There is one writer of seal bytes, EventSeal. Every hand-written seal in the
// core's history had its own checks, and they drifted: one of the three
// owner-seal writers refused an identifier of the wrong length and two did
// not, and a credential's seal was built from a map, which writes its fields
// in sorted order. This reads every source file of the module and fails on any
// string that writes an event seal (one starting {"i":, or an object of the
// fields i, s and d in any order), and on any map literal with
// an event seal's fields i, s and d, outside EventSeal and the places below.
var buildsASealFromAMap = map[string]string{
	"keriengine/interop/main.go:main": "hands the engine a map on purpose, to show the engine writes the seal in order",
}

// sealObject is a JSON object, or a format string for one, of exactly three
// fields drawn from i, s and d.
var sealObject = regexp.MustCompile(`\{\s*"[isd]"\s*:[^,{}]*,\s*"[isd]"\s*:[^,{}]*,\s*"[isd]"\s*:[^,{}]*\}`)

func TestNoSealIsWrittenByHand(t *testing.T) {
	const root = ".."
	const theWriter = "drivers/an_event_seal_is_written_in_one_place.go"
	used := map[string]bool{}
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
		rel = filepath.ToSlash(rel)
		if rel == theWriter {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			where := ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) > 0 {
					t := fn.Recv.List[0].Type
					if star, ok := t.(*ast.StarExpr); ok {
						t = star.X
					}
					if id, ok := t.(*ast.Ident); ok {
						where = id.Name + "." + where
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil &&
						(strings.HasPrefix(strings.TrimSpace(s), `{"i":`) || sealObject.MatchString(s)) {
						t.Errorf("%s writes a seal by hand; call drivers.EventSeal or drivers.OwnerSeal",
							fset.Position(n.Pos()))
					}
				case *ast.CompositeLit:
					if _, isMap := n.Type.(*ast.MapType); !isMap || !hasSealFields(n) {
						return true
					}
					key := rel + ":" + where
					if _, ok := buildsASealFromAMap[key]; ok {
						used[key] = true
						return true
					}
					t.Errorf("%s builds a seal from a map, whose fields marshal in sorted order; "+
						"call drivers.EventSeal or drivers.OwnerSeal", fset.Position(n.Pos()))
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range buildsASealFromAMap {
		if !used[key] {
			t.Errorf("%s is listed as building a seal from a map and no longer does: remove it", key)
		}
	}
}

// hasSealFields is whether a map literal has an event seal's keys, i, s and d.
func hasSealFields(m *ast.CompositeLit) bool {
	keys := map[string]bool{}
	for _, e := range m.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if lit, ok := kv.Key.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if k, err := strconv.Unquote(lit.Value); err == nil {
				keys[k] = true
			}
		}
	}
	return keys["i"] && keys["s"] && keys["d"]
}

// The published seal vectors are the bytes this package writes. The device's
// own writer in packages/agent_client checks the same file.
func TestTheSealVectorsAreTheBytesWritten(t *testing.T) {
	raw, err := os.ReadFile("event-seal-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		EventSeals []struct{ I, S, D, Seal string } `json:"event_seals"`
		OwnerSeals []struct{ Owner, Seal string }   `json:"owner_seals"`
		Refused    []string                         `json:"refused_owners"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.EventSeals) == 0 || len(v.OwnerSeals) == 0 || len(v.Refused) == 0 {
		t.Fatal("the seal vectors are missing a section")
	}
	for _, c := range v.EventSeals {
		got, err := EventSeal(c.I, c.S, c.D)
		if err != nil || string(got) != c.Seal {
			t.Errorf("EventSeal(%q, %q, %q) = %s, %v; the vectors say %s", c.I, c.S, c.D, got, err, c.Seal)
		}
	}
	for _, c := range v.OwnerSeals {
		got, err := OwnerSeal(c.Owner)
		if err != nil || string(got) != c.Seal {
			t.Errorf("OwnerSeal(%q) = %s, %v; the vectors say %s", c.Owner, got, err, c.Seal)
		}
	}
	for _, owner := range v.Refused {
		if _, err := OwnerSeal(owner); err == nil {
			t.Errorf("an owner seal was written naming %q, which the vectors refuse", owner)
		}
	}
}
