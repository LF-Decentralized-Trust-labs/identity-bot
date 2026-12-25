package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every function of this package that writes a key log event writes it inside
// one of the guards below, so no put-back removes an entry it did not see. What
// writes one is found in the store's own code. A function that writes one and
// relies on its caller for the guard counts as a writer itself, and a writer
// taken as a value counts as one called.
func TestEveryEntryOfAKeyLogIsKeptBesideAPutBack(t *testing.T) {
	guards := map[string]bool{"KeepAKeyChange": true, "KeepInAnotherLog": true,
		"keepAnOwnEntry": true, "keepAnEntryOf": true, "keepAFounding": true}
	const itsCaller = "called inside KeepAKeyChange"
	// Those that write one outside, and why no put-back removes an entry of
	// theirs unseen.
	outside := map[string]string{
		"keepCommittedEvent":                 itsCaller,
		"signAgainAt":                        itsCaller,
		"keepOwnRotation":                    itsCaller,
		"adoptTheWitnessedLog":               "the recovery itself, before it can be put back",
		"handleAttachEventSignature":         "adds a signature to an event that is there",
		"commitThePreparedBytes":             "founds an identity where none is held",
		"recordAFounding":                    "founds an identity where none is held",
		"handleRestoreIdentity":              "takes up an identity where none is held",
		"theReplacingMachineSignsAndRecords": "takes up an identity where none is held",
		"foundOrganisation":                  "makes a fixture",
	}
	files := token.NewFileSet()
	functions := func(dir string, each func(*ast.FuncDecl)) {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(names) == 0 {
			t.Fatalf("no source in %s: %v", dir, err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(files, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
					each(fn)
				}
			}
		}
	}
	called := func(n ast.Node) string {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				return sel.Sel.Name
			}
		}
		return ""
	}
	writes := map[string]bool{}
	functions(filepath.Join("..", "store"), func(fn *ast.FuncDecl) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if fn.Name.IsExported() && called(n) == "saveEvent" {
				writes[fn.Name.Name] = true
			}
			return true
		})
	})
	if !writes["SaveEvent"] || !writes["KeepCredentialEvent"] {
		t.Fatalf("what writes an event is not found in the store: %v", slices.Sorted(maps.Keys(writes)))
	}
	for name, why := range outside {
		if why == itsCaller {
			writes[name] = true
		}
	}
	found := 0
	functions(".", func(fn *ast.FuncDecl) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if guards[called(n)] {
				found++
				return false
			}
			if sel, ok := n.(*ast.SelectorExpr); ok && writes[sel.Sel.Name] && outside[fn.Name.Name] == "" {
				t.Errorf("%s: %s uses %s outside a guard", files.Position(n.Pos()), fn.Name.Name, sel.Sel.Name)
			}
			return true
		})
	})
	if found == 0 {
		t.Error("nothing is kept inside it, so this test looks for the wrong name")
	}
}
