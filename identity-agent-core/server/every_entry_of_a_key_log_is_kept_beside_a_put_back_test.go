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
// keepAnOwnEntry or KeepAKeyChange, so no put-back removes an entry it did not
// see. What writes one is found in the store's own code.
func TestEveryEntryOfAKeyLogIsKeptBesideAPutBack(t *testing.T) {
	// Those that write one outside, and why no put-back removes an entry of
	// theirs unseen.
	outside := map[string]string{
		"keepCommittedEvent":                 "called inside KeepAKeyChange",
		"signAgainAt":                        "called inside KeepAKeyChange",
		"keepOwnRotation":                    "called inside KeepAKeyChange",
		"adoptTheWitnessedLog":               "the recovery itself, before it can be put back",
		"handleAttachEventSignature":         "adds a signature to an event that is there",
		"foundPairwise":                      "founds an identifier of its own",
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
	found := 0
	functions(".", func(fn *ast.FuncDecl) {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch name := called(n); {
			case name == "keepAnOwnEntry" || name == "KeepAKeyChange":
				found++
				return false
			case writes[name] && outside[fn.Name.Name] == "":
				t.Errorf("%s: %s calls %s outside keepAnOwnEntry", files.Position(n.Pos()), fn.Name.Name, name)
			}
			return true
		})
	})
	if found == 0 {
		t.Error("nothing is kept inside it, so this test looks for the wrong name")
	}
}
