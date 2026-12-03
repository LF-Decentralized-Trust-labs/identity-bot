package keyderivation

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// One derived seed is one algorithm's key for ever. The algorithm is a step of
// the path, and the package hands out a key of the algorithm asked for and
// never the child seed, so no caller can make keys of two kinds from one seed.
// This fails if an exported function or method of the package starts
// returning bare bytes: the one that does, the sealing key, is not a child of
// the path, and is named here.
func TestNoExportedFunctionHandsOutABareChildSeed(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"MachineOwnerSealKey": true}
	checked := 0
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || !fn.Name.IsExported() || fn.Type.Results == nil {
					continue
				}
				checked++
				for _, res := range fn.Type.Results.List {
					if arr, ok := res.Type.(*ast.ArrayType); ok {
						if id, ok := arr.Elt.(*ast.Ident); ok && id.Name == "byte" && !allowed[fn.Name.Name] {
							t.Fatalf("%s returns bare bytes; a caller is given a key of one algorithm, never a child seed", fn.Name.Name)
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no exported function was checked")
	}
}

// The same purpose, name and generation under the two algorithms are two
// different seeds.
func TestTheSameGenerationUnderTwoAlgorithmsIsTwoSeeds(t *testing.T) {
	root := make([]byte, RootSize)
	ctx := []byte("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")
	for g := uint32(0); g < 3; g++ {
		a, err := childSeed(root, NamedParty, 0, ctx, Ed25519, g)
		if err != nil {
			t.Fatal(err)
		}
		b, err := childSeed(root, NamedParty, 0, ctx, MLDSA65, g)
		if err != nil {
			t.Fatal(err)
		}
		if string(a) == string(b) {
			t.Fatalf("generation %d: one seed for two algorithms", g)
		}
	}
}

// A named party and an organisation's owner given the same identifier are two
// keys: the purpose is a step of the path before the name.
func TestTheSameIdentifierAsANamedPartyAndAsAnOwnerIsTwoKeys(t *testing.T) {
	root := make([]byte, RootSize)
	ctx := []byte("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")
	a, err := Ed25519Key(root, NamedParty, 0, ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Ed25519Key(root, OrganisationOwner, 0, ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Equal(b) {
		t.Fatal("one key for a named party and an owner")
	}
}
