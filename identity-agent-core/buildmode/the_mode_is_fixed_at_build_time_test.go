package buildmode

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The build mode is set by the linker and by nothing else. These read the
// package's own source, and the module's, so a change that would let a running
// binary change its mode fails here rather than being noticed later:
//
//   - nothing in the package is an exported variable, so no other package can
//     assign one;
//   - rawMode and mode are written only where they are declared, and their
//     address is never taken, so no function can change them;
//   - the package imports nothing that reads the environment, the command
//     line or memory directly;
//   - no file in the module reaches into the package with go:linkname.
//
// Tests choose the mode the same way a build does, with
// -ldflags "-X identity-agent-core/buildmode.rawMode=dev"; there is no hook.

// theModeVariables are the two the mode lives in.
var theModeVariables = map[string]bool{"rawMode": true, "mode": true}

func thisPackagesSource(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		t.Fatal("found none of this package's source")
	}
	return fset, files
}

func TestNoOtherPackageCanSetTheMode(t *testing.T) {
	fset, files := thisPackagesSource(t)
	for _, f := range files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				for _, name := range spec.(*ast.ValueSpec).Names {
					if name.IsExported() {
						t.Errorf("%s: %s is an exported variable, which another package could assign",
							fset.Position(name.Pos()), name.Name)
					}
				}
			}
		}
	}
}

func TestTheModeIsWrittenOnlyWhereItIsDeclared(t *testing.T) {
	fset, files := thisPackagesSource(t)
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && theModeVariables[id.Name] {
						t.Errorf("%s: %s is assigned after it is declared", fset.Position(id.Pos()), id.Name)
					}
				}
			case *ast.IncDecStmt:
				if id, ok := n.X.(*ast.Ident); ok && theModeVariables[id.Name] {
					t.Errorf("%s: %s is changed after it is declared", fset.Position(id.Pos()), id.Name)
				}
			case *ast.UnaryExpr:
				if id, ok := n.X.(*ast.Ident); ok && n.Op == token.AND && theModeVariables[id.Name] {
					t.Errorf("%s: the address of %s is taken, so it could be written through",
						fset.Position(id.Pos()), id.Name)
				}
			}
			return true
		})
	}
}

func TestTheModeIsReadFromNothingAtRunTime(t *testing.T) {
	refused := map[string]bool{"os": true, "flag": true, "syscall": true, "unsafe": true,
		"reflect": true, "plugin": true}
	fset, files := thisPackagesSource(t)
	for _, f := range files {
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if refused[path] || strings.HasPrefix(path, "golang.org/x/sys") {
				t.Errorf("%s: the package imports %q, which could read or change the mode at run time",
					fset.Position(imp.Pos()), path)
			}
		}
	}
}

func TestNothingInTheModuleLinksIntoThePackage(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the module root is not where this test expects it: %v", err)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//go:linkname") && strings.Contains(line, "buildmode") {
				t.Errorf("%s reaches into the build mode with go:linkname: %s", path, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
