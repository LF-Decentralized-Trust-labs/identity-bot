package sqlitedb

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// A loop over rows ends the same way when the rows are finished and when reading
// them failed. Only Err tells the two apart, so every such loop asks it afterwards:
// otherwise a list that broke off is taken for the whole one.
func TestEveryLoopOverRowsAsksWhetherItBrokeOff(t *testing.T) {
	loops := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files := token.NewFileSet()
		f, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		found, unasked := loopsOverRows(f)
		loops += found
		for _, at := range unasked {
			t.Errorf("%s: this loop over rows never asks Err once it has ended, so a read that broke off looks complete", files.Position(at))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if loops == 0 {
		t.Fatal("no loop over rows was found: this test no longer sees what it checks")
	}
}

// loopsOverRows counts the loops `for x.Next()` in f, and says where those are whose
// x is not asked Err after the loop, in the function the loop stands in.
func loopsOverRows(f *ast.File) (found int, unasked []token.Pos) {
	var bodies []*ast.BlockStmt
	ast.Inspect(f, func(n ast.Node) bool {
		switch fn := n.(type) {
		case *ast.FuncDecl:
			if fn.Body != nil {
				bodies = append(bodies, fn.Body)
			}
		case *ast.FuncLit:
			bodies = append(bodies, fn.Body)
		}
		return true
	})
	for _, body := range bodies {
		inThisFunction(body, func(n ast.Node) {
			loop, ok := n.(*ast.ForStmt)
			if !ok || loop.Cond == nil {
				return
			}
			rows := calledOn(loop.Cond, "Next")
			if rows == "" {
				return
			}
			found++
			asked := false
			inThisFunction(body, func(n ast.Node) {
				if e, ok := n.(ast.Expr); ok && n.Pos() >= loop.End() && calledOn(e, "Err") == rows {
					asked = true
				}
			})
			if !asked {
				unasked = append(unasked, loop.Pos())
			}
		})
	}
	return found, unasked
}

// inThisFunction visits what stands in body, without the functions written inside it.
func inThisFunction(body *ast.BlockStmt, visit func(ast.Node)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, inner := n.(*ast.FuncLit); inner {
			return false
		}
		if n != nil {
			visit(n)
		}
		return true
	})
}

// calledOn is the name of x where e is the call x.method(), or nothing.
func calledOn(e ast.Expr, method string) string {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return ""
	}
	of, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || of.Sel.Name != method {
		return ""
	}
	x, ok := of.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return x.Name
}
