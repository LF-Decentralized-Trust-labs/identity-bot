package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// Every development-only step in how an owner checks a machine's report sits
// behind buildmode.IsDev(), read from the source. With the build mode fixed by
// the linker (package buildmode's own tests), a production binary cannot reach
// one. A static check rather than a counter the code would bump, because a
// counter is a variable the production code writes, and this proof adds
// nothing to the production code at all.
//
// The steps: trusting the development root, comparing with the development
// measurement, going on at an unlisted measurement, saying a measurement went
// unchecked, and every line logged as a development build.
func TestEveryDevelopmentStepOfTheReportCheckIsBehindTheBuildMode(t *testing.T) {
	for _, file := range []string{"adopt_ordering.go", "what_a_development_owner_did_not_check.go"} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if isADevelopmentStep(n) {
				found++
				if !behindTheBuildMode(n, stack) {
					t.Errorf("%s: a development step is not behind buildmode.IsDev()", fset.Position(n.Pos()))
				}
			}
			stack = append(stack, n)
			return true
		})
		if found == 0 {
			t.Errorf("%s: found no development step, so this check has stopped looking at anything", file)
		}
	}
}

func isADevelopmentStep(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.CallExpr:
		if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "secureenclave" &&
				(sel.Sel.Name == "VerifyDevSNPReport" || sel.Sel.Name == "DevMeasurement") {
				return true
			}
			if sel.Sel.Name == "MeasurementHex" {
				return true
			}
		}
	case *ast.AssignStmt:
		if id, ok := n.Lhs[0].(*ast.Ident); ok && id.Name == "unlisted" && n.Tok == token.ASSIGN {
			return true
		}
	case *ast.BasicLit:
		return n.Kind == token.STRING && strings.Contains(n.Value, "DEVELOPMENT BUILD")
	}
	return false
}

// behindTheBuildMode is n inside the body of an if whose condition requires
// buildmode.IsDev(), or after an if that returns unless buildmode.IsDev().
func behindTheBuildMode(n ast.Node, ancestors []ast.Node) bool {
	inner := n
	for i := len(ancestors) - 1; i >= 0; i-- {
		switch a := ancestors[i].(type) {
		case *ast.IfStmt:
			if a.Body == inner && requires(a.Cond, true) {
				return true
			}
		case *ast.BlockStmt:
			for _, st := range a.List {
				if st == inner {
					break
				}
				if is, ok := st.(*ast.IfStmt); ok && requires(is.Cond, false) && endsInReturn(is.Body) {
					return true
				}
			}
		}
		inner = ancestors[i]
	}
	return false
}

// requires is whether cond, being true, needs IsDev() (dev) or !IsDev()
// (!dev): IsDev() itself or a conjunct of it, or for !dev a disjunct of
// !IsDev().
func requires(cond ast.Expr, dev bool) bool {
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return requires(c.X, dev)
	case *ast.BinaryExpr:
		if dev && c.Op == token.LAND {
			return requires(c.X, dev) || requires(c.Y, dev)
		}
		if !dev && c.Op == token.LOR {
			return requires(c.X, dev) || requires(c.Y, dev)
		}
	case *ast.UnaryExpr:
		if !dev && c.Op == token.NOT {
			return isIsDev(c.X)
		}
	case *ast.CallExpr:
		return dev && isIsDev(c)
	}
	return false
}

func isIsDev(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "buildmode" && sel.Sel.Name == "IsDev"
}

func endsInReturn(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}
