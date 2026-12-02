package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Every development-only step in this package sits behind buildmode.IsDev(),
// read from the source. With the build mode fixed by the linker (package
// buildmode's own tests), a production binary cannot reach one. A static check
// rather than a counter the code would bump, because a counter is a variable
// the production code writes, and this proof adds nothing to the production
// code at all.
//
// What it covers: every non-test file of this package. A development step is a
// call to the development attestation root (VerifyDevSNPReport,
// DevAttestationReport, GenerateDevSNPReport), a use of the development
// measurement (DevMeasurement), setting a report's MeasurementNotChecked, the
// development owner's refusal of a machine launched as production
// (launched_as_production), and every string saying DEVELOPMENT BUILD. Each must be inside an if that
// requires buildmode.IsDev(), or after an if in the same block that returns
// unless buildmode.IsDev(), or in a function every use of which in this
// package is itself so guarded (followed through callers, by name).
//
// What it cannot see: a development step in another package, reached through
// a function this package calls (those packages are checked by their own
// tests, or not at all); a guard spelt otherwise than buildmode.IsDev(), such
// as a variable holding its value; a function value passed somewhere and
// called through it, which counts as a use but is followed only to where it
// is named; two functions of one name in this package, which it treats as
// one; and a guard that holds by what a called function returns rather than
// by its spelling, of which there is one, named in reachedOnlyInDevelopment
// with the reason.
func TestEveryDevelopmentStepIsBehindTheBuildMode(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	p := &aPackage{fset: token.NewFileSet(), funcs: map[string]*ast.FuncDecl{}}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(p.fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		p.files = append(p.files, f)
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				p.funcs[fn.Name.Name] = fn
			}
		}
	}
	found := 0
	for _, f := range p.files {
		walkWithAncestors(f, func(n ast.Node, ancestors []ast.Node) {
			if isADevelopmentStep(n) {
				found++
				if !p.guarded(n, ancestors, map[string]bool{}) {
					t.Errorf("%s: a development step is not behind buildmode.IsDev()", p.fset.Position(n.Pos()))
				}
			}
		})
	}
	if found < 5 {
		t.Errorf("found %d development steps, so this check has stopped looking at most of them", found)
	}
}

// reachedOnlyInDevelopment are functions whose development steps are behind
// the build mode by what a function they call returns, which this check
// cannot read. Each is named with the reason; a new entry needs one.
var reachedOnlyInDevelopment = map[string]string{
	"refuseIfThisComputerMayNotFound": "its log line is under `if !v.Permitted` inside " +
		"`if secureenclave.FoundingPermitted(v, buildmode.IsDev())`, and FoundingPermitted is v.Permitted || dev",
}

type aPackage struct {
	fset  *token.FileSet
	files []*ast.File
	funcs map[string]*ast.FuncDecl
}

func walkWithAncestors(root ast.Node, visit func(ast.Node, []ast.Node)) {
	var stack []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		visit(n, stack)
		stack = append(stack, n)
		return true
	})
}

func isADevelopmentStep(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.CallExpr:
		if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "secureenclave" {
				switch sel.Sel.Name {
				case "VerifyDevSNPReport", "DevAttestationReport", "GenerateDevSNPReport", "DevMeasurement":
					return true
				}
			}
		}
	case *ast.AssignStmt:
		for i, lhs := range n.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "MeasurementNotChecked" || i >= len(n.Rhs) {
				continue
			}
			if v, ok := n.Rhs[i].(*ast.Ident); ok && v.Name == "true" {
				return true
			}
		}
	case *ast.BasicLit:
		return n.Kind == token.STRING && (strings.Contains(n.Value, "DEVELOPMENT BUILD") ||
			n.Value == `"launched_as_production"`)
	}
	return false
}

// guarded is whether n is behind the build mode where it stands, or sits in a
// function every use of which is.
func (p *aPackage) guarded(n ast.Node, ancestors []ast.Node, seen map[string]bool) bool {
	if behindTheBuildMode(n, ancestors) {
		return true
	}
	var fn *ast.FuncDecl
	for i := len(ancestors) - 1; i >= 0; i-- {
		if d, ok := ancestors[i].(*ast.FuncDecl); ok {
			fn = d
			break
		}
	}
	if fn == nil || seen[fn.Name.Name] {
		return false
	}
	if _, ok := reachedOnlyInDevelopment[fn.Name.Name]; ok {
		return true
	}
	seen[fn.Name.Name] = true
	uses := 0
	ok := true
	for _, f := range p.files {
		walkWithAncestors(f, func(m ast.Node, anc []ast.Node) {
			if !ok {
				return
			}
			id, isIdent := m.(*ast.Ident)
			if !isIdent || id.Name != fn.Name.Name || id == fn.Name {
				return
			}
			uses++
			if !p.guarded(id, anc, seen) {
				ok = false
			}
		})
	}
	delete(seen, fn.Name.Name)
	return ok && uses > 0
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
