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
// buildmode's own tests), a production binary cannot reach one. This is a
// tripwire, not the proof: the proof is the behaviour tests, which present the
// reports only a development build accepts to a production build through the
// routes and see them refused. It is static rather than a counter the code
// would bump, because a counter is a variable the production code writes.
//
// What it covers: every non-test file of this package. A development step is
// any reference to the development attestation root (VerifyDevSNPReport,
// DevAttestationReport, GenerateDevSNPReport) or the development measurement
// (DevMeasurement), called or passed as a value; any assignment of the
// unchecked-measurement flag (measurementNotChecked =, a new one made true with
// := or var, or a field or composite literal set to true); a return of true in its place; the development owner's
// refusal of a machine launched as production (launched_as_production); and
// every string literal saying DEVELOPMENT BUILD. Each must be inside an if
// that requires buildmode.IsDev(), or after an if in the same block that
// returns unless buildmode.IsDev(), or in a function every use of which in this
// package is itself so guarded (followed through callers, by name). One guard
// is read by its shape rather than its spelling: an `if !v.Permitted` directly
// inside `if secureenclave.FoundingPermitted(v, buildmode.IsDev())`, since
// FoundingPermitted is v.Permitted || dev.
//
// What it cannot see: a development literal built by concatenation or
// formatting; a development step in another package, reached through a
// function this package calls; a function value passed across packages and
// called there; a guard spelt otherwise than buildmode.IsDev(), such as a
// variable holding its value; and two functions of one name in this package,
// which it treats as one.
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
			if isADevelopmentStep(n, ancestors) {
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

func isADevelopmentStep(n ast.Node, ancestors []ast.Node) bool {
	isTrue := func(e ast.Expr) bool { id, ok := e.(*ast.Ident); return ok && id.Name == "true" }
	switch n := n.(type) {
	case *ast.SelectorExpr:
		if pkg, ok := n.X.(*ast.Ident); ok && pkg.Name == "secureenclave" {
			switch n.Sel.Name {
			case "VerifyDevSNPReport", "DevAttestationReport", "GenerateDevSNPReport", "DevMeasurement":
				return true
			}
		}
	case *ast.AssignStmt:
		if n.Tok == token.DEFINE {
			// A new flag set to true where it is made counts; one made from
			// what a check answered does not.
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "measurementNotChecked" &&
					i < len(n.Rhs) && len(n.Lhs) == len(n.Rhs) && isTrue(n.Rhs[i]) {
					return true
				}
			}
			return false
		}
		if n.Tok != token.ASSIGN {
			return false
		}
		for i, lhs := range n.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == "measurementNotChecked" {
				return true
			}
			if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "MeasurementNotChecked" &&
				i < len(n.Rhs) && isTrue(n.Rhs[i]) {
				return true
			}
		}
	case *ast.ValueSpec:
		for i, name := range n.Names {
			if name.Name == "measurementNotChecked" && i < len(n.Values) && isTrue(n.Values[i]) {
				return true
			}
		}
	case *ast.KeyValueExpr:
		if id, ok := n.Key.(*ast.Ident); ok && strings.EqualFold(id.Name, "measurementNotChecked") && isTrue(n.Value) {
			return true
		}
	case *ast.ReturnStmt:
		for i := len(ancestors) - 1; i >= 0; i-- {
			fn, ok := ancestors[i].(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Type.Results == nil {
				return false
			}
			at := 0
			for _, field := range fn.Type.Results.List {
				for _, name := range field.Names {
					if name.Name == "measurementNotChecked" && at < len(n.Results) && isTrue(n.Results[at]) {
						return true
					}
					at++
				}
				if len(field.Names) == 0 {
					at++
				}
			}
			return false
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
			if a.Body == inner && permittedOnlyInDevelopment(a, ancestors[:i]) {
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

// permittedOnlyInDevelopment is `if !v.Permitted` directly inside the body of
// `if secureenclave.FoundingPermitted(v, buildmode.IsDev())`: FoundingPermitted
// is v.Permitted || dev, so the inner body runs only in a development build.
func permittedOnlyInDevelopment(inner *ast.IfStmt, ancestors []ast.Node) bool {
	not, ok := inner.Cond.(*ast.UnaryExpr)
	if !ok || not.Op != token.NOT {
		return false
	}
	field, ok := not.X.(*ast.SelectorExpr)
	if !ok || field.Sel.Name != "Permitted" {
		return false
	}
	v, ok := field.X.(*ast.Ident)
	if !ok || len(ancestors) < 2 {
		return false
	}
	body, ok := ancestors[len(ancestors)-1].(*ast.BlockStmt)
	if !ok {
		return false
	}
	outer, ok := ancestors[len(ancestors)-2].(*ast.IfStmt)
	if !ok || outer.Body != body {
		return false
	}
	call, ok := outer.Cond.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 || !isIsDev(call.Args[1]) {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "FoundingPermitted" {
		return false
	}
	arg, ok := call.Args[0].(*ast.Ident)
	return ok && arg.Name == v.Name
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
