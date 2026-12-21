package server

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"path"
	"strings"
	"testing"
)

// No test assigns a package variable that a server's background work reads:
// that work may still be running when the test changes the variable or puts it
// back, which is a data race. Such a variable is a setting (settingOf), and a
// test changes it through setFor.
//
// What background work reads is found in the source, not listed: whatever a
// `go` statement reaches, through the functions of this package and through
// any function that hands on what it is given (inBackground does). It follows
// direct calls only, so it can miss a read made through another package, an
// interface, or a variable or field that holds a function, or made only by a
// request's handler. It checks the files built here without extra build tags.
// An assignment is left alone where it cannot race: in init or TestMain,
// before any work runs, or after a Lock in the same function.
func TestNoTestAssignsWhatBackgroundWorkReads(t *testing.T) {
	src := thisPackagesSource(t)
	read := src.readInTheBackground()
	// The walk still reaches what a witnessing pass reads and what a restore
	// reads. If it did not, the check below would pass and prove nothing.
	for _, name := range []string{"movedOnBackoff", "judgeAgainAfter", "restoreWitnessRetry", "witnessClock"} {
		if !read[src.pkg.Scope().Lookup(name)] {
			t.Errorf("%s is not found to be read by background work", name)
		}
	}
	for _, id := range src.assignedInTests() {
		if read[src.info.Uses[id]] {
			t.Errorf("%s assigns %s, which background work reads; make it a setting (settingOf) and change it with setFor",
				src.fset.Position(id.Pos()), id.Name)
		}
	}
	for _, id := range src.settingsChangedOutsideTests() {
		t.Errorf("%s changes a setting outside a test", src.fset.Position(id.Pos()))
	}
}

// packageSource is this package's source, its tests apart from the rest, with
// what each name in it stands for.
type packageSource struct {
	fset        *token.FileSet
	core, tests []*ast.File
	pkg         *types.Package
	info        *types.Info
	holds       map[types.Object]ast.Node // a function's body, or a package variable's first value
}

// noOtherPackage stands in for every package this one imports: only this
// package's own names are wanted, and what the others declare is left
// unknown.
type noOtherPackage struct{}

func (noOtherPackage) Import(at string) (*types.Package, error) {
	p := types.NewPackage(at, path.Base(at))
	p.MarkComplete()
	return p, nil
}

func thisPackagesSource(t *testing.T) *packageSource {
	t.Helper()
	dir, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	p := &packageSource{fset: token.NewFileSet(), holds: map[types.Object]ast.Node{},
		info: &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}}
	for _, name := range append(append(dir.GoFiles, dir.CgoFiles...), dir.TestGoFiles...) {
		f, err := parser.ParseFile(p.fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_for_tests.go") {
			p.tests = append(p.tests, f)
		} else {
			p.core = append(p.core, f)
		}
	}
	// What other packages declare is unknown, so errors are expected; the
	// names of this one are resolved all the same.
	conf := types.Config{Importer: noOtherPackage{}, FakeImportC: true, Error: func(error) {}}
	p.pkg, _ = conf.Check(dir.ImportPath, p.fset, append(append([]*ast.File{}, p.core...), p.tests...), p.info)
	for _, f := range p.core {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					p.holds[p.info.Defs[d.Name]] = d.Body
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok && d.Tok == token.VAR && len(v.Values) == len(v.Names) {
						for i, n := range v.Names {
							p.holds[p.info.Defs[n]] = v.Values[i]
						}
					}
				}
			}
		}
	}
	return p
}

// calls is the function or method c calls, nil where it is not known.
func (p *packageSource) calls(c *ast.CallExpr) types.Object {
	switch f := ast.Unparen(c.Fun).(type) {
	case *ast.Ident:
		return p.info.Uses[f]
	case *ast.SelectorExpr:
		return p.info.Uses[f.Sel]
	}
	return nil
}

// calledBy is the name of the function or method c calls.
func calledBy(c *ast.CallExpr) string {
	switch f := ast.Unparen(c.Fun).(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// startedInTheBackground is everything the core hands to a goroutine: the
// call of each go statement, what is given to time.AfterFunc or a WaitGroup's
// Go, and what is given to a function of the core that itself hands on one of its parameters.
func (p *packageSource) startedInTheBackground() []ast.Node {
	handsOn := map[types.Object]bool{}
	for {
		var started []ast.Node
		before := len(handsOn)
		for _, f := range p.core {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				params := map[types.Object]bool{}
				for _, field := range fn.Type.Params.List {
					for _, n := range field.Names {
						if _, isFunc := field.Type.(*ast.FuncType); isFunc {
							params[p.info.Defs[n]] = true
						}
					}
				}
				start := func(n ast.Node) {
					started = append(started, n)
					ast.Inspect(n, func(n ast.Node) bool {
						if id, ok := n.(*ast.Ident); ok && params[p.info.Uses[id]] {
							handsOn[p.info.Defs[fn.Name]] = true
						}
						return true
					})
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.GoStmt:
						start(n.Call)
					case *ast.CallExpr:
						if by := calledBy(n); handsOn[p.calls(n)] || by == "AfterFunc" || by == "Go" {
							for _, a := range n.Args {
								start(a)
							}
						}
					}
					return true
				})
			}
		}
		if len(handsOn) == before {
			return started
		}
	}
}

// readInTheBackground is every function and package variable of this package
// the core's background work reaches.
func (p *packageSource) readInTheBackground() map[types.Object]bool {
	reached := map[types.Object]bool{}
	for next := p.startedInTheBackground(); len(next) > 0; {
		n := next[0]
		next = next[1:]
		ast.Inspect(n, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if o := p.info.Uses[id]; o != nil && !reached[o] {
				reached[o] = true
				if held := p.holds[o]; held != nil {
					next = append(next, held)
				}
			}
			return true
		})
	}
	return reached
}

// assignedInTests is every variable a test assigns where it could race.
func (p *packageSource) assignedInTests() []*ast.Ident {
	var assigned []*ast.Ident
	// in adds what the body of one function assigns, up to its first Lock, and
	// what each function written inside it does.
	var in func(body *ast.BlockStmt)
	in = func(body *ast.BlockStmt) {
		locked := false
		assigns := func(to ast.Expr) {
			if id, ok := ast.Unparen(to).(*ast.Ident); ok && !locked {
				assigned = append(assigned, id)
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncLit:
				in(n.Body)
				return false
			case *ast.CallExpr:
				locked = locked || calledBy(n) == "Lock"
			case *ast.AssignStmt:
				for _, to := range n.Lhs {
					assigns(to)
				}
			case *ast.IncDecStmt:
				assigns(n.X)
			}
			return true
		})
	}
	for _, f := range p.tests {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && fn.Name.Name != "init" && fn.Name.Name != "TestMain" {
				in(fn.Body)
			}
		}
	}
	return assigned
}

// isASetting is whether o is a package variable made by settingOf.
func (p *packageSource) isASetting(o types.Object) bool {
	made, ok := p.holds[o].(*ast.CallExpr)
	if !ok {
		return false
	}
	by := ast.Unparen(made.Fun)
	if of, ok := by.(*ast.IndexExpr); ok { // settingOf[T](v)
		by = of.X
	}
	id, ok := by.(*ast.Ident)
	return ok && p.info.Uses[id] == p.pkg.Scope().Lookup("settingOf")
}

// settingsChangedOutsideTests is where the core itself changes a setting,
// which only a test may.
func (p *packageSource) settingsChangedOutsideTests() []*ast.Ident {
	var changed []*ast.Ident
	for _, f := range p.core {
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "set" {
				if id, ok := ast.Unparen(s.X).(*ast.Ident); ok && p.isASetting(p.info.Uses[id]) {
					changed = append(changed, id)
				}
			}
			return true
		})
	}
	return changed
}
