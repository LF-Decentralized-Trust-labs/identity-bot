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
}

// Nothing in this package changes a setting outside a test, whichever system
// or build tag its file is for: a running core keeps the value each is
// declared with. The fixtures other packages' tests share (sharedFixtures) may
// change one for the test they are given. What another package does with those
// is not looked at here; addontest.New, which hands them out, refuses a program
// that is not a test.
func TestOnlyATestChangesASetting(t *testing.T) {
	src := thisPackagesSource(t)
	// If these were not seen to be settings, the check below would pass and
	// prove nothing.
	for _, name := range []string{"handOversAreBuilt", "keyDrawSource", "ceremonyClock", "anchorEvery"} {
		if !src.isASetting(src.pkg.Scope().Lookup(name)) {
			t.Errorf("%s is not found to be a setting", name)
		}
	}
	for _, id := range src.settingsChangedOutsideTests() {
		t.Errorf("%s uses %s in a way that could change a setting; outside a test a setting is only read, with get()",
			src.fset.Position(id.Pos()), id.Name)
	}
}

// packageSource is this package's source, its tests apart from the rest, with
// what each name in it stands for.
type packageSource struct {
	fset        *token.FileSet
	core, tests []*ast.File
	// shipped is every file that is not a _test.go file: the core, the
	// fixtures shared with other packages, and the files for another system or
	// a build tag, whose names are not resolved.
	shipped []*ast.File
	pkg     *types.Package
	info    *types.Info
	holds   map[types.Object]ast.Node // a function's body, or a package variable's first value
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
		if !strings.HasSuffix(name, "_test.go") {
			p.shipped = append(p.shipped, f)
		}
	}
	for _, name := range dir.IgnoredGoFiles {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(p.fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		p.shipped = append(p.shipped, f)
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

// sharedFixtures are the files of fixtures other packages' tests use too, so
// not _test.go files. An add-on reaches them through addontest.New only, which
// refuses a program that is not a test.
var sharedFixtures = map[string]bool{"fixtures_for_tests.go": true, "addon_fixtures.go": true}

// settingsChangedOutsideTests is where code outside a test does anything with
// a setting but declare it and read it (get): sets it, puts another in its
// place, or hands it on under another name.
//
// Only a shared fixture may change one, through setFor or another such
// fixture, and only for the test it was itself given (testGivenTo). Nothing
// else outside a test may name setFor or a fixture that changes a setting, not
// even as an interface's method.
func (p *packageSource) settingsChangedOutsideTests() []*ast.Ident {
	changers := map[string]bool{"setFor": true}
	for {
		var changed []*ast.Ident
		before := len(changers)
		for _, f := range p.shipped {
			shared := sharedFixtures[p.fset.File(f.Pos()).Name()]
			for _, d := range f.Decls {
				var given types.Object
				fn, _ := d.(*ast.FuncDecl)
				if fn != nil && shared {
					given = p.testGivenTo(fn)
				}
				allowed := map[ast.Expr]bool{}
				if fn != nil && shared {
					allowed[fn.Name] = true
				}
				ast.Inspect(d, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						by := ast.Unparen(n.Fun)
						sel, _ := by.(*ast.SelectorExpr)
						if sel != nil && sel.Sel.Name == "get" {
							allowed[ast.Unparen(sel.X)] = true
						}
						if given == nil || !changers[calledBy(n)] || len(n.Args) == 0 {
							break
						}
						if t, ok := ast.Unparen(n.Args[0]).(*ast.Ident); ok && p.info.Uses[t] == given {
							changers[fn.Name.Name] = true
							if sel != nil {
								by = sel.Sel
							}
							allowed[by] = true
							if calledBy(n) == "setFor" && len(n.Args) > 1 {
								allowed[ast.Unparen(n.Args[1])] = true
							}
						}
					case *ast.Ident:
						if (changers[n.Name] || p.isASetting(p.usedAs(n))) && !allowed[n] {
							changed = append(changed, n)
						}
					}
					return true
				})
			}
		}
		if len(changers) == before {
			return changed
		}
	}
}

// testGivenTo is the test fn is given, its first parameter, a coretypes.TB; or
// nil if it has none there, or puts another in its place.
func (p *packageSource) testGivenTo(fn *ast.FuncDecl) types.Object {
	params := fn.Type.Params.List
	if fn.Body == nil || len(params) == 0 || len(params[0].Names) == 0 {
		return nil
	}
	if of, ok := params[0].Type.(*ast.SelectorExpr); !ok || of.Sel.Name != "TB" {
		return nil
	}
	given := p.info.Defs[params[0].Names[0]]
	is := func(e ast.Expr) bool {
		id, ok := ast.Unparen(e).(*ast.Ident)
		return ok && (p.info.Uses[id] == given || p.info.Uses[id] == nil && id.Name == given.Name())
	}
	replaced := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, to := range n.Lhs {
				replaced = replaced || is(to)
			}
		case *ast.RangeStmt:
			replaced = replaced || is(n.Key) || is(n.Value)
		case *ast.UnaryExpr:
			replaced = replaced || n.Op == token.AND && is(n.X)
		}
		return true
	})
	if replaced {
		return nil
	}
	return given
}

// usedAs is what id, where it is used, stands for. Where that is not resolved
// (in a file for another system or a build tag, or where a loop assigns it
// from what another package gives) it is whatever this package declares by
// that name.
func (p *packageSource) usedAs(id *ast.Ident) types.Object {
	if o := p.info.Uses[id]; o != nil {
		return o
	}
	if _, declared := p.info.Defs[id]; declared {
		return nil
	}
	return p.pkg.Scope().Lookup(id.Name)
}
