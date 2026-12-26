package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"identity-agent-core/witness"
)

// theTestsPool is the bootstrap pool a test gave, read through
// theTestsBootstrapPool. TestMain installs that one function as
// witness.BootstrapWitnesses for the whole run, so changing the pool is an
// atomic store and never a write of the package variable that a server's
// background work reads (a witnessing pass, the witness service's own loops).
// A test may therefore change the pool part-way through, with its servers
// running, without a data race.
//
// It is a setting like any other, but it is changed through
// usesTheBootstrapPool, never setFor: the variable the core reads belongs to
// another package, which a running core also sets, and the pool is put back
// only once the test's servers have stopped.
var theTestsPool = settingOf[func() []witness.BootstrapWitness](nil)

// theTestsBootstrapPool is the only value witness.BootstrapWitnesses holds
// while the tests run.
func theTestsBootstrapPool() []witness.BootstrapWitness {
	pool := theTestsPool.get()
	if pool == nil {
		return nil
	}
	return pool()
}

// theTestsLookup is theTestsPool for the witnesses that may only be found
// (witness.LookupWitnesses), read through theTestsLookupWitnesses.
var theTestsLookup = settingOf[func() []witness.BootstrapWitness](nil)

func theTestsLookupWitnesses() []witness.BootstrapWitness {
	if listed := theTestsLookup.get(); listed != nil {
		return listed()
	}
	return nil
}

// usesTheLookupWitnesses makes listed the witnesses that may only be found for
// the rest of t, as usesTheBootstrapPool does for those that may be chosen.
func usesTheLookupWitnesses(t testing.TB, listed func() []witness.BootstrapWitness) {
	t.Helper()
	prior := theTestsLookup.set(listed)
	t.Cleanup(func() {
		endTheBackgroundWorkOfItsServers(t)
		theTestsLookup.set(prior)
	})
}

// theTestsPoolIsInPlace is whether witness.BootstrapWitnesses is still the
// function TestMain installed: false once a test has written it directly.
func theTestsPoolIsInPlace() bool {
	return witness.BootstrapWitnesses != nil &&
		reflect.ValueOf(witness.BootstrapWitnesses).Pointer() == reflect.ValueOf(theTestsBootstrapPool).Pointer()
}

// usesTheBootstrapPool makes pool the bootstrap witnesses for the rest of t,
// and puts back the ones before once t ends. It may be called at any point in
// t, as often as t needs, and each call is undone in turn.
//
// Cleanups run last-registered first, so a server t made before the swap
// would still be working when the swap is undone. Its background work is
// ended first, so it never finds the pool changed under it, and only then is
// the pool put back.
func usesTheBootstrapPool(t testing.TB, pool func() []witness.BootstrapWitness) {
	t.Helper()
	if !theTestsPoolIsInPlace() {
		t.Fatal("witness.BootstrapWitnesses was written directly; a test changes the bootstrap pool only through usesTheBootstrapPool")
	}
	prior := theTestsPool.set(pool)
	t.Cleanup(func() {
		endTheBackgroundWorkOfItsServers(t)
		if !theTestsPoolIsInPlace() {
			t.Error("witness.BootstrapWitnesses was written directly during the test; a test changes the bootstrap pool only through usesTheBootstrapPool")
			witness.BootstrapWitnesses = theTestsBootstrapPool
		}
		theTestsPool.set(prior)
	})
}

// A test may change the bootstrap pool while a server's background work is
// reading it, and puts back what it found when it ends.
func TestTheBootstrapPoolChangesSafelyWhileItIsRead(t *testing.T) {
	if theTestsPool.get() != nil {
		t.Fatal("a test before this one left its pool behind")
	}
	t.Run("changed while read", func(t *testing.T) {
		stop := make(chan struct{})
		reading := make(chan struct{})
		done := make(chan struct{})
		// As a server's background work does: it reads the pool, over and over.
		go func() {
			defer close(done)
			_ = witness.BootstrapPool()
			close(reading)
			for {
				select {
				case <-stop:
					return
				default:
					_ = witness.BootstrapPool()
				}
			}
		}()
		defer func() { close(stop); <-done }()
		// The pool changes only once the reader is reading, and many times, so
		// a change that is not safe meets a read.
		<-reading
		var last string
		for i := 0; i < 200; i++ {
			given := []witness.BootstrapWitness{{URL: "http://127.0.0.1:1", Operator: fmt.Sprint("pool ", i)}}
			usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return given })
			last = given[0].Operator
		}
		if got := witness.BootstrapPool(); len(got) != 1 || got[0].Operator != last {
			t.Fatalf("the pool is %+v, not the one given last", got)
		}
	})
	if theTestsPool.get() != nil {
		t.Fatal("the pool a test gave was not put back when it ended")
	}
}

// No test in this package writes witness.BootstrapWitnesses itself. One that
// did would race with the background work of the servers it had made, and
// would leave its pool behind for every test after it. TestMain installs the
// one function, and usesTheBootstrapPool changes what it returns.
func TestNoTestWritesTheBootstrapPoolDirectly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"server.go":                      true, // a running core installs the registry's witnesses
		"main_test.go":                   true, // installs theTestsBootstrapPool
		"a_tests_bootstrap_pool_test.go": true, // puts it back after a direct write
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if allowed[name] {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "BootstrapWitnesses") && !strings.Contains(string(src), "LookupWitnesses") {
			continue
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range as.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if ok && (sel.Sel.Name == "BootstrapWitnesses" || sel.Sel.Name == "LookupWitnesses") {
					t.Errorf("%s writes witness.%s directly; use usesTheBootstrapPool or usesTheLookupWitnesses", fset.Position(as.Pos()), sel.Sel.Name)
				}
			}
			return true
		})
	}
}
