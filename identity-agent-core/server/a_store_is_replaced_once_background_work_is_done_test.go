package server

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"time"

	"identity-agent-core/store"
)

// replaceStore gives s another store, once the work s started in the
// background has finished with the one it has. An event that is committed
// starts such work (telling the witnesses), and it reads s.DataStore for as
// long as it runs, so a store assigned meanwhile is a data race, and that work
// may run against either store.
//
// It is how a test changes the store of a server it already has. Call it only
// while no request to s is in flight, since one could start more work once the
// wait is over. A server made by New runs a loop that ends only with the
// server, so the wait would never be over: call endWhatNewStarted first.
func replaceStore(t testing.TB, s *CoreServer, with store.Store) {
	t.Helper()
	if !s.waitForBackground(backgroundStopWait) {
		t.Fatal("the store cannot be replaced safely: the server's background work is still running")
	}
	s.DataStore = with
}

// endWhatNewStarted ends the background work New started, the witness heartbeat
// loop, for a test that does not need it, and leaves s able to start more. What
// New has the witness service settle reads the store too, and ends by itself, so
// that is waited for. Like replaceStore, call it only while no request to s is in
// flight.
func endWhatNewStarted(t testing.TB, s *CoreServer) {
	t.Helper()
	if !s.endBackground(backgroundStopWait) {
		t.Fatal("the background work New started did not end")
	}
	s.background = backgroundWork{}
	if s.WitnessService == nil {
		return
	}
	settled := make(chan struct{})
	go func() { defer close(settled); s.WitnessService.Wait() }()
	select {
	case <-settled:
	case <-time.After(backgroundStopWait):
		t.Fatal("what New has the witness service settle did not end")
	}
}

// The work a commit starts in the background may begin late. The store is not
// replaced under it: it reads the one it was started with. Under the race
// detector this also fails if the two are not kept apart.
func TestAStoreIsReplacedOnceBackgroundWorkIsDone(t *testing.T) {
	s := appHeldCore(t)
	before := s.DataStore
	var read store.Store
	s.inBackground(func(context.Context) {
		time.Sleep(50 * time.Millisecond)
		read = s.DataStore
	})
	after := exchangesUnreadable{before}
	replaceStore(t, s, after)
	if read != before {
		t.Fatalf("the background work read %T, not the store it was started with", read)
	}
	if s.DataStore != store.Store(after) {
		t.Fatalf("the server's store is %T, not the one it was given", s.DataStore)
	}
}

// Every test replaces a server's store through replaceStore, so none does it
// while background work reads it. Every file is read, not only the tests:
// fixtures tests share are in files that are not named as tests.
func TestNothingAssignsAServersStoreItself(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var helper int
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f.Name(), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range parsed.Decls {
			fn, _ := d.(*ast.FuncDecl)
			ast.Inspect(d, func(n ast.Node) bool {
				a, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for _, to := range a.Lhs {
					field, ok := to.(*ast.SelectorExpr)
					if !ok || field.Sel.Name != "DataStore" {
						continue
					}
					if fn != nil && fn.Recv == nil && fn.Name.Name == "replaceStore" {
						helper++
						continue
					}
					t.Errorf("%s assigns a server's DataStore: use replaceStore, which waits for the background work reading it",
						fset.Position(a.Pos()))
				}
				return true
			})
		}
	}
	if helper != 1 {
		t.Fatalf("found %d assignments in replaceStore, want 1: this test no longer sees what it checks", helper)
	}
}
