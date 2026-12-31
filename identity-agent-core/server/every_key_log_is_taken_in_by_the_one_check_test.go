package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Where a key log is read, and is not one this Identity Agent takes in, the
// code says so and why, beside the call: this mark and a reason after it.
const notTakenIn = "key log not taken in:"

// What verifies a key log, or fetches and verifies one. Code of this package
// that calls one of them is judging a key log itself.
var verifiesAKeyLog = map[string]bool{
	"ValidateKEL": true, "ValidateKELBytes": true, "ValidateKELFromBytes": true,
	"ValidateSignedKEL": true, "VerifiedLogOf": true, "ResolveOobi": true, "ResolveOobiWith": true,
	"KeyFromOOBI": true, "IdentityFromOOBI": true, "KeyFromKeyLog": true,
}

// The steps of the one way, and the only functions that may take each. Whoever
// else calls one goes round the check.
var onlyFrom = map[string][]string{
	"SaveContactKEL":             {"keepCheckedKeyLog"},
	"VerifyKel":                  {"runWatcherOnKel"},
	"runWatcherOnKel":            {"watchedLog"},
	"watchedLog":                 {"checkKeyLog"},
	"issuerLogForVerification":   {"issuerForVerification"},
	"issuanceLogForVerification": {"issuerForVerification"},
	"registryLogFromWitnesses":   {"issuanceLogForVerification", "lookAtTheIssuersRecords"}, // both start from a checked log and check what is added
	"type checkedKeyLog":         {"checkKeyLog"},
}

// goesRoundTheCheck is every place in a file that takes in a key log without
// checkKeyLog, as "function: what it does".
func goesRoundTheCheck(fset *token.FileSet, f *ast.File) []string {
	var found []string
	// The lines a reason stands on, each counted for the statement after it.
	reasons := map[int]bool{}
	for _, group := range f.Comments {
		for _, c := range group.List {
			if _, why, ok := strings.Cut(c.Text, notTakenIn); ok && len(strings.TrimSpace(why)) > 10 {
				reasons[fset.Position(group.End()).Line+1] = true
			}
		}
	}
	for _, d := range f.Decls {
		where, body := "a declaration", ast.Node(d)
		if fn, ok := d.(*ast.FuncDecl); ok {
			where = fn.Name.Name
		}
		mayCall := func(step string) bool {
			for _, name := range onlyFrom[step] {
				if name == where {
					return true
				}
			}
			return false
		}
		builds, reads := false, false
		// Every mention counts, not only a call: a function handed on as a value
		// is called somewhere this test cannot follow.
		mention := func(id *ast.Ident) {
			name := id.Name
			if _, step := onlyFrom[name]; step && name != where && !mayCall(name) {
				found = append(found, where+": uses "+name)
			}
			if verifiesAKeyLog[name] && where != "checkKeyLog" && !reasons[fset.Position(id.Pos()).Line] {
				found = append(found, where+": judges a key log with "+name)
			}
			if name == "DriverVerifyCredentialRequest" {
				builds = true
			}
			if name == "issuerForVerification" {
				reads = true
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "checkedKeyLog" && len(n.Elts) > 0 && !mayCall("type checkedKeyLog") {
					found = append(found, where+": makes a checkedKeyLog by hand")
				}
			case *ast.Ident:
				mention(n)
			}
			return true
		})
		if builds && !reads && where != "verifyCredentialHere" {
			found = append(found, where+": has a credential verified without issuerForVerification")
		}
	}
	return found
}

// Every key log somebody else shows is taken in by checkKeyLog. This reads the
// code and finds by itself whatever does not: a new route needs no entry here.
//
// Fails when any code of this package keeps a contact's key log, asks the
// watcher, reads an issuer's log or verifies a key log outside the one way, and
// when any other package of the module keeps a contact's key log.
func TestEveryKeyLogIsTakenInByTheOneCheck(t *testing.T) {
	fset := token.NewFileSet()
	files, checked := 0, false
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		if f.Name.Name == "server" && filepath.Dir(path) == filepath.Join("..", "server") {
			files++
			for _, g := range goesRoundTheCheck(fset, f) {
				t.Errorf("%s: %s", path, g)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if fn, ok := n.(*ast.FuncDecl); ok && fn.Name.Name == "checkKeyLog" {
					checked = true
				}
				return true
			})
			return nil
		}
		if f.Name.Name == "store" {
			return nil // where it is kept
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "SaveContactKEL" {
				t.Errorf("%s: keeps a contact's key log, which only package server's checkKeyLog may lead to", fset.Position(id.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 || !checked {
		t.Fatalf("read %d files of this package, checkKeyLog found: %v: this test no longer looks where the code is", files, checked)
	}
	if t.Failed() {
		t.Logf("take the log in through checkKeyLog. Where it is not a log this Identity Agent takes in, "+
			"write %q and the reason in a comment on the line above the call", notTakenIn)
	}
}

// The search itself finds each way round, and leaves alone what is right.
func TestTheSearchFindsEachWayRound(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"keeps a log itself", `s.DataStore.SaveContactKEL(rec)`, "uses SaveContactKEL"},
		{"hands the store's function on", `keep := s.DataStore.SaveContactKEL; keep(rec)`, "uses SaveContactKEL"},
		{"verifies a log itself", `s.KeriDriver.ValidateKEL(aid, kel)`, "judges a key log with ValidateKEL"},
		{"writes the check's answer itself", `s.keepCheckedKeyLog(checkedKeyLog{aid: "E", verified: true})`, "by hand"},
		{"reads an issuer beside the check", `s.issuerLogForVerification(aid)`, "uses issuerLogForVerification"},
		{"verifies a credential beside the check", `s.verify(&drivers.DriverVerifyCredentialRequest{})`, "without issuerForVerification"},
		{"gives no reason", "// " + notTakenIn + "\n\ts.KeriDriver.ValidateKEL(aid, kel)", "judges a key log"},
		{"gives a reason elsewhere", "// " + notTakenIn + " this agent's own log\n\tx := 1\n\ts.KeriDriver.ValidateKEL(aid, kel)", "judges a key log"},
		{"gives its reason", "// " + notTakenIn + " this agent's own log\n\ts.KeriDriver.ValidateKEL(aid, kel)", ""},
		{"goes the one way", `checked, err := s.checkKeyLog(ctx, shown); s.keepCheckedKeyLog(checked)`, ""},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", "package server\n\nfunc (s *CoreServer) aNewRoute() {\n\t"+c.body+"\n}\n", parser.ParseComments)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := strings.Join(goesRoundTheCheck(fset, f), "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: found %q, want %q", c.name, got, c.want)
		}
	}
}
