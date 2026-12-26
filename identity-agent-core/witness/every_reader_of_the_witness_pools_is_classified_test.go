package witness

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// What a function that reads the service witnesses does with them.
const (
	// chooses decides whom an identity names, or says whom it relies on. It
	// reads BootstrapPool, so a witness that may only be found never reaches it.
	chooses = "chooses"
	// finds looks up a witness somebody already named: to read what it holds,
	// to send it an event, or to judge who named it. It reads FindableWitnesses.
	finds = "finds"
	// carries hands the registry's lists on and takes nothing from them. It uses
	// only names that carry, unless it is one of theCarriersThatRead. The registry
	// is such a name, so a carrier that took a witness out of it is not seen here.
	carries = "carries"
)

// theReaders is every function that reads the service witnesses. A new one is
// added here with what it does. When in doubt it chooses: a finder that reads
// too little fails to find, and a chooser that reads too much writes a witness
// nobody meant to rely on into a founding for good.
var theReaders = map[string]string{
	"witness.defaultBootstrapWitness":  chooses,
	"witness.oneBootstrapFor":          chooses,
	"witness.Service.DesignationDrift": chooses,

	"witness.Service.designatedTargets": finds,
	"witness.Service.KnownAddresses":    finds,
	// These find through Service.designatedTargets.
	"witness.Service.AskTips":               finds,
	"witness.Service.AskToCoverDelegatesOf": finds,
	"witness.Service.BringUpToDate":         finds,
	"witness.Service.BroadcastToDesignated": finds,
	"witness.Service.EventsHeldAt":          finds,
	"witness.Service.KelHeldByEach":         finds,
	"witness.Service.cutAndNotTold":         finds,
	"witness.Service.witnessesToReach":      finds,

	"server.CoreServer.askTheWitnesses":               finds,
	"server.CoreServer.theOrganisationsLogAsFollowed": finds,
	"server.CoreServer.noLaterEstablishmentWitnessed": finds,
	"server.CoreServer.registryLogFromWitnesses":      finds,
	"server.CoreServer.witnessesWithKnownAddresses":   finds,
	"server.CoreServer.readTheWitnessedLogAs":         finds,
	"server.CoreServer.foundingWitnessRule":           finds,

	"witness.BootstrapPool":               carries,
	"witness.FindableWitnesses":           carries,
	"server.New":                          carries,
	"server.CoreServer.registryWitnesses": carries,
	"witness.mayOnlyBeFound":              carries, // says which list a witness is on

	// These hold, show or change the registry and take no witness from it.
	"server.newAuthTestServer":              carries,
	"server (server.go)":                    carries,
	"server.CoreServer.handleListProviders": carries,
	"server.CoreServer.handleAddProvider":   carries,
}

// theCarriersThatRead are the only carriers that may read a pool: they are what
// the wider pool is made with, and what says which list a witness is on.
var theCarriersThatRead = map[string]bool{
	"witness.FindableWitnesses": true,
	"witness.mayOnlyBeFound":    true,
}

// theNames are the ways to the service witnesses, and which kind of reader may
// use each. The provider registry itself is among them (theRegistry), so that a
// reader that goes round both lists is found too. What a function hands on under
// another name is followed only where that name stands here.
var theNames = map[string]string{
	"BootstrapPool":               chooses,
	"FindableWitnesses":           finds,
	"KnownAddresses":              finds,
	"designatedTargets":           finds,
	"witnessesWithKnownAddresses": finds,
	"BootstrapWitnesses":          carries,
	"LookupWitnesses":             carries,
	"registryWitnesses":           carries,
	"CapabilityWitness":           carries,
	"CapabilityWitnessLookup":     carries,
	`"witness-lookup"`:            carries,
	theRegistry:                   carries,
}

// theRegistry stands for any use of the registry: of the core's field that holds
// it, or of anything its package gives.
const theRegistry = "the provider registry"

const theRegistrysPackage = "identity-agent-core/provider"

// importedAs is what f calls the package at path, or "".
func importedAs(f *ast.File, path string) string {
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == path {
			if im.Name != nil {
				return im.Name.Name
			}
			return p[strings.LastIndex(p, "/")+1:]
		}
	}
	return ""
}

// readersIn finds each function under root that uses one of theNames, with the
// names it uses. A use outside any function is given to its file.
func readersIn(t *testing.T, root string) map[string]map[string]string {
	t.Helper()
	found := map[string]map[string]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// The registry's own package defines the words.
			if n := d.Name(); path == filepath.Join(root, "provider") || n == "testdata" || (len(n) > 1 && strings.HasPrefix(n, ".") && n != "..") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		registry := importedAs(f, theRegistrysPackage)
		for _, decl := range f.Decls {
			if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
				continue
			}
			who, declares := f.Name.Name+" ("+filepath.Base(path)+")", ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				declares = fn.Name.Name
				who = f.Name.Name + "." + receiverOf(fn) + declares
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				name := ""
				switch n := n.(type) {
				case *ast.Ident:
					name = n.Name
					if name == "Providers" || (registry != "" && name == registry && n.Obj == nil) { // Obj: a variable of that name
						name = theRegistry
					}
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil {
						name = strconv.Quote(s)
					}
				}
				if _, ours := theNames[name]; !ours || name == declares {
					return true
				}
				if found[who] == nil {
					found[who] = map[string]string{}
				}
				found[who][name] = fset.Position(n.Pos()).String()
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func receiverOf(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	typ := fn.Recv.List[0].Type
	if p, ok := typ.(*ast.StarExpr); ok {
		typ = p.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "."
	}
	return "?."
}

// Every function that reads the service witnesses is classified as one that
// chooses or one that finds, and reads the list for that. The readers are
// discovered in the source, so a new one fails here until somebody has said
// which it is.
func TestEveryReaderOfTheWitnessPoolsIsClassified(t *testing.T) {
	found := readersIn(t, "..")
	// The two lists themselves are declared at the top of bootstrap.go.
	declared := "witness (bootstrap.go)"
	if len(found[declared]) != 2 {
		t.Errorf("the two lists are not declared where this test expects them: %v", found[declared])
	}
	delete(found, declared)

	var who []string
	for w := range found {
		who = append(who, w)
	}
	sort.Strings(who)
	for _, w := range who {
		role, classified := theReaders[w]
		for name, at := range found[w] {
			switch {
			case !classified:
				t.Errorf("%s: %s uses %s and is not classified. Say in theReaders whether it chooses a witness for an "+
					"identity (then it reads BootstrapPool) or finds one somebody named (then it reads FindableWitnesses). "+
					"In doubt it chooses.", at, w, name)
			case theNames[name] != role && !theCarriersThatRead[w]:
				t.Errorf("%s: %s is classified as one that %s, and uses %s", at, w, role, name)
			}
		}
	}
	for w := range theReaders {
		if found[w] == nil {
			t.Errorf("%s is classified and reads no service witness any more: take it out of theReaders", w)
		}
	}
}
