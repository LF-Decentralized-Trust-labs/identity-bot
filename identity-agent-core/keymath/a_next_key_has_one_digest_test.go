package keymath

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"identity-agent-core/iacrypto"
)

// A device works out its next-key commitment with keymath and the engine
// founds with iacrypto. If the two ever disagree for a key, the device commits
// to a digest the engine's own events never produce, and the identity cannot
// rotate. So the device's answer is the engine's answer, for a key in either
// spelling the engine accepts.
func TestTheDevicesNextKeyDigestIsTheEngines(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	qb64 := iacrypto.VerkeyQB64(pub)
	plain := base64.StdEncoding.EncodeToString(pub)

	engines, err := iacrypto.NextKeyDigest(qb64)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{qb64, plain} {
		got, err := NextKeyDigest(key)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if got != engines {
			t.Errorf("keymath commits to %s for %s, and the engine to %s", got, key, engines)
		}
		raw, err := Do("next_key_digest", []byte(`{"key":`+strconv.Quote(key)+`}`))
		if err != nil {
			t.Fatalf("next_key_digest %s: %v", key, err)
		}
		var answer struct{ Digest string }
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		if answer.Digest != engines {
			t.Errorf("the next_key_digest operation commits to %s for %s, and the engine to %s",
				answer.Digest, key, engines)
		}
	}
}

// There is one next-key digest, iacrypto.NextKeyDigest. A second function that
// hands back keri-go's NextDigest of its argument is a second definition of a
// commitment, which is how keymath came to digest a plain base64 key as text
// while the engine digested its canonical form. This reads every source file
// of the module and fails on any function, other than iacrypto.NextKeyDigest,
// that returns keri-go's NextDigest directly, and on any function named
// NextKeyDigest outside iacrypto that does not call iacrypto.NextKeyDigest.
func TestThereIsOneNextKeyDigest(t *testing.T) {
	const root = ".."
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (n == "vendor" || n == "testdata" || n == "node_modules" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		inIacrypto := filepath.Dir(rel) == "iacrypto"
		keriName, iacryptoName := importName(f, "github.com/grapeid/keri-go"), importName(f, "identity-agent-core/iacrypto")
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if inIacrypto && fn.Recv == nil && fn.Name.Name == "NextKeyDigest" {
				continue // the one
			}
			if keriName != "" && returnsCallOf(fn.Body, keriName, "NextDigest") {
				t.Errorf("%s: %s returns keri-go's NextDigest itself, a second next-key digest; "+
					"call iacrypto.NextKeyDigest", rel, fn.Name.Name)
			}
			if !inIacrypto && fn.Recv == nil && fn.Name.Name == "NextKeyDigest" &&
				(iacryptoName == "" || !callsFunc(fn.Body, iacryptoName, "NextKeyDigest")) {
				t.Errorf("%s: NextKeyDigest does not call iacrypto.NextKeyDigest, so it is a "+
					"second next-key digest", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// importName is the name a file refers to an imported package by, or "".
func importName(f *ast.File, path string) string {
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == path {
			if imp.Name != nil {
				return imp.Name.Name
			}
			return path[strings.LastIndex(path, "/")+1:]
		}
	}
	return ""
}

func isCallOf(e ast.Expr, pkg, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

func returnsCallOf(body *ast.BlockStmt, pkg, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if r, ok := n.(*ast.ReturnStmt); ok {
			for _, e := range r.Results {
				if isCallOf(e, pkg, name) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func callsFunc(body *ast.BlockStmt, pkg, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && isCallOf(e, pkg, name) {
			found = true
		}
		return !found
	})
	return found
}
