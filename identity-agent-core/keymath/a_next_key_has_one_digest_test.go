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

// There is one next-key digest, iacrypto.NextKeyDigest, and it is the one
// place a classical key in whatever spelling it arrived in is put into the
// form the engine commits to. keymath once called keri-go's NextDigest on the
// key as given, and so committed to a different digest from the engine's for a
// key in plain base64.
//
// This reads every source file of the module and fails on any reference to
// keri-go's NextDigest outside the functions below (a method as
// Receiver.Name), each of which digests a
// key it has already put into its one written form, or a post-quantum key that
// iacrypto.NextKeyDigest does not take. A new reference has to be added here
// with its reason, or go through iacrypto.NextKeyDigest. An entry that no
// longer matches anything fails too, so the list stays true. A function named
// NextKeyDigest outside iacrypto must call iacrypto.NextKeyDigest.
var digestsKeriGoDirectly = map[string]string{
	"iacrypto/pq_prerotation.go:NextKeyDigest":              "the one next-key digest",
	"iacrypto/pq_prerotation.go:PostQuantumNextKeyFromSeed": "a post-quantum key, which NextKeyDigest does not take",
	"iacrypto/hybrid_inception.go:materialToCESR":           "an Ed25519 key it has just written as qb64, and a post-quantum key",
	"iacrypto/ed25519_inception.go:buildEd25519Inception":   "an Ed25519 key it has just written as qb64",
	"keriengine/engine.go:Engine.Rotate":                    "the revealed key, after normaliseKey",
	"keriengine/engine.go:Engine.RotateToMultisig":          "the first key, after normaliseKey",
	"keriengine/verify.go:Engine.GenerateMultisigEvent":     "each next key, after normaliseKey",
	"keriengine/one_append_path.go:opensPriorNext":          "a key as an event lists it, classical or post-quantum",
	"drivers/signedlog/signedlog.go:Keys.digest":            "a test log's own keys, which it wrote as qb64",
}

func TestThereIsOneNextKeyDigest(t *testing.T) {
	const root = ".."
	used := map[string]bool{}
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
		rel = filepath.ToSlash(rel)
		inIacrypto := strings.HasPrefix(rel, "iacrypto/") && !strings.Contains(strings.TrimPrefix(rel, "iacrypto/"), "/")
		keriName, iacryptoName := importName(f, "github.com/grapeid/keri-go"), importName(f, "identity-agent-core/iacrypto")
		if keriName != "" {
			// Every reference, called or passed as a value, with the function
			// it sits in ("" at package level).
			for _, decl := range f.Decls {
				where := ""
				if fn, ok := decl.(*ast.FuncDecl); ok {
					where = funcName(fn)
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "NextDigest" {
						return true
					}
					if id, ok := sel.X.(*ast.Ident); !ok || id.Name != keriName {
						return true
					}
					key := rel + ":" + where
					if _, ok := digestsKeriGoDirectly[key]; ok {
						used[key] = true
						return true
					}
					t.Errorf("%s digests a key with keri-go's NextDigest directly, a second next-key digest; "+
						"call iacrypto.NextKeyDigest, or add %q with its reason", fset.Position(sel.Pos()), key)
					return true
				})
			}
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || inIacrypto || fn.Recv != nil || fn.Name.Name != "NextKeyDigest" {
				continue
			}
			if iacryptoName == "" || !callsFunc(fn.Body, iacryptoName, "NextKeyDigest") {
				t.Errorf("%s: NextKeyDigest does not call iacrypto.NextKeyDigest, so it is a "+
					"second next-key digest", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range digestsKeriGoDirectly {
		if !used[key] {
			t.Errorf("%s is listed as digesting with keri-go directly and no longer does: remove it", key)
		}
	}
}

// funcName is a function's name, or a method's as Receiver.Name, so two
// methods of one name in a file are told apart.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if idx, ok := t.(*ast.IndexExpr); ok {
		t = idx.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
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
