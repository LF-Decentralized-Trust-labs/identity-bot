package keyderivation

import (
	"bytes"
	"encoding/base64"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os/exec"
	"strings"
	"testing"

	"identity-agent-core/iacrypto"
)

// One derived seed is one algorithm's key for ever. The algorithm is a step of
// the path, and the package hands out a key of the algorithm asked for and
// never the child seed, so no caller can make keys of two kinds from one seed.
//
// This type-checks the package and fails if anything exported hands out bare
// bytes, directly or as an exported field of what it returns: an unnamed
// []byte (named key types such as ed25519.PrivateKey are a key of one
// algorithm, not a seed). The allowed ones are named, each with why.
func TestNothingExportedHandsOutABareChildSeed(t *testing.T) {
	allowed := map[string]string{
		"MachineOwnerSealKey": "the sealing key is HKDF output, not a child of the path",
		"Founding.Raw":        "the founding event's bytes, which are public",
		"PostQuantumKey.Sign": "a signature",
		"Path":                "path elements, not a seed",
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, p := range parsed {
		for _, f := range p.Files {
			files = append(files, f)
		}
	}
	// Built with -trimpath, a test does not know where the standard library's
	// source is, which the importer reads. The go command does.
	if build.Default.GOROOT == "" {
		root, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			t.Fatal(err)
		}
		build.Default.GOROOT = strings.TrimSpace(string(root))
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("identity-agent-core/keyderivation", fset, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	bare := func(t types.Type) bool {
		s, ok := t.(*types.Slice)
		if !ok {
			return false
		}
		b, ok := s.Elem().(*types.Basic)
		return ok && b.Kind() == types.Byte
	}
	var found []string
	checkResults := func(name string, sig *types.Signature) {
		for i := 0; i < sig.Results().Len(); i++ {
			r := sig.Results().At(i).Type()
			if bare(r) && allowed[name] == "" {
				found = append(found, name)
			}
			if p, ok := r.(*types.Pointer); ok {
				r = p.Elem()
			}
			if st, ok := r.Underlying().(*types.Struct); ok {
				typeName := types.TypeString(r, types.RelativeTo(pkg))
				for j := 0; j < st.NumFields(); j++ {
					f := st.Field(j)
					if f.Exported() && bare(f.Type()) && allowed[typeName+"."+f.Name()] == "" {
						found = append(found, typeName+"."+f.Name())
					}
				}
			}
		}
	}
	checked := 0
	scope := pkg.Scope()
	for _, n := range scope.Names() {
		obj := scope.Lookup(n)
		if !obj.Exported() {
			continue
		}
		if fn, ok := obj.(*types.Func); ok {
			checkResults(n, fn.Type().(*types.Signature))
			checked++
		}
		if tn, ok := obj.(*types.TypeName); ok {
			for _, recv := range []types.Type{tn.Type(), types.NewPointer(tn.Type())} {
				ms := types.NewMethodSet(recv)
				for i := 0; i < ms.Len(); i++ {
					m := ms.At(i).Obj()
					if m.Exported() {
						checkResults(n+"."+m.Name(), m.Type().(*types.Signature))
						checked++
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("nothing exported was checked")
	}
	if len(found) > 0 {
		t.Fatalf("these hand out bare bytes; a caller is given a key of one algorithm, never a child seed: %v", found)
	}
}

// A post-quantum key made here signs, and its signature verifies under the
// public key it commits to.
func TestAPostQuantumKeySignsUnderTheKeyItCommitsTo(t *testing.T) {
	root := bytes.Repeat([]byte{1}, RootSize)
	k, err := DerivePostQuantumKey(root, Contact, 0, bytes.Repeat([]byte{2}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign([]byte("a message"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(k.Verkey[4:])
	if err != nil || len(raw) != 1953 {
		t.Fatalf("the key's text form: %v, %d bytes", err, len(raw))
	}
	if !iacrypto.VerifyMLDSA65(raw[1:], []byte("a message"), sig) {
		t.Fatal("the signature does not verify under the key")
	}
}

// The same purpose, name and generation under the two algorithms are two
// different seeds.
func TestTheSameGenerationUnderTwoAlgorithmsIsTwoSeeds(t *testing.T) {
	root := make([]byte, RootSize)
	ctx := []byte("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")
	for g := uint32(0); g < 3; g++ {
		a, err := childSeed(root, NamedParty, 0, ctx, Ed25519, g)
		if err != nil {
			t.Fatal(err)
		}
		b, err := childSeed(root, NamedParty, 0, ctx, MLDSA65, g)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(a, b) {
			t.Fatalf("generation %d: one seed for two algorithms", g)
		}
	}
}

// A named party and an organisation's owner given the same identifier are two
// keys: the purpose is a step of the path before the name.
func TestTheSameIdentifierAsANamedPartyAndAsAnOwnerIsTwoKeys(t *testing.T) {
	root := make([]byte, RootSize)
	ctx := []byte("EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao")
	a, err := Ed25519Key(root, NamedParty, 0, ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Ed25519Key(root, OrganisationOwner, 0, ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Equal(b) {
		t.Fatal("one key for a named party and an owner")
	}
}
