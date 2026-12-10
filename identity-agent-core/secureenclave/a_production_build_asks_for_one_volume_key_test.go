package secureenclave

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A production build asks the processor for one key: DeriveKey's, made by
// sealedKeyRequest and sent unchanged. Every other key request (the
// development key, and the key development volumes were made with before) is
// in a file compiled only with the devsealedvolume tag, which only a
// development build sets.
//
// This reads the syntax of every file a build without that tag compiles, for
// each platform the Identity Agent is built for (go/build decides, file name
// and build line both), and holds these, which together leave DeriveKey's the
// only request that can reach the firmware. Each declaration is judged by its
// own name, so a name grouped beside an allowed one gains nothing.
//
//   - The request type is named only where it is declared, in sealedKeyRequest,
//     and in the one function per platform that sends a request
//     (askFirmwareForKeyHere), which takes it by value and sends that copy.
//   - No request field is selected anywhere: sealedKeyRequest names them only
//     as literal keys.
//   - askFirmwareForKey is named only where it is declared and in DeriveKey,
//     where req is named exactly twice: made by sealedKeyRequest(), and passed
//     to askFirmwareForKey. askFirmwareForKeyHere and the key ioctl are named
//     only where the sending is.
//   - The generic guest-device sender is named only by the two that send
//     through it (askFirmwareForKeyHere, getSNPReport); the guest device only
//     by it and by the two that look for its node, and its path is written
//     only where it is declared; in a file built for Linux, unsafe and system
//     calls appear only in it, and syscall, reflect, and unsafe or unix under
//     another name are not imported.
//   - No package that seals a volume calls the development derivations.
//
// It is there to catch a careless edit, not a deliberate one: review of the
// change is what stops that.
func TestAProductionBuildAsksForOneVolumeKey(t *testing.T) {
	for _, problem := range productionKeyRequestProblems(t, nil) {
		t.Error(problem)
	}
}

// Each edit that could make a production build ask for another key, added to
// the real files, is caught.
func TestTheProductionKeyCheckCatchesEachWayAroundIt(t *testing.T) {
	for name, src := range map[string]string{
		"a request in a file built for linux but not android": "//go:build linux && !android\n\npackage secureenclave\n\n" +
			"func other() snpKeyRequest { return snpKeyRequest{GuestFieldSelect: fieldTCBVersion} }\n",
		"a request in a file named for linux": "package secureenclave\n\n" +
			"var other = snpKeyRequest{GuestFieldSelect: fieldTCBVersion}\n",
		"an alias of the request type": "package secureenclave\n\n" +
			"type kr = snpKeyRequest\n\nfunc other() kr { return kr{GuestFieldSelect: 1} }\n",
		"a slice whose elements leave out the type": "package secureenclave\n\n" +
			"var others = []snpKeyRequest{{GuestFieldSelect: 1}}\n",
		"a field written through a pointer": "package secureenclave\n\n" +
			"func other() { r := sealedKeyRequest(); p := &r.GuestFieldSelect; *p = 1; _, _ = askFirmwareForKey(&r) }\n",
		"a field incremented": "package secureenclave\n\n" +
			"func other() { r := sealedKeyRequest(); r.TCBVersion++; _, _ = askFirmwareForKeyHere(&r) }\n",
		"the firmware asked from somewhere else": "package secureenclave\n\n" +
			"func other() { r := sealedKeyRequest(); _, _ = askFirmwareForKey(&r) }\n",
		"the sender taken as a value": "package secureenclave\n\n" +
			"var ask = askFirmwareForKey\n",
		"the sender declared again beside another name": "package secureenclave\n\n" +
			"var x, ask = 1, askFirmwareForKeyHere\n",
		"the key ioctl sent directly": "//go:build linux\n\npackage secureenclave\n\n" +
			"func other(r *[32]byte, s *[64]byte) { sendGuestRequest(snpGetDerivedKeyIoctl, r, s) }\n",
		"a raw request through the generic sender": "package secureenclave\n\n" +
			"func other() { var r [32]byte; r[8] = 1 << 5; sendGuestRequest(0xC0205301, &r, new([64]byte)) }\n",
		"the device opened directly": "package secureenclave\n\n" +
			"import \"os\"\n\nfunc other() { os.OpenFile(snpGuestDevice, os.O_RDWR, 0) }\n",
		"a system call of its own": "package secureenclave\n\n" +
			"import \"golang.org/x/sys/unix\"\n\nfunc other(fd uintptr) { unix.Syscall(unix.SYS_IOCTL, fd, 0xC0205301, 0) }\n",
		"a second sender in a group": "package secureenclave\n\n" +
			"import \"unsafe\"\n\nvar (\n\taskFirmwareForKey2 = 1\n\tprobeKey = askFirmwareForKeyHere\n)\n\n" +
			"func other() { s := sealedKeyRequest(); (*[4]uint64)(unsafe.Pointer(&s))[1] = 1 << 5; probeKey(s) }\n",
		"a device of its own through syscall and reflect": "package secureenclave\n\n" +
			"import (\n\t\"os\"\n\t\"reflect\"\n\t\"syscall\"\n)\n\n" +
			"func other() {\n\tf, _ := os.OpenFile(\"/dev/sev-guest\", os.O_RDWR, 0)\n\tvar x [32]byte\n" +
			"\tsyscall.Syscall(syscall.SYS_IOCTL, f.Fd(), 0xC0205301, reflect.ValueOf(&x).Pointer())\n}\n",
		"unsafe under another name": "package secureenclave\n\n" +
			"import u \"unsafe\"\n\nvar size = u.Sizeof(0)\n",
		"unix as a dot import": "package secureenclave\n\n" +
			"import . \"golang.org/x/sys/unix\"\n\nvar n = SYS_IOCTL\n",
		"the device path written out": "package secureenclave\n\n" +
			"var dev = \"/dev/sev-guest\"\n",
		"an alias grouped with the request type": "package secureenclave\n\n" +
			"type (\n\tkreq = snpKeyRequest\n\tother struct{}\n)\n\nvar o = kreq{KeySelect: 2, GuestFieldSelect: 1 << 5}\n",
	} {
		t.Run(name, func(t *testing.T) {
			file := "zz_fixture.go"
			if strings.Contains(name, "named for linux") || strings.Contains(name, "system call") ||
				strings.Contains(name, "syscall") || strings.Contains(name, "name") || strings.Contains(name, "dot import") ||
				strings.Contains(name, "path written") {
				file = "zz_fixture_linux.go"
			}
			if len(productionKeyRequestProblems(t, nil)) != 0 {
				t.Fatal("the real files fail the check, so this proves nothing")
			}
			if len(productionKeyRequestProblems(t, map[string]string{file: src})) == 0 {
				t.Fatal("not caught")
			}
		})
	}
}

// Each fixture above is caught only because of itself: the real files pass.
func TestTheProductionKeyCheckPassesTheRealFiles(t *testing.T) {
	if p := productionKeyRequestProblems(t, nil); len(p) != 0 {
		t.Fatalf("the real files fail the check, so the fixtures prove nothing: %v", p)
	}
}

// A field written inside the real sender, before it sends, is caught.
func TestTheProductionKeyCheckCatchesAFieldWrittenInTheSender(t *testing.T) {
	src, err := os.ReadFile("snp_derived_key_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	const at = "\tresp := new([keyRspSize]byte)\n"
	if !strings.Contains(string(src), at) {
		t.Fatal("the sender no longer reads as this test expects")
	}
	edited := strings.Replace(string(src), at, "\treq.GuestFieldSelect = fieldTCBVersion\n"+at, 1)
	if len(productionKeyRequestProblems(t, map[string]string{"snp_derived_key_linux.go": edited})) == 0 {
		t.Fatal("not caught")
	}
}

// productionPlatforms are where an Identity Agent is built: the sealed machine
// (linux/amd64), the desktops and the phones.
var productionPlatforms = [][2]string{
	{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"darwin", "amd64"},
	{"windows", "amd64"}, {"android", "arm64"}, {"ios", "arm64"},
}

// productionFiles parses every non-test file in dir, and extra (name to
// source) as if it were in dir, that a build without the devsealedvolume tag
// compiles on any production platform.
func productionFiles(t *testing.T, fset *token.FileSet, dir string, extra map[string]string) []*ast.File {
	t.Helper()
	sources := map[string]string{}
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		sources[filepath.Base(p)] = string(b)
	}
	for name, src := range extra {
		sources[name] = src
	}
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		built := false
		for _, p := range productionPlatforms {
			ctx := build.Default
			ctx.GOOS, ctx.GOARCH, ctx.BuildTags = p[0], p[1], nil
			src := sources[name]
			ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(src)), nil }
			ok, err := ctx.MatchFile(dir, name)
			if err != nil {
				t.Fatal(err)
			}
			built = built || ok
		}
		if !built {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), sources[name], 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

var requestFields = map[string]bool{}

func init() {
	for _, f := range []string{"KeySelect", "Reserved", "GuestFieldSelect", "VMPL", "GuestSVN", "TCBVersion"} {
		requestFields[f] = true
	}
}

func productionKeyRequestProblems(t *testing.T, extra map[string]string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var problems []string
	report := func(n ast.Node, format string, args ...any) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+fmt.Sprintf(format, args...))
	}

	for _, f := range productionFiles(t, fset, ".", extra) {
		forLinux := builtForLinux(fset, f, extra)
		if forLinux {
			for _, imp := range f.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				switch path {
				case "syscall", "reflect":
					report(imp, "%s is imported in a file built for Linux", path)
				case "unsafe", "golang.org/x/sys/unix":
					if imp.Name != nil {
						report(imp, "%s is imported under another name in a file built for Linux", path)
					}
				}
			}
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				where := ""
				if d.Recv == nil {
					where = d.Name.Name
				}
				inspectRequestUse(fset, f, d, where, forLinux, report)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					where := ""
					switch sp := spec.(type) {
					case *ast.TypeSpec:
						if sp.Name.Name == "snpKeyRequest" && !sp.Assign.IsValid() {
							where = "the request type"
						}
						if sp.Name.Name == "snpGuestRequestIoctl" && !sp.Assign.IsValid() {
							where = "sendGuestRequest" // the envelope it sends: its two addresses
						}
					case *ast.ValueSpec:
						if len(sp.Names) == 1 && sp.Names[0].Name == "askFirmwareForKey" {
							where = "the sender"
						}
						if len(sp.Names) == 1 && len(sp.Values) == 1 {
							switch sp.Names[0].Name {
							case "snpGetDerivedKeyIoctl", "snpGuestDevice", "sevGuestDev":
								where = "its own declaration"
							}
						}
					}
					inspectRequestUse(fset, f, spec, where, forLinux, report)
				}
			}
		}
	}

	for _, dir := range []string{"../volume", "../volume/luks2", "../server"} {
		for _, f := range productionFiles(t, fset, dir, nil) {
			ast.Inspect(f, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "DeriveDevelopmentKey" || sel.Sel.Name == "DeriveEarlierDevelopmentVolumeKey" {
						report(sel, "%s is used in a file a production build compiles", sel.Sel.Name)
					}
				}
				return true
			})
		}
	}
	return problems
}

// builtForLinux reports whether a production build for Linux compiles f.
func builtForLinux(fset *token.FileSet, f *ast.File, extra map[string]string) bool {
	path := fset.Position(f.Pos()).Filename
	name := filepath.Base(path)
	src, ok := extra[name]
	if !ok {
		b, err := os.ReadFile(path)
		if err != nil {
			return true
		}
		src = string(b)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.BuildTags = "linux", arch, nil
		ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(src)), nil }
		if ok, _ := ctx.MatchFile(filepath.Dir(path), name); ok {
			return true
		}
	}
	return false
}

// inspectRequestUse applies the rules to one declaration, named where.
func inspectRequestUse(fset *token.FileSet, f *ast.File, n ast.Node, where string, forLinux bool,
	report func(ast.Node, string, ...any)) {
	reqNamed := 0
	ast.Inspect(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if requestFields[x.Sel.Name] {
				report(x, "a key request's %s is selected", x.Sel.Name)
			}
			if pkg, ok := x.X.(*ast.Ident); ok && forLinux && where != "sendGuestRequest" {
				if pkg.Name == "unsafe" || (pkg.Name == "unix" && (strings.Contains(x.Sel.Name, "Syscall") ||
					strings.HasPrefix(x.Sel.Name, "Ioctl") || x.Sel.Name == "SYS_IOCTL")) {
					report(x, "%s.%s is used outside the guest-device sender, in a file built for Linux", pkg.Name, x.Sel.Name)
				}
			}
		case *ast.BasicLit:
			if strings.Contains(x.Value, "sev-guest") && where != "its own declaration" {
				report(x, "the guest device's path is written outside its declaration")
			}
		case *ast.Ident:
			switch x.Name {
			case "snpKeyRequest":
				if where != "the request type" && where != "sealedKeyRequest" && where != "askFirmwareForKeyHere" {
					report(x, "the key request type is named outside sealedKeyRequest and the sending")
				}
			case "askFirmwareForKey":
				if where != "the sender" && where != "DeriveKey" {
					report(x, "the firmware is asked for a key outside DeriveKey")
				}
			case "askFirmwareForKeyHere":
				if where != "the sender" && where != "askFirmwareForKeyHere" {
					report(x, "the platform's sender is named outside the sending")
				}
			case "snpGetDerivedKeyIoctl":
				if where != "its own declaration" && where != "askFirmwareForKeyHere" {
					report(x, "the key ioctl is used outside the sending")
				}
			case "sendGuestRequest":
				if where != "sendGuestRequest" && where != "askFirmwareForKeyHere" && where != "getSNPReport" {
					report(x, "the guest-device sender is used outside the two that send through it")
				}
			case "snpGuestDevice", "sevGuestDev":
				if where != "its own declaration" && where != "sendGuestRequest" && where != "snpAvailable" &&
					where != "detectConfidentialGuest" {
					report(x, "the guest device is named outside the sender and the two that look for it")
				}
			case "req":
				if where == "DeriveKey" {
					reqNamed++
				}
			}
		}
		return true
	})
	if fn, ok := n.(*ast.FuncDecl); ok && where == "DeriveKey" {
		text := nodeText(fset, f, fn)
		if reqNamed != 2 || !strings.Contains(text, "req := sealedKeyRequest()") || !strings.Contains(text, "askFirmwareForKey(req)") {
			report(fn, "DeriveKey does not send sealedKeyRequest() unchanged")
		}
	}
}

func nodeText(fset *token.FileSet, f *ast.File, n ast.Node) string {
	src, err := os.ReadFile(fset.Position(f.Pos()).Filename)
	if err != nil {
		return ""
	}
	return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
}
