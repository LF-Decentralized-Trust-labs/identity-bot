package contractcheck

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// recorder is a Tester that records how the check ended instead of ending the
// test.
type recorder struct{ skipped, failed string }

func (r *recorder) Helper()                        {}
func (r *recorder) Skip(args ...any)               { r.skipped = fmt.Sprint(args...) }
func (r *recorder) Fatal(args ...any)              { r.failed = fmt.Sprint(args...) }
func (r *recorder) Fatalf(format string, a ...any) { r.failed = fmt.Sprintf(format, a...) }

// A module that only PYTHONPATH provides (as one in the user's own site folder
// would be) is not seen by the isolated script, so it is reported missing and
// the check is skipped, not failed with an import error from the script.
func TestAModuleOutsideTheIsolatedPathIsReportedMissing(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	t.Setenv("IA_REQUIRE_INDEPENDENT_CHECK", "")
	dir := t.TempDir()
	const mod = "contractcheck_only_on_pythonpath"
	if err := os.WriteFile(filepath.Join(dir, mod+".py"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "check.py")
	if err := os.WriteFile(script, []byte("import "+mod+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", dir)

	r := &recorder{}
	IndependentlyWith(r, script, "unused.json", mod)
	if r.failed != "" {
		t.Fatalf("the check failed (%s), want it skipped as unavailable", r.failed)
	}
	if !strings.Contains(r.skipped, mod) {
		t.Fatalf("skipped = %q, want it to name the missing module %s", r.skipped, mod)
	}
}

// Every independent checker is run by a test: one that nothing calls agrees
// with nothing, and nobody is told. The checkers are found by name, so a new
// one is held to this from its first commit.
func TestEveryIndependentCheckerIsRunByATest(t *testing.T) {
	const core = "../.."
	var tests strings.Builder
	var checkers []string
	err := filepath.WalkDir(core, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		switch {
		case d.IsDir():
			// A virtual environment made here (interop/README.md) holds other people's files.
			if _, err := os.Stat(filepath.Join(path, "pyvenv.cfg")); err == nil {
				return filepath.SkipDir
			}
		case name == "contractcheck_test.go": // this file names a checker without running it
		case strings.HasSuffix(name, "_test.go"):
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.HasPrefix(strings.TrimSpace(line), "//") {
					tests.WriteString(line + "\n")
				}
			}
		case strings.HasSuffix(name, ".py") && (strings.HasPrefix(name, "check_") || strings.HasPrefix(name, "verify_")):
			checkers = append(checkers, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(checkers) == 0 {
		t.Fatal("no checker found under the core: the names this test looks for have changed")
	}
	for _, c := range checkers {
		// Independently names check_ai_agent_vectors.py itself.
		if c == "check_ai_agent_vectors.py" && strings.Contains(tests.String(), "contractcheck.Independently(") {
			continue
		}
		if !strings.Contains(tests.String(), c+"\"") {
			t.Errorf("%s is run by no Go test: call it through IndependentlyWith or KeripyAgrees", c)
		}
	}
}
