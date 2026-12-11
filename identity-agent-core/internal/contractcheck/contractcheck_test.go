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
