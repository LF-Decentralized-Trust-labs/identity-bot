package run

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The core's own program, linked with -X testing.testBinary=1, stops before
// it does anything and says why: that flag switches on what only tests may
// use (testbinary.RefuseAProgramLinkedAsATest).
func TestTheCoreLinkedAsATestDoesNotStart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the core")
	}
	bin := filepath.Join(t.TempDir(), "core")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		gobin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	build := exec.Command(gobin, "build", "-ldflags=-X testing.testBinary=1", "-o", bin, "identity-agent-core")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, bin)
	run.Env = append(os.Environ(), "DATA_DIR="+t.TempDir(), "PORT=0")
	out, err := run.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the core linked as a test started and ran: %s", out)
	}
	if err == nil || !strings.Contains(string(out), "linked as a test binary") {
		t.Fatalf("the core linked as a test: %v\n%s", err, out)
	}
}
