package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/store"
)

// killedCheckEnv names the directory the child below works in.
const killedCheckEnv = "IA_TEST_KILLED_CHECK_DIR"

// TestTheCheckThatIsKilled is the child, not a test: it checks a backup on a
// sealed volume through the real routes, and ends its own process, with the
// operating system's own kill, once a copy of the activity log stands there.
func TestTheCheckThatIsKilled(t *testing.T) {
	dir := os.Getenv(killedCheckEnv)
	if dir == "" {
		t.Skip("only run as the child of TestTheNextStartRemovesWhatAKilledCheckLeft")
	}
	setFor(t, dataDirIsOnTheSealedVolume, func(string) bool { return true })
	w := aCheckOfABackup(t)
	w.anArchiveWithALongActivityLog(t, 64<<20, false)
	w.told(t, store.ExchangeKindBackupCheck)
	if err := os.WriteFile(filepath.Join(dir, "machine"), []byte(w.fresh.DataDir), 0o600); err != nil {
		t.Fatal(err)
	}
	me, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			for _, copied := range theLogsAKilledCheckLeft(w.fresh.DataDir) {
				if fi, err := os.Stat(copied); err == nil && fi.Size() > 0 {
					_ = me.Kill()
				}
			}
			time.Sleep(100 * time.Microsecond)
		}
	}()
	state, code := w.approveAndSettle(t)
	t.Fatalf("the check ended %s (%s) before it was killed", state, code)
}

func theLogsAKilledCheckLeft(dataDir string) []string {
	left, _ := filepath.Glob(filepath.Join(dataDir, "restore-scratch", "*", backup.RestoringPrefix+"*", activitylog.FileName))
	return left
}

// A check whose process is killed leaves its copy of the activity log in its
// scratch place, on the sealed volume. The machine's next start removes the
// whole place, and ends the exchange as interrupted.
func TestTheNextStartRemovesWhatAKilledCheckLeft(t *testing.T) {
	if os.Getenv(killedCheckEnv) != "" {
		t.Skip("the child")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTheCheckThatIsKilled$", "-test.timeout=4m")
	// Its temporary directories are in this test's, which outlives it.
	cmd.Env = append(os.Environ(), killedCheckEnv+"="+dir, "TMPDIR="+dir, "TMP="+dir, "TEMP="+dir)
	said, ended := cmd.CombinedOutput()
	if ended == nil {
		t.Fatalf("the check was not killed: %s", said)
	}
	machine, err := os.ReadFile(filepath.Join(dir, "machine"))
	if err != nil {
		t.Fatalf("the check did not begin: %v %s", ended, said)
	}
	dataDir := string(machine)
	if len(theLogsAKilledCheckLeft(dataDir)) == 0 {
		t.Fatalf("the killed check left no copy of the log, so a start proves nothing: %v %s", ended, said)
	}
	scratch := filepath.Join(dataDir, "restore-scratch")
	checks, err := os.ReadDir(scratch)
	if err != nil || len(checks) != 1 {
		t.Fatalf("the scratch place holds %d checks, want 1: %v", len(checks), err)
	}

	t.Setenv("RELAY_BASE_URL", "")
	t.Setenv("PUBLIC_RELAY_BASE_URL", "")
	again, err := New(Config{DataDir: dataDir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: devicekind.Machine})
	if err != nil {
		t.Fatalf("the machine did not start again: %v", err)
	}
	t.Cleanup(again.Stop)
	if err := again.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scratch); !os.IsNotExist(err) {
		t.Errorf("the next start left the scratch place of a killed check: %v", err)
	}
	ex, err := again.DataStore.FoundingExchange(checks[0].Name())
	if err != nil {
		t.Fatal(err)
	}
	if ex.State != restoreStateRefused || ex.Refusal != "interrupted" {
		t.Errorf("the killed check reads %s (%s), want %s (interrupted)", ex.State, ex.Refusal, restoreStateRefused)
	}
}
