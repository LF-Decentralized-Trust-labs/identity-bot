package recovery

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// A put-back that was begun and whose record says nothing that can be put back
// is ended where nothing the restore wrote is here, and the device then
// takes other work.
func TestAPutBackThatCannotBeFinishedIsEnded(t *testing.T) {
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	const id = "00000000-0000-4000-8000-000000000001"
	d.svc.sessions[id] = &sessionRecord{Session: Session{ID: id, State: SessionActivating, FreshMachine: true,
		IdentityAID: testRecoveryAID, ApprovedTip: "Etip", PuttingBack: "interrupted"}}
	if err := os.MkdirAll(d.svc.beforeDir(id), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.svc.beforeDir(id), "record.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.svc.AnotherIsUnderWay(""); err == nil {
		t.Fatal("the put-back does not count as under way")
	}
	// A root seed that is not the one kept may be the restore's.
	seed := filepath.Join("secureenclave", "root_seed.key")
	writes := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Repeat([]byte{7}, 64), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writes(filepath.Join(d.dir, seed))
	if err := d.svc.EndApproved(id, "interrupted"); err == nil {
		t.Fatal("ended, and a root seed that may be the restore's stays")
	}
	// The one kept is the machine's own, back in its place. The seed may have
	// been wrapped as it was read, so it is kept as it is now.
	now, err := os.ReadFile(filepath.Join(d.dir, seed))
	if err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(d.svc.beforeDir(id), "files", seed)
	writes(kept)
	if err := os.WriteFile(kept, now, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.svc.EndApproved(id, "interrupted"); err != nil {
		t.Fatalf("not ended: %v", err)
	}
	if err := d.svc.AnotherIsUnderWay(""); err != nil {
		t.Errorf("the device takes nothing else: %v", err)
	}
}
