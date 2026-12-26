package asset

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// TestAChangeAnsweredAsNotSavedIsNotInForceAfterARestart makes the save fail
// after the file was replaced: the folder can be written to but not opened to
// flush it. The owner is told the new time was not saved, so the time before
// it holds, now and after a restart. The same goes for a removed asset.
func TestAChangeAnsweredAsNotSavedIsNotInForceAfterARestart(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user may write to but not read")
	}
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Store: st}
	if err := st.UpsertAsset(Asset{ID: "chat", AssetType: "app", DeviceFrontEnds: []string{"browser"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SetSignInLifetimeSeconds("chat", 12*3600); err != nil {
		t.Fatal(err)
	}
	notFlushed := func(change func() error) {
		t.Helper()
		if err := os.Chmod(dir, 0o300); err != nil {
			t.Fatal(err)
		}
		err := change()
		if e := os.Chmod(dir, 0o700); e != nil {
			t.Fatal(e)
		}
		if err == nil {
			t.Fatal("the change was answered as saved")
		}
	}
	holds := func(when string, s *Store) {
		t.Helper()
		a, ok, err := s.GetAsset("chat")
		if err != nil || !ok {
			t.Fatalf("%s: the asset is gone (%v)", when, err)
		}
		if got := a.SignInLifetime(); got != 12*time.Hour {
			t.Fatalf("%s: a sign-in lasts %v, want the 12 hours from before", when, got)
		}
	}
	for what, change := range map[string]func() error{
		"a year":  func() error { _, err := h.SetSignInLifetimeSeconds("chat", 365*24*3600); return err },
		"removed": func() error { return st.DeleteAsset("chat") },
	} {
		notFlushed(change)
		holds(what+", now", st)
		again, err := NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		holds(what+", after a restart", again)
	}
}
