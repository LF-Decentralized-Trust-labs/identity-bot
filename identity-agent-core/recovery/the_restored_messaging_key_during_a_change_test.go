package recovery

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// The key the restored messaging keys were sealed under is removed before or
// after a change of the identity secret, never during one, which would write it
// again.
func TestTheRestoredKeyOfTheMessagingKeysIsNotRemovedDuringAChangeOfTheSecret(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s := &Service{DataDir: t.TempDir()}
	if err := s.keepWhatTheImportReplaces("one", &checkedPayload{}); err != nil {
		t.Fatal(err)
	}
	keys := keysetfiles.Files{DataDir: s.DataDir}
	if err := keys.Put(keysetfiles.Keyset{Name: "ERestored", Keys: []byte(`{"x_priv":"restored"}`)}); err != nil {
		t.Fatal(err)
	}
	at := filepath.Join(s.DataDir, keysetfiles.DeviceKeyFile)
	read, err := os.ReadFile(at)
	if err != nil {
		t.Fatal(err)
	}
	changed := secureenclave.KeepTheGateKey(s.DataDir)
	gone := make(chan error, 1)
	go func() { gone <- s.putBackTheFilesOf("one") }()
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(at); err != nil {
		t.Errorf("it was removed during the change: %v", err)
	}
	if err := os.WriteFile(at, read, 0o600); err != nil { // the change writes what it read
		t.Error(err)
	}
	changed()
	if err := <-gone; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(at); !os.IsNotExist(err) {
		t.Errorf("the key the restore made is still here: %v", err)
	}
	// Whatever is left, this device's own next keyset is kept and opens.
	if err := keys.Put(keysetfiles.Keyset{Name: "ENew", Keys: []byte(`{"x_priv":"new"}`)}); err != nil {
		t.Errorf("a new keyset is not kept: %v", err)
	}
	if _, found, err := keys.Get("ENew"); err != nil || !found {
		t.Errorf("a new keyset does not open: %v %v", found, err)
	}
}
