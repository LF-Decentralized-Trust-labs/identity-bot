package recovery

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave/seedwraptest"
)

// putBackAtTheSecondTry restores messaging keys beside own, those the device had,
// and puts that back. The first try stops at a restored keyset that cannot be
// removed; then the messaging seals what it finds, and it is asked again.
func putBackAtTheSecondTry(t *testing.T, own string) keysetfiles.Files {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	s := &Service{DataDir: t.TempDir()}
	keys := keysetfiles.Files{DataDir: s.DataDir}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if own != "" {
		must(os.WriteFile(filepath.Join(s.DataDir, keysetfiles.TogetherFile), []byte(own), 0o600))
	}
	archived := []byte(`{"ERestored":{"x_priv":"restored"}}`)
	must(s.keepWhatTheImportReplaces("one", &checkedPayload{files: []fileSection{{rel: keysetfiles.TogetherFile, raw: archived}}}))
	must(backup.RestoreFile(s.DataDir, keysetfiles.TogetherFile, archived))
	must(keys.Tidy(time.Hour))
	stuck := filepath.Join(s.DataDir, keysetfiles.Dir, "0.keyset")
	must(os.MkdirAll(filepath.Join(stuck, "held"), 0o700))
	if err := s.putBackTheFilesOf("one"); err == nil {
		t.Fatal("setup: it did not stop")
	}
	_ = keys.Tidy(time.Hour) // it may fail here; it is asked for as the lists are let go
	must(os.RemoveAll(stuck))
	must(s.putBackTheFilesOf("one"))
	if has, err := keys.Has("ERestored"); has {
		t.Errorf("a restored keyset stays: %v", err)
	}
	return keys
}

// Keys that were not sealed yet come back, and are not taken for restored ones.
func TestMessagingKeysNotSealedYetAreKeptWhereAPutBackFailedOnce(t *testing.T) {
	keys := putBackAtTheSecondTry(t, `{"EMine":{"x_priv":"mine"}}`)
	if k, found, err := keys.Get("EMine"); err != nil || !found {
		t.Errorf("the machine's own key: found %v, %s, %v", found, k.Keys, err)
	}
}

// A device that had no messaging keys can make them afterwards.
func TestADeviceMakesMessagingKeysWhereAPutBackFailedOnce(t *testing.T) {
	keys := putBackAtTheSecondTry(t, "")
	if err := keys.Put(keysetfiles.Keyset{Name: "ENext", Keys: []byte(`{"x_priv":"next"}`)}); err != nil {
		t.Errorf("it makes no messaging key any more: %v", err)
	}
}
