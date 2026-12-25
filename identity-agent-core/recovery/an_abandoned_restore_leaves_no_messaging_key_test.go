package recovery

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/lockgate"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// An abandoned restore leaves the messaging keys the machine had, and none the
// archive brought, though those were sealed beside them in the meantime.
func TestAnAbandonedRestoreLeavesTheMessagingKeysThatWereHere(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for _, hadKeys := range []bool{true, false} {
		s := &Service{DataDir: t.TempDir()}
		keys := keysetfiles.Files{DataDir: s.DataDir}
		if hadKeys {
			if err := keys.Put(keysetfiles.Keyset{Name: "EMine", Keys: []byte(`{"x_priv":"mine"}`)}); err != nil {
				t.Fatal(err)
			}
		}
		archived := []byte(`{"EMine":{"x_priv":"another"},"ERestored":{"x_priv":"restored"}}`)
		if err := s.keepWhatTheImportReplaces("one", &checkedPayload{files: []fileSection{{rel: keysetfiles.TogetherFile, raw: archived}}}); err != nil {
			t.Fatal(err)
		}
		if err := backup.RestoreFile(s.DataDir, keysetfiles.TogetherFile, archived); err != nil {
			t.Fatal(err)
		}
		if err := keys.Tidy(time.Hour); err != nil {
			t.Fatal(err)
		}
		if has, err := keys.Has("ERestored"); err != nil || !has {
			t.Fatalf("setup: the restored keys are not held: %v", err)
		}
		if err := s.putBackTheFilesOf("one"); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"ERestored", keysetfiles.PreviousName("EMine")} {
			if has, err := keys.Has(name); err != nil || has {
				t.Errorf("%s is still held: %v", name, err)
			}
		}
		k, found, err := keys.Get("EMine")
		if err != nil || found != hadKeys || hadKeys && string(k.Keys) != `{"x_priv":"mine"}` {
			t.Errorf("the machine's own keys: found %v, %s, %v", found, k.Keys, err)
		}
		// And it goes on making keys.
		if err := keys.Put(keysetfiles.Keyset{Name: "ENext", Keys: []byte(`{"x_priv":"next"}`)}); err != nil {
			t.Error(err)
		}
		if files, _ := filepath.Glob(filepath.Join(s.DataDir, keysetfiles.Dir, "*")); len(files) == 0 {
			t.Error("nothing is sealed")
		}
	}
}

// The machine's own keys come back too where they were still in the file from
// before and the archive brought none.
func TestAnAbandonedRestoreLeavesMessagingKeysThatWereNotSealedYet(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s := &Service{DataDir: t.TempDir()}
	keys := keysetfiles.Files{DataDir: s.DataDir}
	if err := os.WriteFile(filepath.Join(s.DataDir, keysetfiles.TogetherFile), []byte(`{"EMine":{"x_priv":"mine"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.keepWhatTheImportReplaces("one", &checkedPayload{}); err != nil {
		t.Fatal(err)
	}
	if err := keys.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.putBackTheFilesOf("one"); err != nil {
		t.Fatal(err)
	}
	if k, found, err := keys.Get("EMine"); err != nil || !found || string(k.Keys) != `{"x_priv":"mine"}` {
		t.Errorf("found %v, %s, %v", found, k.Keys, err)
	}
}

// The key the messaging keys are under may be held another way by the time a
// restore is abandoned, as after a change of the identity secret. What opens
// them stays.
func TestAnAbandonedRestoreLeavesAKeyThatOpensTheMessagingKeys(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for _, replaced := range []bool{false, true} {
		s := &Service{DataDir: t.TempDir()}
		keys := keysetfiles.Files{DataDir: s.DataDir}
		if err := keys.Put(keysetfiles.Keyset{Name: "EMine", Keys: []byte(`{"x_priv":"mine"}`)}); err != nil {
			t.Fatal(err)
		}
		if err := s.keepWhatTheImportReplaces("one", &checkedPayload{}); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(s.DataDir, keysetfiles.DeviceKeyFile)
		copyKept := filepath.Join(s.beforeDir("one"), "files", keysetfiles.DeviceKeyFile)
		now, _ := os.ReadFile(path)
		if replaced {
			// Another key took its place, which opens none of them.
			other := keysetfiles.Files{DataDir: t.TempDir()}
			if err := other.Put(keysetfiles.Keyset{Name: "EOther", Keys: []byte(`{"x_priv":"other"}`)}); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(filepath.Join(other.DataDir, keysetfiles.DeviceKeyFile))
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(copyKept, append([]byte("under a key that is gone "), now...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.putBackTheFilesOf("one"); err != nil {
			t.Fatal(err)
		}
		if _, found, err := keys.Get("EMine"); err != nil || !found {
			t.Errorf("replaced %v: found %v, %v", replaced, found, err)
		}
	}
}

// The identity secret is changed after a restore set the machine's own messaging
// keys aside and before it is abandoned. The copy kept for the abandon was moved
// with everything else, and opens them.
func TestAnAbandonedRestoreLeavesMessagingKeysThatOpenAfterAChangeOfTheSecret(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Cleanup(lockgate.Install())
	s := &Service{DataDir: t.TempDir()}
	gate := lockgate.NewSession(lockgate.OpenProfile(s.DataDir, "profile-a"), &lockgate.Gate{Mode: lockgate.ModePhone})
	if err := gate.Found(); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(s.DataDir, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	keys := keysetfiles.Files{DataDir: s.DataDir}
	if err := keys.Put(keysetfiles.Keyset{Name: "EMine", Keys: []byte(`{"x_priv":"mine"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.keepWhatTheImportReplaces("one", &checkedPayload{}); err != nil {
		t.Fatal(err)
	}
	// The restore's own keys are under another device key.
	if err := os.RemoveAll(filepath.Join(s.DataDir, keysetfiles.Dir)); err != nil {
		t.Fatal(err)
	}
	if err := backup.RestoreFile(s.DataDir, keysetfiles.TogetherFile, []byte(`{"ERestored":{"x_priv":"restored"}}`)); err != nil {
		t.Fatal(err)
	}
	if err := keys.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := gate.ChangeSecret("", "a long enough secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.putBackTheFilesOf("one"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := keys.Get("EMine"); err != nil || !found {
		t.Errorf("the machine's own keys: found %v, %v", found, err)
	}
}

// putBackTheFilesOf is the part of putBack that needs no database.
func (s *Service) putBackTheFilesOf(id string) error {
	raw, err := os.ReadFile(filepath.Join(s.beforeDir(id), "record.json"))
	if err != nil {
		return err
	}
	var kept whatTheImportReplaced
	if err := json.Unmarshal(raw, &kept); err != nil {
		return err
	}
	return s.putTheFilesBack(s.beforeDir(id), kept)
}

// The copy a restore keeps is written before or after a change of the identity
// secret, never during one: that change would not move it.
func TestWhatARestoreReplacesIsNotKeptDuringAChangeOfTheSecret(t *testing.T) {
	s := &Service{DataDir: t.TempDir()}
	changed := secureenclave.KeepTheGateKey(s.DataDir)
	kept := make(chan error, 1)
	go func() { kept <- s.keepWhatTheImportReplaces("one", &checkedPayload{}) }()
	select {
	case err := <-kept:
		changed()
		t.Fatalf("it was kept during the change (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	changed()
	if err := <-kept; err != nil {
		t.Error(err)
	}
}
