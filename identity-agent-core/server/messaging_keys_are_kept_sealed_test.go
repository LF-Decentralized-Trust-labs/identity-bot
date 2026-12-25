package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/didcomm"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// wasReplacedLongAgo makes the keyset aid had before its last replacement older
// than its grace.
func wasReplacedLongAgo(t *testing.T, s *CoreServer, aid string) {
	t.Helper()
	files := keysetfiles.Files{DataDir: s.DataDir}
	k, found, err := files.Get(previousKeySetLabel(aid))
	if err != nil || !found {
		t.Fatalf("setup: no previous keyset: %v", err)
	}
	k.Since = time.Now().Add(-previousKeySetGrace - time.Hour)
	if err := files.Put(k); err != nil {
		t.Fatal(err)
	}
}

// everyFileUnder is the bytes of every file under dir, by path.
func everyFileUnder(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	all := map[string][]byte{}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		all[path], err = os.ReadFile(path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

// holdsNoPrivateKeyOf fails when a file under dir holds a private key of blob,
// a marshalled keyset, in any spelling it is written in.
func holdsNoPrivateKeyOf(t *testing.T, dir string, blob []byte) {
	t.Helper()
	var fields map[string]string
	if err := json.Unmarshal(blob, &fields); err != nil {
		t.Fatal(err)
	}
	looked := 0
	for path, raw := range everyFileUnder(t, dir) {
		for field, value := range fields {
			if field == "aid" {
				continue
			}
			looked++
			key, err := base64.RawURLEncoding.DecodeString(value)
			if err != nil {
				t.Fatal(err)
			}
			for _, spelt := range [][]byte{[]byte(value), key, []byte(base64.StdEncoding.EncodeToString(key))} {
				if bytes.Contains(raw, spelt) {
					t.Errorf("%s holds %s", path, field)
				}
			}
		}
	}
	if looked == 0 {
		t.Fatal("setup: nothing was looked at")
	}
}

// The files of an identity hold no private messaging key, and an identity that
// logged out opens none.
func TestAnIdentitysFilesHoldNoPrivateMessagingKey(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s, h := aGatedCore(t, t.TempDir())
	first, err := s.keySetFor("EOwn")
	if err != nil {
		t.Fatal(err)
	}
	next, _ := didcomm.GenerateKeySet("EOwn")
	if err := s.replaceKeySetFor("EOwn", next); err != nil {
		t.Fatal(err)
	}
	for _, ks := range []*didcomm.KeySet{first, next} {
		blob, err := ks.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		holdsNoPrivateKeyOf(t, s.DataDir, blob)
	}
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/lock", "", true); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, err := s.keySetFor("EOwn"); err == nil {
		t.Fatal("an identity that logged out opened its messaging keys")
	}
	if _, found, err := (keysetfiles.Files{DataDir: s.DataDir}).Get("EOwn"); err == nil || found {
		t.Fatal("the files of an identity that logged out opened its messaging keys")
	}
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/unlock", aLogIn(80), true); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if ks, err := s.keySetFor("EOwn"); err != nil || !ks.EdPub.Equal(next.EdPub) {
		t.Fatalf("logged in again, the keys are not the ones held: %v", err)
	}
}

// An identity that kept its messaging keys readable has them sealed when it
// opens, before anybody writes to it, and is reached on the same keys.
func TestMessagingKeysFromBeforeAreSealedWhenAnIdentityOpens(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s := &CoreServer{DataDir: t.TempDir()}
	ks, _ := didcomm.GenerateKeySet("EOwn")
	blob, _ := ks.Marshal()
	raw, _ := json.MarshalIndent(map[string]json.RawMessage{"EOwn": blob}, "", "  ")
	if err := os.WriteFile(s.didcommKeysPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	close(stop)
	s.keepTheMessagingKeysTidy(stop)
	holdsNoPrivateKeyOf(t, s.DataDir, blob)
	if got, err := s.keySetFor("EOwn"); err != nil || !got.EdPub.Equal(ks.EdPub) {
		t.Fatalf("the identity is reached on other keys than before: %v", err)
	}
}

// A replaced keyset is removed when its grace ends, though every message since
// opened with the keys in force.
func TestAReplacedMessagingKeysetIsRemovedWhenItsGraceEnds(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	for _, aid := range []string{"ELong", "EJust"} {
		if _, err := s.keySetFor(aid); err != nil {
			t.Fatal(err)
		}
		next, _ := didcomm.GenerateKeySet(aid)
		if err := s.replaceKeySetFor(aid, next); err != nil {
			t.Fatal(err)
		}
	}
	wasReplacedLongAgo(t, s, "ELong")
	s.tidyTheMessagingKeys()
	if holdsKeysFor(t, s, previousKeySetLabel("ELong")) {
		t.Error("a replaced keyset outlived its grace")
	}
	if !holdsKeysFor(t, s, previousKeySetLabel("EJust")) || !holdsKeysFor(t, s, "ELong") || !holdsKeysFor(t, s, "EJust") {
		t.Error("a keyset still in use was removed")
	}
}

// What a restore writes while the identity is open is sealed at once, before
// anybody writes to it.
func TestRestoredMessagingKeysAreSealedWithoutWaitingForAMessage(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s := &CoreServer{DataDir: t.TempDir()}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.keepTheMessagingKeysTidy(stop) }()
	defer func() { close(stop); <-done }()
	path := filepath.Join(s.DataDir, keysetfiles.TogetherFile)
	for range 2 {
		loadAgain := s.holdTheLists()
		if err := os.WriteFile(path, []byte(`{"EOwn":{"x_priv":"own"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		loadAgain()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if raw, err := os.ReadFile(path); err == nil && keysetfiles.IsTheNote(raw) {
				break
			}
			if time.Now().After(end) {
				t.Fatal("the restored keys are still readable")
			}
		}
	}
}

// anotherDevicesHardware opens nothing that the first device's wrapped.
type anotherDevicesHardware struct{ seedwraptest.Wrapper }

var itsMark = []byte("another device:")

func (anotherDevicesHardware) Available() bool { return true }
func (anotherDevicesHardware) Wrap(p []byte) ([]byte, error) {
	out, err := seedwraptest.Wrapper{Works: true}.Wrap(p)
	return append(bytes.Clone(itsMark), out...), err
}
func (anotherDevicesHardware) Unwrap(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, itsMark) {
		return nil, errors.New("this was wrapped on another device")
	}
	return seedwraptest.Wrapper{Works: true}.Unwrap(b[len(itsMark):])
}

// A message a contact sealed before the owner lost the device opens on a new one,
// restored from a backup, whose hardware is another. The keys are sealed there
// by the new device, and a copy of the old folder alone opens nothing on it.
func TestAContactsMessageOpensOnANewDeviceRestoredFromABackup(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	old := &CoreServer{DataDir: t.TempDir()}
	ours, err := old.keySetFor("EOwn")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := ours.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ourDID, err := ours.DID()
	if err != nil {
		t.Fatal(err)
	}
	contact, err := didcomm.GenerateKeySet("EContact")
	if err != nil {
		t.Fatal(err)
	}
	contactDID, err := contact.DID()
	if err != nil {
		t.Fatal(err)
	}
	env, err := didcomm.PackAuthcrypt(contact, ourDID, &didcomm.JWM{ID: "m1", Type: didcomm.TypeBodyEnrolment, Body: []byte(`{"said":"hello"}`)})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := store.NewSQLiteStore(old.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ds.Close() })
	bundle, _, err := (&backup.Collector{DataDir: old.DataDir, Store: ds}).Collect(backup.DefaultCollectOptions([]string{backup.TierFull}))
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := backup.FilesToRestore(bundle.Sections)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevicesHardware{}))
	if _, err := (&CoreServer{DataDir: old.DataDir}).keySetFor("EOwn"); err == nil {
		t.Fatal("the new device opens a copy of the old one's folder")
	}
	restored := &CoreServer{DataDir: t.TempDir()}
	for _, f := range files {
		if err := backup.RestoreFile(restored.DataDir, f.Rel, f.Raw); err != nil {
			t.Fatal(err)
		}
	}
	restored.tidyTheMessagingKeys()
	holdsNoPrivateKeyOf(t, restored.DataDir, blob)
	theirs, err := restored.keySetFor("EOwn")
	if err != nil {
		t.Fatal(err)
	}
	var got *didcomm.JWM
	if err := restored.openWithRecipientKeys("EOwn", theirs, func(ks *didcomm.KeySet) (e error) {
		got, e = didcomm.UnpackAuthcrypt(ks, contactDID, env)
		return e
	}); err != nil || !bytes.Equal(got.Body, []byte(`{"said":"hello"}`)) {
		t.Fatalf("the contact's message does not open: %v", err)
	}
}
