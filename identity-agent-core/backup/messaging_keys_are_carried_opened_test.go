package backup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/messagingkeys"
	"identity-agent-core/secureenclave/seedwraptest"
)

// A backup carries the messaging keys as any device opens them, and nothing of
// how this one seals them.
func TestABackupCarriesTheMessagingKeysOpened(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	c := &Collector{DataDir: t.TempDir()}
	if err := (keysetfiles.Files{DataDir: c.DataDir}).Put(keysetfiles.Keyset{Name: "EOwn", Keys: json.RawMessage(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.DataDir, "other.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := &PayloadBundle{Sections: map[string][]byte{}}
	left, err := c.collectEveryOtherFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var sets map[string]map[string]string
	if err := json.Unmarshal(bundle.Sections["file:didcomm_keys.json"], &sets); err != nil || sets["EOwn"]["x_priv"] != "own" {
		t.Fatalf("the archive carries %s", bundle.Sections["file:didcomm_keys.json"])
	}
	if len(bundle.Sections) != 2 {
		t.Errorf("it carries more than the keys and the other file: %v", bundle.Sections)
	}
	if len(left) != 2 {
		t.Errorf("it does not say it left out the sealed keyset and the device's key: %v", left)
	}
}

// An archive made by an earlier version, run after the keys were sealed, holds
// the note and the sealed files. A restore writes none of them: they would say
// this device holds keys it cannot open.
func TestARestoreWritesNoMessagingKeysSealedElsewhere(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	from := t.TempDir()
	if err := (keysetfiles.Files{DataDir: from}).Put(keysetfiles.Keyset{Name: "EOwn", Keys: json.RawMessage(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	sections := map[string][]byte{"file:other.json": []byte(`{}`)}
	names := []string{keysetfiles.TogetherFile}
	inside, _ := filepath.Glob(filepath.Join(from, keysetfiles.Dir, "*"))
	for _, p := range inside {
		names = append(names, keysetfiles.Dir+"/"+filepath.Base(p), strings.ToUpper(keysetfiles.Dir)+"/x"+filepath.Base(p))
	}
	for _, rel := range names {
		raw, _ := os.ReadFile(filepath.Join(from, filepath.FromSlash(rel)))
		sections["file:"+rel] = raw
	}
	files, left, err := FilesToRestore(sections)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Rel != "other.json" {
		t.Errorf("a restore writes %v", files)
	}
	if len(left) != len(names) {
		t.Errorf("it does not say what it left out: %v", left)
	}
}

// Backups go on where the messaging keys no longer open. They do not push out
// the last copy on this device that holds them, and status says what is missing,
// until a backup holds them again.
func TestTheLastCopyWithTheMessagingKeysIsKept(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	svc, _ := anOwnedService(t)
	keys := keysetfiles.Files{DataDir: svc.DataDir}
	if err := keys.Put(keysetfiles.Keyset{Name: "EOwn", Keys: json.RawMessage(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	there := func() string {
		found, _ := filepath.Glob(filepath.Join(svc.DataDir, "exports", "*.iab"))
		for i := range found {
			found[i] = filepath.Base(found[i])
		}
		return strings.Join(found, " ")
	}
	write := func(name string) {
		t.Helper()
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	write("a.iab")
	write("b.iab")
	path := filepath.Join(svc.DataDir, keysetfiles.DeviceKeyFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if messagingKeysWarning(svc.DataDir) != "" {
		t.Error("it warns with every key held")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c.iab", "d.iab", "e.iab"} {
		write(name)
	}
	if got := there(); got != "b.iab d.iab e.iab" {
		t.Errorf("kept %s; want the last with the keys beside the newest two", got)
	}
	if messagingKeysWarning(svc.DataDir) == "" {
		t.Error("nothing says that the backups lack them")
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	// An archive that leaves no copy here lets none go.
	if _, err := svc.exportAskedBy("", "", "", "", nil, ReasonToCarry, NobodyAsked); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(there(), "b.iab") || messagingKeysWarning(svc.DataDir) == "" {
		t.Errorf("before another copy stands here, kept %s", there())
	}
	write("f.iab")
	if got := there(); got != "e.iab f.iab" || messagingKeysWarning(svc.DataDir) != "" {
		t.Errorf("once a backup holds them, kept %s", got)
	}
}

// The hardware was replaced, and an archive from before the last replacement of
// the messaging keys was restored. The newer keys, which contacts write to, are
// then only in the copies on this device: one is kept and status says so. Once
// they are restored from it, nothing is lacking.
func TestACopyWithNewerMessagingKeysThanTheRestoredOnesIsKept(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	svc, _ := anOwnedService(t)
	files := keysetfiles.Files{DataDir: svc.DataDir}
	keyset := func(n byte) []byte {
		k, err := messagingkeys.Derive(bytes.Repeat([]byte{n}, 32))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := k.Marshal("EOwn")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	older, newer := keyset(1), keyset(2)
	restore := func(keys []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(svc.DataDir, keysetfiles.TogetherFile), []byte(`{"EOwn":`+string(keys)+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := files.Put(keysetfiles.Keyset{Name: "EOwn", Keys: newer}); err != nil {
		t.Fatal(err)
	}
	write("a.iab", "b.iab")
	path := filepath.Join(svc.DataDir, keysetfiles.DeviceKeyFile)
	raw, _ := os.ReadFile(path)
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["wrap"] = "another-chip"
	raw, _ = json.Marshal(envelope)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	restore(older)
	write("c.iab", "d.iab", "e.iab")
	if _, err := os.Stat(filepath.Join(svc.DataDir, "exports", "b.iab")); err != nil {
		t.Error("no copy on this device holds the keys contacts write to")
	}
	if messagingKeysWarning(svc.DataDir) == "" {
		t.Error("nothing says that the backups lack them")
	}
	restore(newer)
	write("f.iab")
	if messagingKeysWarning(svc.DataDir) != "" {
		t.Error("it still warns once a backup holds them")
	}
}
