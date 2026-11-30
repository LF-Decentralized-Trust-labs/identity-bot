package server

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
)

// A person who saves "their backup" to another device must be holding a file
// that restores on its own. Asking twice in a row, with nothing changed in
// between, used to write no second file at all while still answering with a
// path, and between weekly full archives it wrote a delta that restore refuses.
func TestAnExportStraightAfterAnotherIsASecondCompleteArchive(t *testing.T) {
	dir := t.TempDir()
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := secureenclave.StoreDeviceLocalSeed(dir, seed); err != nil {
		t.Fatal(err)
	}
	s := exportServer(t, dir)
	signing, err := secureenclave.BackupSigningKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	writer := signing.Public().(ed25519.PublicKey)

	for _, name := range []string{"one.iab", "two.iab"} {
		w := exportRequest(t, s, `{"dest_path":"`+name+`"}`)
		if w.Code != 200 {
			t.Fatalf("export %s: %d %s", name, w.Code, w.Body)
		}
		var body map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "exports", name)
		if body["path"] != path {
			t.Fatalf("the answer names %v, not the file written at %s", body["path"], path)
		}
		if body["snapshot_type"] != backup.SnapshotFull || body["self_sufficient"] != true {
			t.Fatalf("export %s answered %v", name, body)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("the answer named a file that was never written: %v", err)
		}
		arch, err := backup.DecodeArchive(raw)
		if err != nil {
			t.Fatal(err)
		}
		if arch.Manifest.SnapshotType != backup.SnapshotFull || !arch.Manifest.SelfSufficient {
			t.Fatalf("%s says %s, self-sufficient %v", name, arch.Manifest.SnapshotType, arch.Manifest.SelfSufficient)
		}
		if _, err := recovery.RestoreFromArchive(raw, recovery.OpenRequest{
			Mnemonic: sealTestMnemonic, ExpectedWriterKey: writer,
		}); err != nil {
			t.Fatalf("restore refused %s: %v", name, err)
		}
	}
}
