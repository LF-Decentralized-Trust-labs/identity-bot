package recovery

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// An archive made before this key design whose only earlier state is in its
// record files (no contact identifier of ours, no owner identity) is refused
// whole before anything is written: restored, it would leave an Identity Agent
// that refuses to start (ADR-089 Amendment 1, decision 14).
func TestABackupWhoseRecordFilesAreFromBeforeThisKeyDesignIsRefusedWhole(t *testing.T) {
	for rel, body := range map[string]string{
		store.LogSignerFile:             `{"aid":"ESigner","index":1}`,
		store.AssetsFile:                `{"a1":{"id":"a1","signing_index":4}}`,
		store.PrivateRelayEnrolmentFile: `{"base_url":"https://relay.example","aid":"ERelay","index":2}`,
		store.PublicRelayEnrolmentFile:  `{"base_url":"https://relay.example","aid":"EPublic","index":3}`,
	} {
		t.Run(rel, func(t *testing.T) {
			oldDir, oldStore, _ := anAgentWithRealDataInIt(t)
			if err := os.WriteFile(filepath.Join(oldDir, rel), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			seed, err := secureenclave.LoadRootSeed(oldDir)
			if err != nil {
				t.Fatal(err)
			}
			tiers := []string{backup.TierCritical, backup.TierImportant, backup.TierFull}
			c := &backup.Collector{DataDir: oldDir, Store: oldStore}
			archive, err := c.CreateArchive(backup.CollectOptions{Tiers: tiers}, backup.ExportRequest{BIP39Seed: seed, Tiers: tiers,
				ArchiveSigner: signerWithTheKeysOf(oldStore, seed, 0)})
			if err != nil {
				t.Fatal(err)
			}
			payload, err := RestoreFromArchive(archive.Bytes, OpenRequest{BIP39Seed: seed})
			if err != nil {
				t.Fatal(err)
			}
			newDir := t.TempDir()
			newStore, err := store.NewSQLiteStore(newDir)
			if err != nil {
				t.Skipf("data store unavailable: %v", err)
			}
			t.Cleanup(func() { newStore.Close() })
			svc := &Service{DataDir: newDir, Store: newStore, Kind: devicekind.PersonsDevice}
			if err := svc.applyPayload(payload); !errors.Is(err, store.ErrStateFromBeforeThisKeyDesign) {
				t.Fatalf("a backup holding %s from before this key design was answered %v", rel, err)
			}
			if _, err := os.Stat(filepath.Join(newDir, rel)); !os.IsNotExist(err) {
				t.Fatalf("%s was written by a refused restore", rel)
			}
			if _, err := os.Stat(filepath.Join(newDir, "some_store.db")); !os.IsNotExist(err) {
				t.Fatal("a refused restore wrote the archive's other files")
			}
			if secureenclave.ARootSeedIsStored(newDir) {
				t.Fatal("a refused restore stored the root seed")
			}
			if id, _ := newStore.GetIdentity(); id != nil {
				t.Fatal("a refused restore recorded the identity")
			}
		})
	}
}
