package backup

import (
	"bytes"
	"errors"
	"testing"

	"identity-agent-core/store"
)

// anOwnedService is a machine that was given its owner's key to seal to and
// has a destination.
func anOwnedService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc := NewService(dir, st)
	ownerSeed, _ := MnemonicToBIP39Seed(testMnemonic, "")
	owner, err := DeriveSealPublicKey(ownerSeed)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	cfg, _ := svc.LoadConfig()
	cfg.Enabled = true
	cfg.SealToPublicKeysB64 = []string{EncodeB64(owner)}
	cfg.Destinations = []Destination{{ID: "d", Type: DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return svc, dest
}

// Handed the machine's own seed, an owned machine still seals what goes to a
// destination to its owners only, and the next run is a delta like any other.
func TestAnOwnedMachineDoesNotPutItsOwnSeedInAnArchive(t *testing.T) {
	svc, _ := anOwnedService(t)
	machineSeed := bytes.Repeat([]byte{5}, 64)
	tiers := []string{TierCritical, TierImportant}

	first, err := svc.exportWithReason("", EncodeB64(machineSeed), "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if !OnlyOwnersCanOpen(first.Manifest) {
		t.Fatalf("an owned machine's archive has another way in: %+v", first.Manifest.KeySlots)
	}
	if _, _, err := OpenArchive(first.Bytes, OpenRequest{BIP39Seed: machineSeed}); err == nil {
		t.Fatal("the machine's own seed opens its archive")
	}
	if _, _, err := OpenArchive(first.Bytes, OpenRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("the owner's phrase does not open it: %v", err)
	}

	next, err := svc.exportWithReason("", EncodeB64(machineSeed), "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	ds, _ := svc.ConfigStore.LoadDeltaState()
	if next.SnapshotType != SnapshotDelta || ds.VerifyChain() != nil || !OnlyOwnersCanOpen(next.Manifest) {
		t.Fatalf("the chain did not carry on: %s, %+v", next.SnapshotType, next.Manifest.KeySlots)
	}
}

// Nothing with another way in leaves an owned machine: the header of the
// bytes to be sent is checked before any destination is tried.
func TestAnOwnedMachineSendsNothingAnotherKeyOpens(t *testing.T) {
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := &Collector{DataDir: t.TempDir(), Store: st}
	ownerSeed, _ := MnemonicToBIP39Seed(testMnemonic, "")
	owner, _ := DeriveSealPublicKey(ownerSeed)
	opts := DefaultCollectOptions([]string{TierCritical})
	withSeed, err := c.CreateArchive(opts, ExportRequest{SnapshotType: SnapshotFull,
		BIP39Seed: bytes.Repeat([]byte{5}, 64), SealToPublicKeys: [][]byte{owner}})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := c.CreateArchive(opts, ExportRequest{SnapshotType: SnapshotFull,
		SealToPublicKeys: [][]byte{owner}})
	if err != nil {
		t.Fatal(err)
	}

	if err := mayLeaveAnOwnedMachine(true, withSeed.Bytes); !errors.Is(err, ErrOpenableWithoutTheOwner) {
		t.Fatalf("an archive the machine's seed opens may leave an owned machine: %v", err)
	}
	if err := mayLeaveAnOwnedMachine(true, sealed.Bytes); err != nil {
		t.Fatalf("an archive sealed to the owner may not leave: %v", err)
	}
	if err := mayLeaveAnOwnedMachine(false, withSeed.Bytes); err != nil {
		t.Fatalf("a machine with no owners was held to them: %v", err)
	}
}
