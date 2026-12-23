package backup

import (
	"bytes"
	"errors"
	"identity-agent-core/devicekind"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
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
	anIdentityFoundedFrom(t, st, devicekind.Machine, theMachinesSeed())
	t.Cleanup(func() { st.Close() })
	svc := NewService(dir, st)
	svc.Kind = devicekind.Machine
	// The machine's own root seed, which makes the key of its identity it
	// signs its archives with, kept the way the server's tests keep one.
	svc.ArchiveSigner = signingAs(st, theMachinesSeed())
	restoreCap := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2}
	})
	restoreWrap := secureenclave.UseSeedWrapper(seedwraptest.Wrapper{Works: true})
	t.Cleanup(func() { restoreWrap(); restoreCap() })
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, theMachinesSeed()); err != nil {
		t.Fatal(err)
	}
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
	svc, dest := anOwnedService(t)
	machineSeed := bytes.Repeat([]byte{5}, 64)
	tiers := []string{TierCritical, TierImportant}

	first, err := svc.exportWithReason("", EncodeB64(machineSeed), "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if !OnlyOwnersCanOpen(first.Manifest) {
		t.Fatalf("an owned machine's archive has another way in: %+v", first.Manifest.KeySlots)
	}
	sent := theArchiveSentTo(t, dest, first)
	if _, _, err := OpenArchive(sent, OpenRequest{BIP39Seed: machineSeed}); err == nil {
		t.Fatal("the machine's own seed opens its archive")
	}
	if _, _, err := OpenArchive(sent, OpenRequest{Mnemonic: testMnemonic}); err != nil {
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

// Nothing with another way in leaves an owned machine, and nothing its
// identity did not sign: the header of the bytes to be sent is checked before
// any destination is tried.
func TestAnOwnedMachineSendsNothingAnotherKeyOpens(t *testing.T) {
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	anIdentityFoundedFrom(t, st, devicekind.Machine, theMachinesSeed())
	signer := signingAs(st, theMachinesSeed())
	defer st.Close()
	c := &Collector{DataDir: t.TempDir(), Store: st}
	ownerSeed, _ := MnemonicToBIP39Seed(testMnemonic, "")
	owner, _ := DeriveSealPublicKey(ownerSeed)
	opts := DefaultCollectOptions([]string{TierCritical})
	withSeed, err := c.CreateArchive(opts, ExportRequest{SnapshotType: SnapshotFull,
		BIP39Seed: bytes.Repeat([]byte{5}, 64), SealToPublicKeys: [][]byte{owner}, ArchiveSigner: signer})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := c.CreateArchive(opts, ExportRequest{SnapshotType: SnapshotFull,
		SealToPublicKeys: [][]byte{owner}, ArchiveSigner: signer})
	if err != nil {
		t.Fatal(err)
	}
	notSigned, err := c.CreateArchive(opts, ExportRequest{SnapshotType: SnapshotFull,
		SealToPublicKeys: [][]byte{owner}})
	if err != nil {
		t.Fatal(err)
	}

	if err := mayLeaveAnOwnedMachine(true, &archiveInMemory{raw: withSeed.Bytes}, signer); !errors.Is(err, ErrOpenableWithoutTheOwner) {
		t.Fatalf("an archive the machine's seed opens may leave an owned machine: %v", err)
	}
	if err := mayLeaveAnOwnedMachine(true, &archiveInMemory{raw: sealed.Bytes}, signer); err != nil {
		t.Fatalf("an archive sealed to the owner may not leave: %v", err)
	}
	if err := mayLeaveAnOwnedMachine(true, &archiveInMemory{raw: notSigned.Bytes}, signer); !errors.Is(err, ErrArchiveNotSigned) {
		t.Fatalf("an archive its identity did not sign may leave an owned machine: %v", err)
	}
	if err := mayLeaveAnOwnedMachine(false, &archiveInMemory{raw: withSeed.Bytes}, signer); err != nil {
		t.Fatalf("a machine with no owners was held to them: %v", err)
	}
}

// A machine that became owned after its destination took a full archive with
// its own seed in it sends that destination a new full archive, sealed to the
// owners alone, before it goes back to deltas.
func TestAMachineThatBecameOwnedSendsAFreshFullArchive(t *testing.T) {
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	owners := cfg.SealToPublicKeysB64
	cfg.SealToPublicKeysB64 = nil
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	machineSeed := EncodeB64(bytes.Repeat([]byte{6}, 64))
	tiers := []string{TierCritical}

	// The archive an earlier build wrote while the machine had no owner,
	// opened by its own seed. No such archive is written any more
	// (ErrNothingElseCouldOpenIt), so it is written here as a device that
	// may write with its seed does, to leave the destination as that build
	// left it.
	if _, err := svc.exportWithReason("", machineSeed, "", "", tiers, "daily_timer"); !errors.Is(err, ErrNothingElseCouldOpenIt) {
		t.Fatalf("a machine with no owner wrote an archive only it could open: %v", err)
	}
	svc.Kind, svc.TheSeedMakesTheIdentitysKey = devicekind.PersonsDevice, func() bool { return true }
	svc.TheSeedIsATwentyFourWordPhrases = func() bool { return true }
	before, err := svc.exportWithReason("", machineSeed, "", "", tiers, "daily_timer")
	if err != nil || OnlyOwnersCanOpen(before.Manifest) {
		t.Fatalf("the archive from before it was owned: %v", err)
	}
	svc.Kind, svc.TheSeedMakesTheIdentitysKey = devicekind.Machine, nil

	cfg, _ = svc.LoadConfig()
	cfg.SealToPublicKeysB64 = owners
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	first, err := svc.exportWithReason("", machineSeed, "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if first.SnapshotType != SnapshotFull || !OnlyOwnersCanOpen(first.Manifest) {
		t.Fatalf("the first run after becoming owned is a %s with %+v", first.SnapshotType, first.Manifest.KeySlots)
	}
	next, err := svc.exportWithReason("", machineSeed, "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if next.SnapshotType != SnapshotDelta {
		t.Fatalf("a full archive is sent on every run: %s", next.SnapshotType)
	}
}
