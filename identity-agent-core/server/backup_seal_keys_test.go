package server

import (
	"bytes"
	"identity-agent-core/secureenclave/seedwraptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

// The 256-bit test vector. Kept in step with the phrase length the code
// accepts — this fixture was a 12-word one, written before generation moved to
// 24, and the two changes met on main as two green branches making a red merge
// with no overlapping lines.
const sealTestMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

func seedOnDisk(t *testing.T) *CoreServer {
	t.Helper()
	dir := t.TempDir()
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, seed); err != nil {
		t.Fatalf("store root seed: %v", err)
	}
	ds, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	if err := ds.RecordDraw(8, sealTestOwnerBytes); err != nil {
		t.Fatal(err)
	}
	if err := ds.RememberDrawnMachineOwnerIdentity(sealTestOwnerAID, sealTestOwnerBytes, machineKindIndividual); err != nil {
		t.Fatal(err)
	}
	return &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: dir, DataStore: ds}
}

// sealTestOwnerAID is the owner identity seedOnDisk records, made from
// sealTestOwnerBytes.
const sealTestOwnerAID = "Eanowneridentityforonemachine"

var sealTestOwnerBytes = bytes.Repeat([]byte{0x4b}, store.DrawnSize)

// ownerBytesFor are distinct owner bytes for n keys, in base64.
func ownerBytesFor(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = backup.EncodeB64(bytes.Repeat([]byte{byte(i + 1)}, backup.OwnerBytesLen))
	}
	return out
}

// What the owner sends must be the PUBLIC half and nothing else. Sending the
// private half would hand the adopted device the ability to read every archive
// it writes, which is the whole thing this avoids.
func TestOwnerPublishesOnlyThePublicHalf(t *testing.T) {
	s := seedOnDisk(t)

	keys, ownerBytes, err := s.ownerBackupSealPublicKeys(sealTestOwnerAID)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if len(keys) != 1 || len(ownerBytes) != 1 || ownerBytes[0] != backup.EncodeB64(sealTestOwnerBytes) {
		t.Fatalf("expected one key with its owner bytes, got %d keys and %v", len(keys), ownerBytes)
	}

	seed, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	priv, pub, err := keyderivation.MachineOwnerSealKey(seed, sealTestOwnerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if keys[0] != backup.EncodeB64(pub) {
		t.Fatal("the key sent is not the key of the owner identity minted for this machine")
	}
	// Never the owner's own key, which opens the owner's own identity's backups.
	if _, own, _ := backup.DeriveSealKeypair(seed); keys[0] == backup.EncodeB64(own) {
		t.Fatal("the machine was handed the key to its owner's own backups")
	}
	if keys[0] == backup.EncodeB64(priv) {
		t.Fatal("the private half was sent")
	}
}

// A device with no root seed has nothing to derive from, and must say so
// rather than publish something useless.
func TestDerivingWithoutARootSeedFails(t *testing.T) {
	s := seedOnDisk(t)
	s.DataDir = t.TempDir()
	if _, _, err := s.ownerBackupSealPublicKeys(sealTestOwnerAID); err == nil {
		t.Fatal("a device with no root seed produced a recovery key")
	}
}

// A key is only for an owner identity this device minted: there are no bytes to
// make any other from, and a key for one it did not mint would open nothing.
func TestNoKeyForAnOwnerIdentityThisDeviceDidNotMint(t *testing.T) {
	s := seedOnDisk(t)
	if _, _, err := s.ownerBackupSealPublicKeys("Esomebodyelsesidentity"); err == nil {
		t.Fatal("a key was derived for an owner identity this device never minted")
	}
}

// A malformed key must be refused when it arrives. Stored and trusted, it
// becomes an archive nobody can open — discovered on the one day it matters.
func TestMalformedRecoveryKeysAreRefused(t *testing.T) {
	cases := map[string][]string{
		"not base64":     {"!!!! not base64 !!!!"},
		"wrong length":   {backup.EncodeB64([]byte("too short"))},
		"empty list":     {},
		"one bad of two": {backup.EncodeB64(make([]byte, backup.X25519KeyLen)), "!!!!"},
		"more than a restore tries": func() []string {
			k := make([]string, backup.MaxSealedSlots+1)
			for i := range k {
				k[i] = backup.EncodeB64(make([]byte, backup.X25519KeyLen))
			}
			return k
		}(),
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
			if err := s.recordBackupSealKeys(keys, ownerBytesFor(len(keys))); err == nil {
				t.Fatal("a bad recovery key was accepted")
			}
		})
	}
}

// Validation happens before anything is written, so a list with one bad key
// leaves no partial state behind.
func TestABadKeyStoresNothing(t *testing.T) {
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
	good := backup.EncodeB64(make([]byte, backup.X25519KeyLen))

	if err := s.recordBackupSealKeys([]string{good, "!!!!"}, ownerBytesFor(2)); err == nil {
		t.Fatal("expected refusal")
	}
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return // no config written at all is the correct outcome too
	}
	if len(cfg.SealToPublicKeysB64) != 0 {
		t.Fatalf("a refused list still stored %d keys", len(cfg.SealToPublicKeysB64))
	}
}

// The round trip the adoption depends on: what one side derives, the other
// side accepts and stores.
func TestWhatTheOwnerSendsTheDeviceAccepts(t *testing.T) {
	owner := seedOnDisk(t)
	// An owner identity made from a draw, as one is now.
	drawn := bytes.Repeat([]byte{0x5c}, store.DrawnSize)
	ds := owner.DataStore.(*store.SQLiteStore)
	if err := ds.RecordDraw(8, drawn); err != nil {
		t.Fatal(err)
	}
	if err := ds.RememberDrawnMachineOwnerIdentity("Eanowneridentitymadefromadraw", drawn, machineKindIndividual); err != nil {
		t.Fatal(err)
	}
	keys, ownerBytes, err := owner.ownerBackupSealPublicKeys("Eanowneridentitymadefromadraw")
	if err != nil || len(ownerBytes) != 1 {
		t.Fatalf("%v %v", ownerBytes, err)
	}

	device := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
	if err := device.recordBackupSealKeys(keys, ownerBytes); err != nil {
		t.Fatalf("the device refused what the owner sent: %v", err)
	}

	cfg, err := device.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SealToPublicKeysB64) != 1 || cfg.SealToPublicKeysB64[0] != keys[0] {
		t.Fatal("the device stored something other than what the owner sent")
	}

	// And the point of it all: the device can now write an archive that only
	// the owner's phrase opens.
	raw, err := backup.DecodeB64(cfg.SealToPublicKeysB64[0])
	if err != nil {
		t.Fatal(err)
	}
	collector := &backup.Collector{DataDir: t.TempDir()}
	result, err := collector.CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}},
		backup.ExportRequest{
			Bundle: &backup.PayloadBundle{
				Ordered: []backup.PayloadSection{{Name: "test", Data: []byte("company data")}},
			},
			SealToPublicKeys: [][]byte{raw},
			SealToOwnerBytes: [][]byte{drawn},
		},
	)
	if err != nil {
		t.Fatalf("the device could not back up with the key it was given: %v", err)
	}
	if _, _, err := backup.OpenArchive(result.Bytes, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("the owner's phrase did not open what the device wrote: %v", err)
	}

	for _, slot := range result.Manifest.KeySlots {
		if slot.Type == backup.SlotSeedHD {
			t.Fatal("the device wrote a seed slot, so it must have been given a seed")
		}
	}
}

// An adoption that carries no recovery key still succeeds — the device is
// legitimately owned — but it must be obvious in the log, because such a device
// cannot back up without being handed a phrase later.
func TestAdoptionWithoutARecoveryKeyIsNotSilent(t *testing.T) {
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
	err := s.recordBackupSealKeys(nil, nil)
	if err == nil {
		t.Fatal("an empty list should be refused rather than stored as success")
	}
	if !strings.Contains(err.Error(), "no recovery keys") {
		t.Fatalf("unclear error for the case that matters: %v", err)
	}
}
