package recovery

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// aMachinesArchiveBefore is an archive an Identity Agent with owners wrote
// before it carried the keys its backups are sealed to: its own root seed, and
// slots sealed to the owners whose phrases are given, each to the key of the
// owner identity made from sealOwnerBytes, whose bytes its slot carries.
func aMachinesArchiveBefore(t *testing.T, owners ...string) []byte {
	t.Helper()
	var pubs, ownerBytes [][]byte
	for _, m := range owners {
		seed, err := backup.MnemonicToBIP39Seed(m, "")
		if err != nil {
			t.Fatal(err)
		}
		_, pub, err := keyderivation.MachineOwnerSealKey(seed, sealOwnerBytes)
		if err != nil {
			t.Fatal(err)
		}
		pubs, ownerBytes = append(pubs, pub), append(ownerBytes, sealOwnerBytes)
	}
	identity, _ := json.Marshal(store.IdentityState{AID: "EAmachinewithowners", PublicKey: "DAkey"})
	machineSeed := bytes.Repeat([]byte{9}, 64)
	dir := t.TempDir()
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, machineSeed); err != nil {
		t.Fatal(err)
	}
	pub, err := secureenclave.BackupSigningPublicKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	machineSigningKeyForTest = pub
	result, err := (&backup.Collector{DataDir: dir}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}},
		backup.ExportRequest{
			Bundle: &backup.PayloadBundle{Ordered: []backup.PayloadSection{
				{Name: "identity_state", Data: identity},
				{Name: "root_seed", Data: machineSeed},
			}},
			SealToPublicKeys: pubs,
			SealToOwnerBytes: ownerBytes,
		})
	if err != nil {
		t.Fatal(err)
	}
	return result.Bytes
}

var sealOwnerBytes = bytes.Repeat([]byte{0x5e}, backup.OwnerBytesLen)

func sealKeysOn(t *testing.T, dir string) []string {
	t.Helper()
	cfg, err := backup.NewConfigStore(dir).LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.SealToPublicKeysB64
}

// sealKeyOf is the key an owner with these words hands the Identity Agent it
// owns through the owner identity made from sealOwnerBytes.
func sealKeyOf(t *testing.T, mnemonic string) string {
	t.Helper()
	seed, _ := backup.MnemonicToBIP39Seed(mnemonic, "")
	_, pub, err := keyderivation.MachineOwnerSealKey(seed, sealOwnerBytes)
	if err != nil {
		t.Fatal(err)
	}
	return backup.EncodeB64(pub)
}

// An archive made before it carried its owners' keys, restored by an owner
// whose key unwrapped one of its sealed slots: that key, found from the words
// alone, is recorded, since it is shown to be one the archive was sealed to.
// It is the owner identity's key, never the words' own.
func TestAnOlderArchiveRecordsTheRestoringOwnerOnlyWhenSealedToThem(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive := aMachinesArchiveBefore(t, ownerMnemonic)
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: ownerMnemonic, ExpectedWriterKey: machineSigningKeyForTest})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := aServiceOnAMachine(t, dir, nil, nil).applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if got := sealKeysOn(t, dir); len(got) != 1 || got[0] != sealKeyOf(t, ownerMnemonic) {
		t.Fatalf("recorded %v, want the key of the restoring owner's identity that opened it", got)
	}
	for _, n := range payload.notes {
		if strings.Contains(n, "no key to seal") {
			t.Fatalf("told %q", n)
		}
	}
}

// Words that opened an older archive through a slot other than a sealed one
// are not shown to be any owner's, so nothing is recorded to seal to, and the
// restore says the machine has no key to seal its backups to.
func TestWordsThatOpenAnotherKindOfSlotRecordNothing(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive := buildTestArchiveWith(t, ownerMnemonic, nil, map[string][]byte{
		"root_seed": bytes.Repeat([]byte{9}, 64),
	})
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: ownerMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := aServiceOnAMachine(t, dir, nil, nil).applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if got := sealKeysOn(t, dir); len(got) != 0 {
		t.Fatalf("recorded %v for words that are no owner's", got)
	}
	if len(payload.notes) == 0 || !strings.Contains(payload.notes[0], "no key to seal") {
		t.Fatalf("the restore did not say so: %v", payload.notes)
	}
}

// An archive that carries its owners' keys brings back exactly that set,
// whichever owner restores it.
func TestAnArchiveBringsBackEveryOwnersSealKey(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	keys := []string{sealKeyOf(t, ownerMnemonic), sealKeyOf(t, strangerMnemonic)}
	carried, _ := json.Marshal(keys)
	archive := buildTestArchiveWith(t, ownerMnemonic, nil, map[string][]byte{
		"root_seed":                  bytes.Repeat([]byte{9}, 64),
		backup.SealRecipientsSection: carried,
	})
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: ownerMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := aServiceOnAMachine(t, dir, nil, nil).applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if got := sealKeysOn(t, dir); strings.Join(got, ",") != strings.Join(keys, ",") {
		t.Fatalf("recorded %v, want %v", got, keys)
	}
}

// Restored in place, onto a machine that already seals to keys of its own: it
// keeps them, since the archive's are older and may name an owner removed
// since, and the restore says the two differ.
func TestARestoreInPlaceKeepsTheMachinesOwnSealKeys(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archiveKeys := []string{sealKeyOf(t, ownerMnemonic), sealKeyOf(t, strangerMnemonic)}
	carried, _ := json.Marshal(archiveKeys)
	archive := buildTestArchiveWith(t, ownerMnemonic, nil, map[string][]byte{
		"root_seed":                  bytes.Repeat([]byte{9}, 64),
		backup.SealRecipientsSection: carried,
	})
	dir := t.TempDir()
	own := []string{sealKeyOf(t, ownerMnemonic)}
	if err := backup.NewConfigStore(dir).SaveConfig(backup.Config{SealToPublicKeysB64: own}); err != nil {
		t.Fatal(err)
	}
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: ownerMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if err := aServiceOnAMachine(t, dir, nil, nil).applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if got := sealKeysOn(t, dir); strings.Join(got, ",") != strings.Join(own, ",") {
		t.Fatalf("the machine's own keys were replaced by the archive's: %v", got)
	}
	if !strings.Contains(strings.Join(payload.notes, " "), "keeps its own") {
		t.Fatalf("the restore did not say the keys differ: %v", payload.notes)
	}
}
