package server

import (
	"encoding/json"
	"sort"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// On a machine, the key log a restore leaves is the one the first record of
// the identity checked: once the merge of the archive's database has recorded
// the identity, the events the archive also carries in its own section are not
// saved over that log. A machine holds its later events to no seed, so an
// event saved there would stand beside the log the proof checked, unchecked
// by it. Here the machine interacts after its backup and its witness takes
// the interaction; the archive's own section carries that interaction too,
// marked. The restore by the owner's approval goes live, and the interaction
// it holds is the one it took from the witness, never the archive's.
func TestARestoredMachineKeepsTheLogItsProofChecked(t *testing.T) {
	var owner *CoreServer
	m, wit, ownerSeed := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	scheduled := aScheduledArchive(t, machine, ownerSeed)
	interacts(t, machine, "after the backup")
	afterAPass(t, "the witness holds the interaction", func() bool {
		m.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	// The archive as an owner's key opens it, with the interaction added to
	// its parsed key log, which its database does not hold. It is written
	// again as the machine writes it.
	bundle, manifest, err := backup.OpenArchive(scheduled, backup.OpenRequest{Mnemonic: sealTestMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	var events []store.EventRecord
	if err := json.Unmarshal(bundle.Sections["kel_events"], &events); err != nil || len(events) != 1 {
		t.Fatalf("the archive's parsed key log is not its founding alone: %d events (%v)", len(events), err)
	}
	held, err := machine.DataStore.GetEvents(aid)
	if err != nil || len(held) != 2 {
		t.Fatalf("the machine does not hold its founding and the interaction: %d (%v)", len(held), err)
	}
	const marked = "2001-01-01T00:00:00Z"
	parsed := held[1]
	parsed.Timestamp = marked
	events = append(events, parsed)
	bundle.Sections["kel_events"], _ = json.Marshal(events)
	bundle.Ordered = bundle.Ordered[:0]
	names := make([]string, 0, len(bundle.Sections))
	for name := range bundle.Sections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: name, Data: bundle.Sections[name]})
	}
	// Sealed to the keys the machine seals to, with the owner bytes each
	// carries, so the owner's device finds its own slot.
	cfg, err := machine.backupService().LoadConfig()
	if err != nil || len(cfg.SealToPublicKeysB64) == 0 {
		t.Fatalf("the machine seals to no key: %v", err)
	}
	var sealTo, ownerBytes [][]byte
	for i, k := range cfg.SealToPublicKeysB64 {
		raw, err := backup.DecodeB64(k)
		if err != nil {
			t.Fatal(err)
		}
		var b []byte
		if i < len(cfg.SealToOwnerBytesB64) && cfg.SealToOwnerBytesB64[i] != "" {
			if b, err = backup.DecodeB64(cfg.SealToOwnerBytesB64[i]); err != nil {
				t.Fatal(err)
			}
		}
		sealTo, ownerBytes = append(sealTo, raw), append(ownerBytes, b)
	}
	signingKey, err := secureenclave.BackupSigningKey(machine.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	made, err := (&backup.Collector{DataDir: t.TempDir(), Store: machine.DataStore}).CreateArchive(
		backup.CollectOptions{Tiers: manifest.Tiers},
		backup.ExportRequest{Tiers: manifest.Tiers, Bundle: bundle, SealToPublicKeys: sealTo, SealToOwnerBytes: ownerBytes,
			MachineSigningKey: signingKey, ArchiveSigner: machine.backupService().ArchiveSigner})
	if err != nil {
		t.Fatal(err)
	}

	// The owner approves the restore of that archive, and it goes live.
	w := aRestoreByApproval(t, machine, m, owner, ownerSeed, made.Bytes, aFreshMachineKeepingThePool(t))
	restored := w.fresh
	w.restoredByItsOwner(t)
	stored, err := restored.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || stored[1].EventType != "ixn" || stored[1].RawBytesB64 != parsed.RawBytesB64 {
		t.Fatalf("the restored machine does not hold its founding, the witnessed interaction and its rotation: %d events", len(stored))
	}
	if stored[1].Timestamp == marked {
		t.Fatal("the archive's parsed interaction, which its database does not hold, was saved over the log the proof checked")
	}
}
