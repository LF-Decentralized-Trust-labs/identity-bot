package backup

import (
	"os"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// A backup a person asks for is full even when the schedule would have made a
// delta, and even when nothing has changed since the last one.
func TestABackupAskedForStraightAfterAnotherIsStillFull(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := NewService(dir, st)
	tiers := []string{TierCritical, TierImportant}

	first, err := svc.ExportWithSeed(testMnemonic, "", "", "", tiers)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.ExportWithSeed(testMnemonic, "", "", "", tiers)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range []*ExportResult{first, second} {
		if len(r.Bytes) == 0 {
			t.Fatalf("backup %d wrote nothing, so a person saving it would hold no file", i+1)
		}
		if r.SnapshotType != SnapshotFull || !r.Manifest.SelfSufficient {
			t.Fatalf("backup %d is %s (self-sufficient %v): a person cannot restore from it alone",
				i+1, r.SnapshotType, r.Manifest.SelfSufficient)
		}
	}
}

// A backup asked for between two scheduled runs leaves the chain the next
// scheduled delta builds on intact. It goes to the destination too, so the base
// the delta extends is one the destination holds.
func TestABackupAskedForBetweenScheduledRunsKeepsTheNextDeltaWhole(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := NewService(dir, st)
	dest := t.TempDir()
	cfg, _ := svc.LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []Destination{{ID: "d", Type: DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	tiers := []string{TierCritical, TierImportant}

	if r, err := svc.exportWithReason(testMnemonic, "", "", "", tiers, "daily_timer"); err != nil || r.SnapshotType != SnapshotFull {
		t.Fatalf("the first scheduled run should be full: %v %+v", err, r)
	}
	if _, err := svc.ExportWithSeed(testMnemonic, "", "", "", tiers); err != nil {
		t.Fatal(err)
	}

	if err := st.SaveSettings(store.SettingsData{TunnelProvider: "changed"}); err != nil {
		t.Fatal(err)
	}
	next, err := svc.exportWithReason(testMnemonic, "", "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if next.SnapshotType != SnapshotDelta {
		t.Fatalf("the next scheduled run was %s: the backup asked for disturbed the schedule's rhythm", next.SnapshotType)
	}
	ds, err := svc.ConfigStore.LoadDeltaState()
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.VerifyChain(); err != nil {
		t.Fatalf("the chain no longer verifies after a backup was asked for: %v", err)
	}
	if ds.DeltaChainLen != 1 || next.Manifest.DeltaStateDigestQB64 != ds.ChainDigestQB64 {
		t.Fatalf("the delta does not extend the saved chain: length %d, header %q, saved %q",
			ds.DeltaChainLen, next.Manifest.DeltaStateDigestQB64, ds.ChainDigestQB64)
	}
	opened, _, err := OpenArchive(next.Bytes, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := opened.Sections["settings"]; !ok {
		t.Fatal("the delta left out what changed since the full it extends")
	}

	// The destination holds a full archive to restore the delta on top of.
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	fulls, deltas := 0, 0
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e.Name(), "backup-full-"):
			fulls++
		case strings.HasPrefix(e.Name(), "backup-delta-"):
			deltas++
		}
	}
	if fulls == 0 || deltas != 1 {
		t.Fatalf("the destination holds %d full and %d delta archives", fulls, deltas)
	}
	reloaded, _ := svc.LoadConfig()
	if reloaded.Destinations[0].LastFullAt == "" {
		t.Fatal("the destination is not recorded as holding a full archive")
	}
}
