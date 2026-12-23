package backup

import (
	"os"
	"path/filepath"
	"reflect"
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
	aFoundedIdentity(t, st)
	defer st.Close()
	svc := aServiceOnAPersonsDevice(dir, st)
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

// A backup asked for between two scheduled runs changes nothing a destination
// sees: no archive reaches one, and the chain and timers the next scheduled run
// reads are as the last scheduled run left them. Nor does it change what status
// says about this machine's backups.
func TestABackupAskedForBetweenScheduledRunsChangesNothingADestinationSees(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	aFoundedIdentity(t, st)
	defer st.Close()
	svc := aServiceOnAPersonsDevice(dir, st)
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
	destBefore, _ := os.ReadDir(dest)
	chainBefore, _ := svc.ConfigStore.LoadDeltaState()
	cfgBefore, _ := svc.LoadConfig()
	histBefore, _ := svc.ConfigStore.LoadHistory()

	if err := st.SaveSettings(store.SettingsData{TunnelProvider: "changed"}); err != nil {
		t.Fatal(err)
	}
	asked, err := svc.ExportWithSeed(testMnemonic, "", "", filepath.Join(dir, "exports", "mine.iab"), tiers)
	if err != nil {
		t.Fatal(err)
	}
	if asked.Manifest.DeltaStateDigestQB64 != "" {
		t.Fatal("an archive outside the chain names a chain state")
	}

	destAfter, _ := os.ReadDir(dest)
	if len(destAfter) != len(destBefore) {
		t.Fatalf("a backup asked for reached a destination: %d files, was %d", len(destAfter), len(destBefore))
	}
	chainAfter, _ := svc.ConfigStore.LoadDeltaState()
	if !reflect.DeepEqual(chainAfter, chainBefore) {
		t.Fatal("a backup asked for moved the chain or its timers")
	}
	cfgAfter, _ := svc.LoadConfig()
	if !reflect.DeepEqual(cfgAfter.Destinations, cfgBefore.Destinations) {
		t.Fatal("a backup asked for changed what a destination is recorded as holding")
	}
	histAfter, _ := svc.ConfigStore.LoadHistory()
	if len(histAfter) != len(histBefore) {
		t.Fatal("a backup asked for was recorded as one of this machine's backup runs")
	}

	// The next scheduled run extends the chain as if nothing had been asked for.
	next, err := svc.exportWithReason(testMnemonic, "", "", "", tiers, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	ds, _ := svc.ConfigStore.LoadDeltaState()
	if next.SnapshotType != SnapshotDelta || ds.DeltaChainLen != 1 || ds.VerifyChain() != nil {
		t.Fatalf("the next scheduled run is %s with chain length %d", next.SnapshotType, ds.DeltaChainLen)
	}
	opened, _, err := OpenArchive(theArchiveSentTo(t, dest, next), OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := opened.Sections["settings"]; !ok {
		t.Fatal("the delta left out what changed since the full the destination holds")
	}
}

// A backup asked for that fails is not recorded as a failed backup run either.
func TestAFailedBackupAskedForIsNotABackupRunThatFailed(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	aFoundedIdentity(t, st)
	defer st.Close()
	svc := aServiceOnAPersonsDevice(dir, st)
	// No words, no seed and nobody to seal to: no archive can be made.
	if _, err := svc.ExportWithSeed("", "", "", "", nil); err == nil {
		t.Fatal("an archive nobody could open was made")
	}
	if _, err := svc.ExportForTheOwnersDevice(NobodyAsked); err == nil {
		t.Fatal("an owner's copy was made with no owner to seal to")
	}
	hist, _ := svc.ConfigStore.LoadHistory()
	if len(hist) != 0 {
		t.Fatalf("status now reports %d failed backup runs that never were", len(hist))
	}
}

// The export route keeps the newest two archives it wrote, and never removes
// anything else in the folder.
func TestTheExportFolderKeepsTheNewestTwoItWrote(t *testing.T) {
	dir := t.TempDir()
	for _, other := range []string{"put-here-by-hand.iab", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, other), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.iab", "b.iab", "c.iab", "b.iab", "d.iab", "e.iab"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := KeepTheNewestExports(dir, name); err != nil {
			t.Fatal(err)
		}
	}
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			left = append(left, e.Name())
		}
	}
	want := []string{"d.iab", "e.iab", "notes.txt", "put-here-by-hand.iab"}
	if strings.Join(left, ",") != strings.Join(want, ",") {
		t.Fatalf("left %v, want %v", left, want)
	}
}
