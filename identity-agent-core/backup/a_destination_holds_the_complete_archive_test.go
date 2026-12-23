package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"identity-agent-core/backup/remote"
)

// aStoreWhoseLineMayFail keeps the archives it is sent whole, and nothing of
// one whose line failed.
type aStoreWhoseLineMayFail struct {
	held  map[string][]byte
	fails bool
}

func (a *aStoreWhoseLineMayFail) Push(_ context.Context, key string, archive remote.Archive) error {
	raw, err := remote.ReadAll(archive)
	if err != nil {
		return err
	}
	if a.fails {
		return errors.New("the line failed half way")
	}
	a.held[key] = raw
	return nil
}

func (a *aStoreWhoseLineMayFail) Pull(_ context.Context, key string) ([]byte, error) {
	return a.held[key], nil
}

func (a *aStoreWhoseLineMayFail) List(context.Context, string) ([]string, error) {
	var keys []string
	for k := range a.held {
		keys = append(keys, k)
	}
	return keys, nil
}

// aPersonsDeviceThatSendsTo answers a device whose one destination is store,
// and what runs a backup to it and answers the destination's record after.
func aPersonsDeviceThatSendsTo(t *testing.T, store *aStoreWhoseLineMayFail) (*Service, func() (*ExportResult, Destination)) {
	t.Helper()
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	id, err := svc.SaveDestinationCredentials(RemoteCredentialSecrets{Username: "made-up", Password: "made-up"})
	if err != nil {
		t.Fatal(err)
	}
	was := remoteBackendFactory
	remoteBackendFactory = func(Destination, RemoteCredentialSecrets) (remoteBackend, error) { return store, nil }
	t.Cleanup(func() { remoteBackendFactory = was })
	cfg, _ := svc.LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []Destination{{ID: "c", Type: DestCloudUser, Enabled: true, CloudProvider: "sftp",
		RemoteURL: "sftp://made-up.example/backups", CredentialID: id}}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return svc, func() (*ExportResult, Destination) {
		t.Helper()
		// An archive is named by the second it was made in.
		time.Sleep(1100 * time.Millisecond)
		r, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := svc.LoadConfig()
		return r, c.Destinations[0]
	}
}

func theNewestThereOpens(t *testing.T, svc *Service) error {
	t.Helper()
	c, _ := svc.LoadConfig()
	raw, _, err := svc.PullLatestArchive(c.Destinations[0])
	if err != nil {
		return err
	}
	_, err = OpenSigned(raw, OpenRequest{Mnemonic: testMnemonic})
	return err
}

func theChainsCompleteArchiveIsDue(t *testing.T, svc *Service) {
	t.Helper()
	ds, err := svc.ConfigStore.LoadDeltaState()
	if err != nil {
		t.Fatal(err)
	}
	ds.LastFullAt = time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339)
	ds.ChainDigestQB64, _ = ComputeDeltaStateDigest(ds)
	if err := svc.ConfigStore.SaveDeltaState(ds); err != nil {
		t.Fatal(err)
	}
}

// A destination whose complete archive failed is sent a complete one at the
// next run, and only that makes it good again: the run after a failure is not
// an archive of changes that would leave it holding nothing to restore from
// with no error against it.
func TestADestinationWhoseCompleteArchiveFailedIsSentOneAtTheNextRun(t *testing.T) {
	store := &aStoreWhoseLineMayFail{held: map[string][]byte{}}
	svc, run := aPersonsDeviceThatSendsTo(t, store)

	if r, d := run(); r.SnapshotType != SnapshotFull || d.LastError != "" {
		t.Fatalf("the first run was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
	theChainsCompleteArchiveIsDue(t, svc)
	store.fails = true
	if r, d := run(); r.SnapshotType != SnapshotFull || d.LastError == "" {
		t.Fatalf("the run whose line failed was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
	store.fails = false
	r, d := run()
	if r.SnapshotType != SnapshotFull {
		t.Fatalf("the run after a complete archive failed was %s, want a complete one", r.SnapshotType)
	}
	if d.LastError != "" {
		t.Fatalf("the complete archive arrived and the destination still says %q", d.LastError)
	}
	if err := theNewestThereOpens(t, svc); err != nil {
		t.Fatalf("the destination is good and the newest archive there does not restore: %v", err)
	}
	// And from there the runs are archives of changes again.
	if r, d := run(); r.SnapshotType != SnapshotDelta || d.LastError != "" {
		t.Fatalf("the run after that was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
}

// A destination that has failed twice running is sent a complete archive once
// a day and no oftener. An archive of changes that reaches it meanwhile does
// not make it good: it holds nothing a restore would take until the complete
// one arrives, and goes on saying so.
func TestAnArchiveOfChangesDoesNotMakeGoodADestinationThatHoldsNoCompleteOne(t *testing.T) {
	store := &aStoreWhoseLineMayFail{held: map[string][]byte{}}
	svc, run := aPersonsDeviceThatSendsTo(t, store)
	run()
	theChainsCompleteArchiveIsDue(t, svc)
	store.fails = true
	run()
	if r, d := run(); r.SnapshotType != SnapshotFull || d.FailedInARow != 2 {
		t.Fatalf("the second run whose line failed was %s, failed %d running", r.SnapshotType, d.FailedInARow)
	}
	store.fails = false
	_, before := run()
	r, d := run()
	if r.SnapshotType != SnapshotDelta {
		t.Fatalf("a destination that failed twice made the next run %s, want an archive of changes until a day has passed", r.SnapshotType)
	}
	if d.LastError == "" {
		t.Fatal("an archive of changes made good a destination that holds no complete archive to restore from")
	}
	if d.LastSuccessAt != before.LastSuccessAt || d.LastFullAt != before.LastFullAt {
		t.Fatalf("it is recorded as sent to: last success %s, was %s", d.LastSuccessAt, before.LastSuccessAt)
	}

	// A day after a complete archive was last tried, it is sent one.
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations[0].LastFullTriedAt = time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r, d = run()
	if r.SnapshotType != SnapshotFull || d.LastError != "" {
		t.Fatalf("a day on, the run was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
	if err := theNewestThereOpens(t, svc); err != nil {
		t.Fatalf("the newest archive there does not restore: %v", err)
	}
}

// A destination that worked once and then stays away does not make every
// run a complete archive for the destinations that work: after its second
// failure a complete archive is tried a day after the last one was, however
// long ago the destination last worked.
func TestADestinationThatStaysAwayMakesOneRunADayComplete(t *testing.T) {
	svc, working := aPersonsDeviceWithADestination(t)
	gone := filepath.Join(t.TempDir(), "gone")
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations = append(cfg.Destinations, Destination{ID: "gone", Type: DestLocalPath, Enabled: true, LocalPath: gone})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	run := func() (string, Destination) {
		t.Helper()
		time.Sleep(1100 * time.Millisecond)
		r, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := svc.LoadConfig()
		return r.SnapshotType, c.Destinations[1]
	}
	// It works once: a complete archive, as it is new.
	if kind, d := run(); kind != SnapshotFull || d.LastError != "" {
		t.Fatalf("the first run to the new destination was %s with %q against it", kind, d.LastError)
	}
	// Then it stays away: a file stands where its folder was.
	if err := os.RemoveAll(gone); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gone, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The chain's complete archive comes due, and does not reach it.
	theChainsCompleteArchiveIsDue(t, svc)
	if kind, d := run(); kind != SnapshotFull || d.FailedInARow != 1 {
		t.Fatalf("the run it first failed was %s, failed %d running", kind, d.FailedInARow)
	}
	// The run after its first failure is complete once more.
	if kind, d := run(); kind != SnapshotFull || d.FailedInARow != 2 {
		t.Fatalf("the run after its first failure was %s, failed %d running", kind, d.FailedInARow)
	}
	// From here on, days after it last worked, the runs are of changes.
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations[1].LastSuccessAt = time.Now().Add(-9 * 24 * time.Hour).UTC().Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if kind, _ := run(); kind != SnapshotDelta {
			t.Fatalf("run %d after its second failure was %s: a destination that stays away makes every run complete", i+1, kind)
		}
	}
	// A day after the last complete archive was tried there, one more.
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations[1].LastFullTriedAt = time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if kind, _ := run(); kind != SnapshotFull {
		t.Fatalf("a day after the last complete archive was tried the run was %s", kind)
	}
	if kind, _ := run(); kind != SnapshotDelta {
		t.Fatalf("the run after that was %s", kind)
	}
	// The destination that works holds archives that restore throughout.
	entries, _ := os.ReadDir(working)
	if len(entries) < 7 {
		t.Fatalf("the destination that works holds %d archives, want every run's", len(entries))
	}
}

// A destination that has never once been reached is held to the same: the
// run it is added in and the one after are complete archives, and from then
// on one run a day is, measured from the last complete archive tried there.
func TestADestinationNeverOnceReachedMakesOneRunADayComplete(t *testing.T) {
	svc, working := aPersonsDeviceWithADestination(t)
	never := filepath.Join(t.TempDir(), "never")
	if err := os.WriteFile(never, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations = append(cfg.Destinations, Destination{ID: "never", Type: DestLocalPath, Enabled: true, LocalPath: never})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	run := func() (string, Destination) {
		t.Helper()
		time.Sleep(1100 * time.Millisecond)
		r, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := svc.LoadConfig()
		return r.SnapshotType, c.Destinations[1]
	}
	for i := 1; i <= 2; i++ {
		kind, d := run()
		if kind != SnapshotFull || d.FailedInARow != i || d.LastSuccessAt != "" || d.LastFullTriedAt == "" {
			t.Fatalf("run %d was %s, failed %d running, last worked %q, complete archive last tried %q",
				i, kind, d.FailedInARow, d.LastSuccessAt, d.LastFullTriedAt)
		}
	}
	for i := 0; i < 3; i++ {
		if kind, _ := run(); kind != SnapshotDelta {
			t.Fatalf("run %d after its second failure was %s: a destination never reached makes every run complete", i+1, kind)
		}
	}
	if err := svc.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.Destinations[1].LastFullTriedAt = time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if kind, _ := run(); kind != SnapshotFull {
		t.Fatalf("a day after the last complete archive was tried the run was %s", kind)
	}
	if entries, _ := os.ReadDir(working); len(entries) < 6 {
		t.Fatalf("the destination that works holds %d archives, want every run's", len(entries))
	}
}
