package backup

import (
	"errors"
	"os"
	"testing"
	"time"

	"identity-agent-core/store"
)

// startedAgain is the service a new start of the same Identity Agent makes
// on the same data directory: nothing held in memory comes with it.
func startedAgain(svc *Service) *Service {
	again := NewService(svc.DataDir, svc.Store)
	again.Kind = svc.Kind
	again.HasAnOwner = svc.HasAnOwner
	again.TheSeedMakesTheIdentitysKey = svc.TheSeedMakesTheIdentitysKey
	again.TheSeedIsATwentyFourWordPhrases = svc.TheSeedIsATwentyFourWordPhrases
	again.ArchiveSigner = svc.ArchiveSigner
	return again
}

// theDestinationWasLastSentTo puts the destination's record back by ago, as
// time passing does.
func theDestinationWasLastSentTo(t *testing.T, svc *Service, ago time.Duration) {
	t.Helper()
	at := time.Now().Add(-ago).UTC().Format(time.RFC3339)
	err := svc.ChangeConfig(func(cfg *Config) error {
		for i := range cfg.Destinations {
			d := &cfg.Destinations[i]
			if d.LastSuccessAt != "" {
				d.LastSuccessAt = at
			}
			if d.LastTriedAt != "" {
				d.LastTriedAt = at
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// aPersonsDeviceWithADestination is a person's device that backs up to a
// folder, and has been sent to once.
func aPersonsDeviceWithADestination(t *testing.T) (*Service, string) {
	t.Helper()
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	dest := t.TempDir()
	cfg, _ := svc.LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []Destination{{ID: "d", Type: DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer); err != nil {
		t.Fatal(err)
	}
	return svc, dest
}

// A machine that restarts every two hours still backs up daily. Its last
// archive is 25 hours old and it has just started: the backup is run at that
// start, by the age of what the destination holds, and not by how long the
// process has run.
func TestAMachineThatRestartsOftenStillBacksUpDaily(t *testing.T) {
	svc, dest := aPersonsDeviceWithADestination(t)
	sentBefore, _ := os.ReadDir(dest)
	if len(sentBefore) != 1 {
		t.Fatalf("%d archives at the destination, want the first", len(sentBefore))
	}

	// Two hours on, a start: nothing is owed.
	theDestinationWasLastSentTo(t, svc, 2*time.Hour)
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("a backup is owed two hours after the last one")
	}

	// 25 hours on, something has changed, and it starts again.
	theDestinationWasLastSentTo(t, svc, 25*time.Hour)
	if err := os.WriteFile(svc.DataDir+"/kept-by-something.json", []byte(`{"changed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	again := startedAgain(svc)
	ran := make(chan string, 4)
	again.Scheduler.SetAfterRunHook(func(reason string) { ran <- reason })
	again.Scheduler.SetMnemonicProvider(func() (string, error) { return testMnemonic, nil })
	again.Scheduler.StartDaily()
	defer func() { again.Scheduler.Stop(); again.Scheduler.Wait() }()
	select {
	case reason := <-ran:
		if reason != ReasonDailyTimer {
			t.Fatalf("the run was for %q", reason)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a machine whose last backup is 25 hours old started and ran none")
	}
	again.Scheduler.Stop()
	again.Scheduler.Wait()
	if sent, _ := os.ReadDir(dest); len(sent) != 2 {
		t.Fatalf("%d archives at the destination after the run, want 2", len(sent))
	}
	if again.ABackupIsDue(time.Now()) {
		t.Fatal("a backup is still owed straight after one was sent")
	}
	// And a day ahead of now it is owed again, without any restart.
	if !again.ABackupIsDue(time.Now().Add(ADestinationIsSentToEvery + time.Minute)) {
		t.Fatal("no backup is owed a day after the last one")
	}
}

// A run that was owed leaves nothing owed, with nothing changed since the
// archive before it. A destination that is failing waits its turn.
func TestARunThatWasOwedLeavesNothingOwed(t *testing.T) {
	svc, _ := aPersonsDeviceWithADestination(t)
	theDestinationWasLastSentTo(t, svc, 25*time.Hour)
	if !svc.ABackupIsDue(time.Now()) {
		t.Fatal("no backup is owed 25 hours after the last one")
	}
	if _, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer); err != nil {
		t.Fatal(err)
	}
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("a backup is still owed straight after the run that was owed")
	}
	if !svc.ABackupIsDue(time.Now().Add(ADestinationIsSentToEvery + time.Minute)) {
		t.Fatal("a destination that was sent to is never owed an archive again")
	}

	// A failing one.
	svc.noteDestinationResult("d", errors.New("unreachable"), 0, false)
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("a failing destination just tried is owed a try at once")
	}
	theDestinationWasLastSentTo(t, svc, 25*time.Hour)
	if !svc.ABackupIsDue(time.Now()) {
		t.Fatal("a failing destination last tried 25 hours ago is not owed a try")
	}
}

// With the daily backup turned off, none is owed by age.
func TestWithTheDailyBackupTurnedOffNoneIsOwedByAge(t *testing.T) {
	svc, _ := aPersonsDeviceWithADestination(t)
	theDestinationWasLastSentTo(t, svc, 25*time.Hour)
	if !svc.ABackupIsDue(time.Now()) {
		t.Fatal("no backup is owed 25 hours after the last one")
	}
	if err := svc.ChangeConfig(func(cfg *Config) error { cfg.ScheduleDaily = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("a backup is owed by age with the daily backup turned off")
	}
}

// A paired machine its owner anchors becomes a destination when it is asked
// what is owed, and is owed an archive: with no destination recorded yet,
// asking is where it is found.
func TestAPairedMachineBecomesADestinationWhenItIsAskedWhatIsOwed(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	if err := svc.ChangeConfig(func(cfg *Config) error { cfg.Enabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("a backup is owed with nowhere to send it")
	}
	if err := svc.Store.SaveAdoptedAgent(store.AdoptedAgent{AID: "EAnchored", SignsAsAID: "EAnchored",
		URL: "https://anchored.example", Standing: "anchored"}); err != nil {
		t.Fatal(err)
	}
	if !svc.ABackupIsDue(time.Now()) {
		t.Fatal("a paired machine was not found when it was asked what is owed")
	}
	cfg, _ := svc.LoadConfig()
	if len(cfg.Destinations) != 1 || cfg.Destinations[0].Type != DestPairedAgent {
		t.Fatalf("the destinations are %+v", cfg.Destinations)
	}
}

// What a destination is owed, by its record alone.
func TestWhenADestinationIsOwedAnArchive(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	for name, c := range map[string]struct {
		d    Destination
		owed bool
	}{
		"never sent to":                      {Destination{Enabled: true}, true},
		"turned off":                         {Destination{}, false},
		"sent to two hours ago":              {Destination{Enabled: true, LastSuccessAt: at(2 * time.Hour)}, false},
		"sent to a day ago":                  {Destination{Enabled: true, LastSuccessAt: at(24 * time.Hour)}, true},
		"dated a day ahead":                  {Destination{Enabled: true, LastSuccessAt: at(-25 * time.Hour)}, true},
		"dated a minute ahead":               {Destination{Enabled: true, LastSuccessAt: at(-time.Minute)}, false},
		"a date that cannot be read":         {Destination{Enabled: true, LastSuccessAt: "yesterday"}, true},
		"failing, tried ten minutes ago":     {Destination{Enabled: true, LastError: "unreachable", LastTriedAt: at(10 * time.Minute), FailedInARow: 1}, false},
		"failing, tried an hour ago":         {Destination{Enabled: true, LastError: "unreachable", LastTriedAt: at(time.Hour), FailedInARow: 1}, true},
		"failed three times, two hours ago":  {Destination{Enabled: true, LastError: "unreachable", LastTriedAt: at(2 * time.Hour), FailedInARow: 3}, false},
		"failed three times, four hours ago": {Destination{Enabled: true, LastError: "unreachable", LastTriedAt: at(4 * time.Hour), FailedInARow: 3}, true},
		"failed for weeks, tried 23 hours ago": {Destination{Enabled: true, LastError: "unreachable",
			LastTriedAt: at(23 * time.Hour), FailedInARow: 400}, false},
		"failed for weeks, tried a day ago": {Destination{Enabled: true, LastError: "unreachable",
			LastTriedAt: at(24 * time.Hour), FailedInARow: 400}, true},
		"never worked, tried a minute ago": {Destination{Enabled: true, LastError: "refused", LastTriedAt: at(time.Minute), FailedInARow: 1}, false},
		"failing with no try recorded":     {Destination{Enabled: true, LastError: "refused", LastSuccessAt: at(time.Minute)}, true},
	} {
		if got := c.d.isOwedAnArchive(now); got != c.owed {
			t.Errorf("%s: owed %v, want %v", name, got, c.owed)
		}
	}
}

// A destination that fails is tried again by the time of its last try, and
// one that then works is in good standing again.
func TestAFailingDestinationWaitsLongerBetweenTries(t *testing.T) {
	svc, _ := aPersonsDeviceWithADestination(t)
	for i := 1; i <= 3; i++ {
		svc.noteDestinationResult("d", errors.New("unreachable"), 0, false)
	}
	cfg, _ := svc.LoadConfig()
	d := cfg.Destinations[0]
	if d.FailedInARow != 3 || d.LastTriedAt == "" {
		t.Fatalf("three failures are recorded as %d, last tried %q", d.FailedInARow, d.LastTriedAt)
	}
	if svc.ABackupIsDue(time.Now().Add(3 * time.Hour)) {
		t.Fatal("a destination that failed three times is tried again within four hours")
	}
	if !svc.ABackupIsDue(time.Now().Add(4*time.Hour + time.Minute)) {
		t.Fatal("a destination that failed three times is not tried again after four hours")
	}
	svc.noteDestinationResult("d", nil, 10, true)
	cfg, _ = svc.LoadConfig()
	if d := cfg.Destinations[0]; d.FailedInARow != 0 || d.LastError != "" {
		t.Fatalf("a destination that worked is still recorded as failing: %+v", d)
	}
}
