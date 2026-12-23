package backup

import (
	"log"
	"time"
)

// A BACKUP IS DUE BY THE AGE OF THE LAST ONE.
//
// A backup to the destinations is owed by what is recorded on the disk, as
// the copy kept on the device is judged by its own age (ACopyIsKeptFor), and
// not by how long the process has run, so a machine that restarts more often
// than once a day is still sent one daily:
//
//  1. A destination that is turned on is owed an archive when it has never
//     been sent one, or when its last success is ADestinationIsSentToEvery
//     old. One dated that far ahead was written under a clock since put
//     back, and is old too, as the copy on the device is judged. With the
//     daily backup turned off (Config.ScheduleDaily) none is owed by age.
//  2. A destination that is failing is not judged by its last success, which
//     may be long ago or never: it is tried again by the time of its last
//     try, after an hour, then two, doubling up to a day. An unreachable
//     destination is then tried a few times a day and not at every asking.
//     readyToRetryFull is no use for this: it answers yes every time for a
//     destination that has never worked.
//  3. It is asked at a start and every ADestinationIsAskedAboutEvery after
//     (Scheduler.StartDaily). A backup owed is sent to every destination that
//     is turned on, as any run is.
//  4. Where the owners are not the ones the destinations' archives are
//     sealed to, every destination that is not failing is owed one now: an
//     owner brought in since cannot open what is there. What was sent
//     before can still be opened by the owners it was sealed to.
//
// A backup that is owed and does not finish is owed again at the next
// start. When it is begun again is a_backup_that_did_not_finish_waits.go.

const (
	// ADestinationIsSentToEvery is how old what a destination holds may be
	// before it is sent an archive though nothing asked.
	ADestinationIsSentToEvery = 24 * time.Hour
	// ADestinationIsAskedAboutEvery is how often it is asked whether a
	// destination is owed one.
	ADestinationIsAskedAboutEvery = time.Hour
	// The wait before a failing destination is tried again: the first, and
	// the longest.
	firstWaitForAFailingDestination   = time.Hour
	longestWaitForAFailingDestination = 24 * time.Hour
)

// ReasonDailyTimer is a backup run because a destination was owed one by age.
const ReasonDailyTimer = "daily_timer"

// isOwedAnArchive is whether this destination is owed an archive now by the
// rules above. One that is turned off is owed nothing.
func (d Destination) isOwedAnArchive(now time.Time) bool {
	if !d.Enabled {
		return false
	}
	if d.LastError != "" {
		tried, err := time.Parse(time.RFC3339, d.LastTriedAt)
		if err != nil {
			// Failing, and no try recorded: it failed before tries were.
			return true
		}
		return now.Sub(tried).Abs() >= waitForAFailingDestination(d.FailedInARow)
	}
	sent, err := time.Parse(time.RFC3339, d.LastSuccessAt)
	if err != nil {
		return true
	}
	return now.Sub(sent).Abs() >= ADestinationIsSentToEvery
}

func waitForAFailingDestination(failedInARow int) time.Duration {
	wait := firstWaitForAFailingDestination
	for i := 1; i < failedInARow && wait < longestWaitForAFailingDestination; i++ {
		wait *= 2
	}
	if wait > longestWaitForAFailingDestination {
		wait = longestWaitForAFailingDestination
	}
	return wait
}

// ABackupIsDue is whether backups are turned on and a destination is owed an
// archive at now.
func (s *Service) ABackupIsDue(now time.Time) bool {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil || !cfg.Enabled || !cfg.ScheduleDaily {
		return false
	}
	// A paired machine becomes a destination here, before it is asked what
	// is owed: with no destination recorded nothing would ever be owed, and
	// a run is where it was added.
	if n, aerr := s.AdoptPairedMachinesAsDestinations(); aerr != nil {
		log.Printf("[backup] could not check for paired machines to back up to: %v", aerr)
	} else if n > 0 {
		log.Printf("[backup] added %d paired machine(s) as backup destinations", n)
		if cfg, err = s.ConfigStore.LoadConfig(); err != nil {
			return false
		}
	}
	sealedToOthers := s.theChainIsSealedToOtherOwnersThan(cfg)
	for _, d := range cfg.Destinations {
		if d.isOwedAnArchive(now) {
			return true
		}
		// Rule 4. Not a destination that is failing, which has its own wait.
		if sealedToOthers && d.Enabled && d.LastError == "" {
			return true
		}
	}
	return false
}

// theChainIsSealedToOtherOwnersThan is whether what the destinations were
// last sent is sealed to a set of owners that is not the present one: the
// owners changed while it was made, or since.
func (s *Service) theChainIsSealedToOtherOwnersThan(cfg Config) bool {
	sealsTo := cfg.WhoItSealsTo()
	if sealsTo == "" {
		return false
	}
	ds, err := s.ConfigStore.LoadDeltaState()
	if err != nil || ds.LastFullAt == "" {
		// Nothing sent yet: rule 1 has it.
		return false
	}
	return ds.SealedTo != sealsTo
}
