package backup

import (
	"encoding/base64"
	"fmt"
	"log"
	"sync"
	"time"
)

// Scheduler handles debounced event-triggered and daily backups.
//
// The daily backup is owed by the age of what the destinations hold
// (a_backup_is_due_by_the_age_of_the_last_one.go), asked at a start and at
// an interval after it, so a machine that restarts more often than daily
// is still sent one by the clock.
type Scheduler struct {
	svc              *Service
	mu               sync.Mutex
	debounce         *time.Timer
	debounceInterval time.Duration
	lastExport       time.Time
	// dueIsAskedEvery is how often it is asked whether a backup is due;
	// zero is ADestinationIsAskedAboutEvery.
	dueIsAskedEvery time.Duration
	dailyTicker     *time.Ticker
	dailyStop       chan struct{} // ends the daily loop; Suspend closes it
	stopCh          chan struct{}
	mnemonicFunc    func() (string, error)
	seedFunc        func() ([]byte, error) // injected — never persisted
	afterRunHook    func(reason string)    // tests only
	// stopped refuses any backup after Stop, and working is every timer loop
	// and backup under way, so Wait can return once nothing is writing.
	stopped bool
	working sync.WaitGroup
}

func NewScheduler(svc *Service) *Scheduler {
	return &Scheduler{
		svc:              svc,
		stopCh:           make(chan struct{}),
		debounceInterval: 5 * time.Minute,
	}
}

// SetDebounceInterval overrides the default 5-minute debounce (tests only).
func (sch *Scheduler) SetDebounceInterval(d time.Duration) {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	sch.debounceInterval = d
}

// SetSeedProvider supplies the root seed at export time.
//
// THE SEED, NOT THE WORDS. An agent holds its seed already — wrapped on its own
// disk — and can read it whenever it needs to. It does not hold the words and
// should never ask for them: a backup that waits for somebody to type a phrase
// is a backup that only happens when somebody is watching, which is the
// opposite of what a backup is for.
//
// Nothing set a provider of either kind, so every scheduled backup skipped and
// said so in a log nobody reads. That is why this exists.
func (sch *Scheduler) SetSeedProvider(fn func() ([]byte, error)) {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	sch.seedFunc = fn
}

// CanRun reports whether a backup could actually be taken right now.
//
// So a caller can say "scheduled" honestly, or say why not. Reporting success
// for something that will silently skip five minutes later is how this went
// unnoticed for as long as it did.
func (sch *Scheduler) CanRun() error {
	if sch.svc.ownedWithNoSealKey() {
		return ErrOwnerGaveNoSealKey
	}
	cfg, err := sch.svc.ConfigStore.LoadConfig()
	owned := err == nil && len(cfg.SealToPublicKeysB64) > 0
	// No backup is written that nothing but this device could open: said
	// here, when one is asked for, and not found out when the run is skipped.
	if err == nil && !owned && !sch.svc.BeingFounded() && sch.svc.nothingElseCouldOpenWhatItWrites(cfg) {
		return ErrNothingElseCouldOpenIt
	}
	// Nor one that this Identity Agent cannot sign as its identity. Asked
	// after the refusals above, as an export asks it, so each of those is
	// the answer where both apply.
	if !sch.svc.BeingFounded() && sch.svc.cannotSignAsTheIdentity() {
		return sch.svc.canSignAsTheIdentity()
	}
	// An owned machine seals to its owners and needs no seed provider.
	if owned {
		return nil
	}
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.seedFunc == nil && sch.mnemonicFunc == nil {
		return fmt.Errorf("this agent has no way to reach its own root seed, so it cannot " +
			"take a backup")
	}
	return nil
}

// SetMnemonicProvider supplies the seed at export time (transient, never stored).
func (sch *Scheduler) SetMnemonicProvider(fn func() (string, error)) {
	sch.mnemonicFunc = fn
}

// TriggerEvent schedules a debounced backup (5 min after last event).
func (sch *Scheduler) TriggerEvent(reason string) {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.debounce != nil {
		sch.debounce.Stop()
	}
	interval := sch.debounceInterval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	sch.debounce = time.AfterFunc(interval, func() {
		if !sch.begin() {
			return
		}
		defer sch.working.Done()
		sch.runBackup(reason)
	})
}

// StartDaily begins the daily backup: it asks now, and then at an interval,
// whether a destination is owed one, and runs it when one is. After Suspend
// it begins it again.
func (sch *Scheduler) StartDaily() {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.dailyTicker != nil || sch.stopped {
		return
	}
	every := sch.dueIsAskedEvery
	if every <= 0 {
		every = ADestinationIsAskedAboutEvery
	}
	ticker := time.NewTicker(every)
	daily := make(chan struct{})
	sch.dailyTicker = ticker
	sch.dailyStop = daily
	sch.working.Add(1)
	go func() {
		defer sch.working.Done()
		ended := func() bool {
			select {
			case <-daily:
				return true
			case <-sch.stopCh:
				return true
			default:
				return false
			}
		}
		runIfDue := func() {
			if ended() || !sch.svc.ABackupIsDue(time.Now()) {
				return
			}
			if sch.begin() {
				sch.runBackup(ReasonDailyTimer)
				sch.working.Done()
			}
		}
		// At a start, by what the destinations hold and not by how long this
		// process has run.
		runIfDue()
		for {
			select {
			case <-ticker.C:
				runIfDue()
			case <-daily:
				return
			case <-sch.stopCh:
				return
			}
		}
	}()
}

// SetDueIsAskedEvery overrides how often it is asked whether a backup is due
// (tests only). It takes effect at the next StartDaily.
func (sch *Scheduler) SetDueIsAskedEvery(d time.Duration) {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	sch.dueIsAskedEvery = d
}

// Suspend ends the daily timer and any debounced backup waiting, without
// refusing later ones: StartDaily and TriggerEvent work again. A backup already
// running is not interrupted and is counted by Wait; the caller stops what
// feeds it its seed.
func (sch *Scheduler) Suspend() {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.dailyTicker != nil {
		sch.dailyTicker.Stop()
		sch.dailyTicker = nil
	}
	if sch.dailyStop != nil {
		close(sch.dailyStop)
		sch.dailyStop = nil
	}
	if sch.debounce != nil {
		sch.debounce.Stop()
		sch.debounce = nil
	}
}

func (sch *Scheduler) Stop() {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	sch.stopped = true
	if sch.dailyTicker != nil {
		sch.dailyTicker.Stop()
	}
	if sch.debounce != nil {
		sch.debounce.Stop()
	}
	select {
	case <-sch.stopCh:
	default:
		close(sch.stopCh)
	}
}

// begin counts a timed backup as under way, unless the scheduler has stopped.
func (sch *Scheduler) begin() bool {
	sch.mu.Lock()
	defer sch.mu.Unlock()
	if sch.stopped {
		return false
	}
	sch.working.Add(1)
	return true
}

// Wait returns once the daily loop has ended and no backup is being written.
// A backup writes its archive into the data directory, so a caller about to
// close or remove that directory stops the scheduler and then waits.
func (sch *Scheduler) Wait() {
	sch.working.Wait()
}

// SetAfterRunHook observes debounced scheduler invocations (tests only).
func (sch *Scheduler) SetAfterRunHook(fn func(reason string)) {
	sch.afterRunHook = fn
}

func (sch *Scheduler) runBackup(reason string) {
	if sch.afterRunHook != nil {
		sch.afterRunHook(reason)
	}
	cfg, err := sch.svc.ConfigStore.LoadConfig()
	if err != nil || !cfg.Enabled {
		return
	}
	// The seed first, because an agent has one and never has the words.
	//
	// Not on an owned machine: what it sends to a destination is sealed to its
	// owners only, so its seed is not handed over as a way in.
	var mnemonic, seedB64 string
	switch {
	case len(cfg.SealToPublicKeysB64) > 0:
		// Sealed to the owners alone in exportWithReason.
	case sch.seedFunc != nil:
		seed, serr := sch.seedFunc()
		if serr != nil || len(seed) == 0 {
			log.Printf("[backup] FAILED %s: this agent could not read its own root seed (%v). "+
				"No backup was taken", reason, serr)
			return
		}
		seedB64 = base64.StdEncoding.EncodeToString(seed)
	case sch.mnemonicFunc != nil:
		m, merr := sch.mnemonicFunc()
		if merr != nil || m == "" {
			log.Printf("[backup] FAILED %s: the words were asked for and not available (%v). "+
				"No backup was taken", reason, merr)
			return
		}
		mnemonic = m
	default:
		log.Printf("[backup] FAILED %s: this agent has no way to reach its own root seed, so "+
			"it cannot back up at all. Nothing is being kept", reason)
		return
	}

	// A run a person pressed for is theirs; every other is nobody's
	// (a_backup_that_did_not_finish_waits.go).
	asked := NobodyAsked
	if reason == string(EventManual) {
		asked = APersonAsked
	}
	_, err = sch.svc.exportAskedBy(mnemonic, seedB64, "", "", cfg.DefaultTiers, reason, asked)
	if err != nil {
		log.Printf("[backup] %s export failed: %v", reason, err)
		return
	}
	sch.mu.Lock()
	sch.lastExport = time.Now()
	sch.mu.Unlock()
	log.Printf("[backup] completed %s", reason)
}
