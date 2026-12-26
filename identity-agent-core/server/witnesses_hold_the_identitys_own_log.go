package server

import (
	"context"
	"fmt"
	"identity-agent-core/drivers"
	"identity-agent-core/internal/backoff"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
	"identity-agent-core/witness"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// The identity's witnesses are kept up to date with its key log.
//
// Every Identity Agent does this, whether or not it anchors a record: after it
// appends to its log, and on every tick, so no witness is left with a gap it
// would have to hold the next event back for. An Identity Agent that anchors
// its record through a record identity asks for that identity's log to be
// sent in the same pass.

// witnessState is the one witnessing worker.
type witnessState struct {
	// One witnessing worker at a time: a request while it runs is coalesced
	// into one more pass, which reads the key logs as they are then, so the
	// newest anchoring is always sent and never overtaken by an older one.
	// witnessKick is nil while no worker runs: before the identity is open,
	// and after a lock has ended it (the_lock_work.go).
	witnessKick chan struct{}
	witnessMu   sync.Mutex
	// sendMu is held while a key log is read and sent to its witnesses, and by
	// whatever must know no send is in flight: discarding unsigned events asks
	// the witnesses what they hold and sets the events aside under it, so a
	// send that read them cannot reach a witness between the answer and the
	// discard.
	sendMu sync.Mutex
	// witnessJobs is what each pass brings up to date, one job per identity
	// asked for: the identity kept here, and any root it was moved on from.
	witnessJobs map[string]witnessJob
	// movedOnTries is how often, and until when not again, the witnesses of a
	// root this core rotated away from have been tried and not held its log.
	movedOnTries map[string]movedOnTry
	// movedOnEnded are the roots whose witnessing finished in this run, marked
	// under witnessMu before the job goes, so a pass that read the root map
	// before it finished cannot add the job back.
	movedOnEnded map[string]bool
	// afterMovedOnRead is called by a test between a pass reading the root map
	// and acting on it.
	afterMovedOnRead func()
	// ownerLogTries is, by owner identity, the passes that found its log not
	// yet held whole by its witnesses, and what the last one found.
	ownerLogTries map[string]ownerLogTry
	// ownerLogHooks are what a test is called with at points of an owner
	// log's pass. Held atomically, since a test sets them while the worker
	// may be reading them.
	ownerLogHooks atomic.Pointer[ownerLogHooks]
	// judgedOtherwise is, by key log and witness, the finding of a witness
	// holding another event last judged (judgeWhatWitnessesHoldOtherwise).
	judgedOtherwise map[string]judgedOtherwise
	// recoveryFollowedAt is when a pass last tried to take up the witnessed
	// log of an identity rotated elsewhere, and recoveryNotFollowed what
	// came of it, "" where it was taken up (followARecoveryThatStands).
	recoveryFollowedAt  time.Time
	recoveryNotFollowed string
	// takingUp makes taking up a recovered log one pass at a time.
	takingUp sync.Mutex
	// recoveringHere counts the recoveries of the identity under way on this
	// device (recoversTheIdentityHere).
	recoveringHere atomic.Int32
}

// ownerLogHooks are points of an owner log's pass a test is called at. Each
// is optional.
type ownerLogHooks struct {
	// sending is called as a pass sends an owner identity's log, and not for
	// a pass that returns before it sends anything.
	sending func(owner string)
	// beforeEnds is called just before a pass decides that an owner
	// identity's job ends.
	beforeEnds func(owner string)
	// beforeLock is called just before a pass takes the writer's lock to
	// judge and record a duplicity.
	beforeLock func(owner string)
	// beforeMark is called just before a duplicity is recorded.
	beforeMark func(owner string)
}

// ownerLogHook is the test's hook a pass is at, or a no-op.
func (s *CoreServer) ownerLogHook(pick func(*ownerLogHooks) func(string)) func(string) {
	if h := s.witnessing.ownerLogHooks.Load(); h != nil {
		if f := pick(h); f != nil {
			return f
		}
	}
	return func(string) {}
}

// ownerLogTry is what passes have found of one owner identity's log: how many
// in a row found it not held whole, the log's length when they did, when it
// is tried again, and why it was not held.
type ownerLogTry struct {
	attempts  int
	sent      int
	notBefore time.Time
	reason    string
}

type movedOnTry struct {
	attempts  int
	notBefore time.Time
}

// A witness of a root that was moved on from may be gone for good, and it is
// not contacted for ever: each pass that finds the log not held waits longer
// than the one before, up to movedOnLongestBackoff, and after
// movedOnGiveUpAfter such passes this core stops and records that it did.
var (
	movedOnBackoff        = settingOf(30 * time.Second)
	movedOnLongestBackoff = settingOf(time.Hour)
	movedOnGiveUpAfter    = settingOf(12)
)

// witnessNow is the time the backoff is judged by.
func witnessNow() time.Time { return witnessClock.get()() }

// witnessClock is the clock witnessNow reads: a setting, so a test can move it
// while a witnessing pass a server runs in the background still reads it.
var witnessClock = settingOf(time.Now)

type witnessJob struct {
	owner, record string
	witnesses     []string
	toad          int
	// ownerLog marks the log of an owner identity this device minted
	// (witnessOwnerLog): not the identity kept here, and kept on all the same.
	ownerLog bool
}

// witnessRecord brings the record identity's witnesses up to date: first with
// this identity's own key log, so they hold its approval of the record
// identity, in order, then with the record identity's. A witness that holds
// the approval witnesses the record identity from its inception. Nothing to
// do where it names none.
func (s *CoreServer) witnessRecord(ownerAID, recordAID string, witnesses []string, toad int) {
	s.addWitnessJob(ownerAID, recordAID, witnesses, toad, false)
}

// addWitnessJob is witnessRecord; it adds nothing for a root moved on from whose
// next try is not due yet, nor, with movedOn, for one whose witnessing has ended.
// Both are judged under the lock the job is added under and a try is counted
// under. The wait is judged whether or not the caller says movedOn: one that
// read the identity just before the move asks for the old root as the identity
// kept here. Only a root moved on from has tries.
func (s *CoreServer) addWitnessJob(ownerAID, recordAID string, witnesses []string, toad int, movedOn bool) {
	if len(witnesses) == 0 || s.WitnessService == nil {
		return
	}
	s.witnessing.witnessMu.Lock()
	if (movedOn && s.witnessing.movedOnEnded[ownerAID]) || witnessNow().Before(s.witnessing.movedOnTries[ownerAID].notBefore) {
		s.witnessing.witnessMu.Unlock()
		return
	}
	job := witnessJob{owner: ownerAID, record: recordAID, witnesses: witnesses, toad: toad}
	// A request for the identity's own log alone does not drop a record
	// identity a pass is already due to send.
	if job.record == "" {
		job.record = s.witnessing.witnessJobs[ownerAID].record
	}
	if s.witnessing.witnessJobs == nil {
		s.witnessing.witnessJobs = map[string]witnessJob{}
	}
	s.witnessing.witnessJobs[ownerAID] = job
	s.witnessing.witnessMu.Unlock()
	s.kickWitnessing()
}

// witnessOwnerLog has passes bring the witnesses an owner identity's log
// names up to date with it, until every one of them holds it whole
// (passOwnerLog, ADR-087 decision 12). Asked again for a log already waiting,
// it adds nothing. Nothing to do where the log names none, or where there is
// no witness service to send with.
func (s *CoreServer) witnessOwnerLog(owner string, witnesses []string, toad int) {
	if len(witnesses) == 0 || s.WitnessService == nil {
		return
	}
	s.witnessing.witnessMu.Lock()
	if s.witnessing.witnessJobs == nil {
		s.witnessing.witnessJobs = map[string]witnessJob{}
	}
	s.witnessing.witnessJobs[owner] = witnessJob{owner: owner, witnesses: witnesses, toad: toad, ownerLog: true}
	s.witnessing.witnessMu.Unlock()
	s.kickWitnessing()
}

// passOwnerLog is one pass of an owner identity's job: its kept log is sent
// to the witnesses it names, and the job ends only when every one of them
// says, in a fresh signed tip, that it holds the log through its last event,
// that event's digest included. A sequence number alone is not enough: a
// witness that took another copy's event at the last place holds a log of
// the same length, and the device's own event would never reach it. Where a
// witness holds the log otherwise, ownerLogHeldOtherwise records the
// duplicity it can prove, and the job stays.
//
// A job not ended is tried again, with a growing gap (ownerLogWait), never
// given up, and asked for again at every start. A log kept longer since the
// last try is tried at once. Why it is not held is logged when it changes.
//
// The job of a log recorded as duplicitous ends: nothing more is sent as that
// identity (ADR-087 decision 10), and its witnesses already hold another
// event where this device's would go.
func (s *CoreServer) passOwnerLog(ctx context.Context, job witnessJob) {
	if s.ownerLogIsDuplicitous(job.owner) {
		s.dropOwnerLogJob(job.owner)
		return
	}
	// So does the job of a log a recovery rotation stands over: this device
	// does not extend it, and what it kept from that place on is not sent.
	if _, stands := s.aRecoveryStandsOver(job.owner); stands {
		s.dropOwnerLogJob(job.owner)
		return
	}
	if s.ownerLogWaits(job.owner) {
		return
	}
	s.ownerLogHook(func(h *ownerLogHooks) func(string) { return h.sending })(job.owner)
	events, held := s.sendLogToWitnesses(ctx, job.owner, job.witnesses, job.toad)
	reason := "not every witness it names has taken it"
	// A witness that refused the log's event as a place taken holds the log
	// otherwise: that is judged here too, not left as a log still to send.
	if held || len(s.WitnessService.HeldOtherwiseBy(job.owner)) > 0 {
		reason = s.ownerLogHeldWhole(ctx, job.owner, job.witnesses, events)
	}
	if reason == "" {
		// Where an event was kept after this pass read the log, the job stays
		// and the next pass, which keeping it asked for, sends it.
		s.endOwnerLogJob(job.owner, len(events))
		return
	}
	s.ownerLogNotYet(job.owner, len(events), reason)
}

// ownerLogHeldWhole is "" when every witness of an owner identity's log signs
// a fresh tip that is the last event sent, and otherwise why not.
func (s *CoreServer) ownerLogHeldWhole(ctx context.Context, owner string, witnesses []string, events []witness.SignedEvent) string {
	if len(events) == 0 {
		return "no key log is kept for it"
	}
	kept := make([]string, len(events))
	for i, ev := range events {
		kept[i], _ = drivers.EventIDOfRawB64(ev.RawBytesB64)
	}
	tips, silent := s.WitnessService.KelHeldByEach(ctx, owner, witnesses)
	if at, why := placeHeldOtherwise(kept, tips); at >= 0 {
		// Judged and recorded under the writer's lock, so a duplicity found
		// here is never recorded between the writer's checks and its
		// signature. The reservation and the signer refuse a duplicitous
		// owner identity as well (ReserveOwnerLogPlace, signReservedOwnerLogEvent).
		s.ownerLogHook(func(h *ownerLogHooks) func(string) { return h.beforeLock })(owner)
		lock, _ := s.ownerLog.writers.LoadOrStore(owner, &sync.Mutex{})
		lock.(*sync.Mutex).Lock()
		defer lock.(*sync.Mutex).Unlock()
		return s.ownerLogHeldOtherwise(owner, witnesses, at, why).Error()
	}
	if len(silent) > 0 {
		return fmt.Sprintf("witness %s did not say what it holds", silent[0])
	}
	for _, key := range witnesses {
		if tip := tips[key]; tip.SN != len(kept)-1 || tip.SAID != kept[len(kept)-1] {
			return fmt.Sprintf("witness %s holds it to sequence number %d of %d", key, tip.SN, len(kept)-1)
		}
	}
	return ""
}

// endOwnerLogJob ends an owner identity's job where the log is still the
// length the pass sent, judged under the lock the job is set under: an event
// kept after the pass read the log has its job set (witnessOwnerLog) after it
// is kept, so either it is counted here or its job is set after this.
func (s *CoreServer) endOwnerLogJob(owner string, sent int) {
	s.ownerLogHook(func(h *ownerLogHooks) func(string) { return h.beforeEnds })(owner)
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	events, err := s.DataStore.GetEvents(owner)
	if err != nil || len(events) != sent {
		return
	}
	if s.witnessing.witnessJobs[owner].ownerLog {
		delete(s.witnessing.witnessJobs, owner)
	}
	if was := s.witnessing.ownerLogTries[owner]; was.reason != "" {
		log.Printf("[owner-log] the witnesses of %s hold its key log", owner)
	}
	delete(s.witnessing.ownerLogTries, owner)
}

// ownerLogWaits says whether an owner identity's log is not to be tried yet:
// a pass found it not held, the gap since has not passed, and nothing has
// been kept since.
func (s *CoreServer) ownerLogWaits(owner string) bool {
	events, err := s.DataStore.GetEvents(owner)
	if err != nil {
		return false
	}
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	try, ok := s.witnessing.ownerLogTries[owner]
	return ok && try.sent == len(events) && witnessNow().Before(try.notBefore)
}

// ownerLogNotYet records a pass that found owner's log, sent long, not held
// whole, for the reason given, and logs the reason when it is a new one.
func (s *CoreServer) ownerLogNotYet(owner string, sent int, reason string) {
	s.witnessing.witnessMu.Lock()
	if s.witnessing.ownerLogTries == nil {
		s.witnessing.ownerLogTries = map[string]ownerLogTry{}
	}
	try := s.witnessing.ownerLogTries[owner]
	if try.sent != sent {
		try.attempts = 0
	}
	try.attempts++
	try.sent = sent
	try.notBefore = witnessNow().Add(ownerLogWait(try.attempts))
	changed := try.reason != reason
	try.reason = reason
	s.witnessing.ownerLogTries[owner] = try
	s.witnessing.witnessMu.Unlock()
	if changed {
		log.Printf("[owner-log] the witnesses of %s do not yet hold its key log whole (%s); "+
			"it is sent again from time to time, and at every start, until they do", owner, reason)
	}
}

// ownerLogWait is how long an owner identity's log waits after the given
// number of passes in a row found it not held: the pace a moved-on root is
// tried at, without the giving up, since an owner log is kept on until held.
func ownerLogWait(attempts int) time.Duration { return movedOnWait(attempts) }

// ownerLogsDue says whether an owner identity's log waiting for its witnesses
// is due a try now: its gap has passed, or more has been kept since its last.
func (s *CoreServer) ownerLogsDue() bool {
	for _, owner := range s.ownerLogJobs() {
		if !s.ownerLogWaits(owner) {
			return true
		}
	}
	return false
}

// ownerLogJobs is the owner identities whose logs have a job.
func (s *CoreServer) ownerLogJobs() []string {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	var out []string
	for owner, job := range s.witnessing.witnessJobs {
		if job.ownerLog {
			out = append(out, owner)
		}
	}
	return out
}

// ownerLogIsDuplicitous says whether owner is recorded as duplicitous.
func (s *CoreServer) ownerLogIsDuplicitous(owner string) bool {
	id, minted, err := s.DataStore.MachineOwnerIdentity(owner)
	return err == nil && minted && id.DuplicitousAt != nil
}

// dropOwnerLogJob ends owner's job without its log being held.
func (s *CoreServer) dropOwnerLogJob(owner string) {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	if s.witnessing.witnessJobs[owner].ownerLog {
		delete(s.witnessing.witnessJobs, owner)
	}
	delete(s.witnessing.ownerLogTries, owner)
}

// kickWitnessing asks the witnessing worker for one more pass, starting it
// the first time.
func (s *CoreServer) kickWitnessing() {
	w := &s.witnessing
	w.witnessMu.Lock()
	if w.witnessKick == nil {
		kick := make(chan struct{}, 1)
		started := s.runSeedWork(func(ctx context.Context, stop <-chan struct{}) {
			s.keepWitnessing(ctx, stop, kick)
			w.witnessMu.Lock()
			if w.witnessKick == kick {
				w.witnessKick = nil
			}
			w.witnessMu.Unlock()
		})
		if started {
			w.witnessKick = kick
		}
	}
	kick := w.witnessKick
	w.witnessMu.Unlock()
	if kick == nil {
		// The identity is locked. The job stays in witnessJobs, and the worker
		// that starts on unlock takes it.
		return
	}
	select {
	case kick <- struct{}{}:
	default: // a pass is already due, and will read the newest
	}
}

// keepWitnessing runs one witnessing pass per request, one at a time.
func (s *CoreServer) keepWitnessing(running context.Context, stop <-chan struct{}, kick <-chan struct{}) {
	for {
		// stop is nil when the worker was started after the anchoring loop
		// stopped, and a nil channel never closes, so it also ends with the
		// server's background work.
		select {
		case <-stop:
			return
		case <-running.Done():
			return
		case <-kick:
		}
		if s.itIsNotTheIdentityYet() {
			continue // the jobs wait; a tick after the restore goes live, or is put back, kicks them
		}
		s.witnessing.witnessMu.Lock()
		jobs := make([]witnessJob, 0, len(s.witnessing.witnessJobs))
		for _, job := range s.witnessing.witnessJobs {
			jobs = append(jobs, job)
		}
		s.witnessing.witnessMu.Unlock()
		movedOn := s.rootsMovedOnToWitness()
		ctx, cancel := context.WithTimeout(running, time.Minute)
		done := map[string]bool{}
		for _, job := range jobs {
			if job.ownerLog {
				s.passOwnerLog(ctx, job)
				done[job.owner] = true
				continue
			}
			events, held := s.sendLogToWitnesses(ctx, job.owner, job.witnesses, job.toad)
			done[job.owner] = true
			if job.record != "" {
				s.sendLogToWitnesses(ctx, job.record, job.witnesses, job.toad)
				done[job.record] = true
			}
			if entry, ok := movedOn[job.owner]; ok {
				// An old root's rotation is held once the witnesses its
				// threshold asks for hold it; one of three gone for good is
				// not a reason to go on trying, or to give up.
				held = held || s.WitnessService.HoldsThreshold(job.owner, events, job.witnesses, job.toad)
				// A try counts as not held only once no send to these
				// witnesses is in flight and their own tips say so; while
				// one is, nothing is concluded and the job stays.
				settled := true
				if !held {
					held, settled = s.WitnessService.HeldThrough(ctx, job.owner, events, job.witnesses, job.toad)
				}
				if settled {
					s.endOrDelayMovedOn(entry, held)
				}
			}
		}
		// The key log is where each witness needs it to be before it will take
		// a registry event that log seals, for every identity that issues,
		// pairwise ones included.
		s.witnessIssuersOfWaitingEvents(ctx, done)
		s.pushRegistryEvents(ctx)
		cancel()
		// In the same pass: a machine whose key the witnessed log no longer
		// lists stops signing as the organisation (ADR-087 Amendment 6,
		// rule 10).
		s.checkTheMachineIsListedIfDue()
		// A witness that refused an event of a log sent in this pass as a
		// place taken holds another there: what it holds is judged, and a
		// proven fork recorded, not left as a log still to send. It comes
		// last, after everything the pass sends and after the check above,
		// with a time of its own, so a slow witness delays none of them.
		s.judgeLogsSent(running, done)
		// A recovery rotation a witness showed of the identity kept here
		// (found just now, or in an earlier run) is followed: its witnessed
		// log is taken up once the witnesses hold it to their threshold.
		s.followARecoveryThatStands()
	}
}

// sendLogToWitnesses reads an identity's key log and brings its witnesses up to
// date with it, as one step under sendMu: what was read is what is sent, and
// nothing that must know no send is in flight can overlap it. It returns the
// log it sent and whether the witnesses hold it. A log a recovery rotation
// stands over is read and not sent (notSentWhileRotatedElsewhere).
//
// Then a witness a rotation of the log cut is sent the log through that
// rotation (witness.TellWitnessesCut), with the time left, so it does not go
// on serving the log as it stood before; whether it holds it does not count
// towards the answer.
func (s *CoreServer) sendLogToWitnesses(ctx context.Context, aid string, witnesses []string, toad int) ([]witness.SignedEvent, bool) {
	s.witnessing.sendMu.Lock()
	defer s.witnessing.sendMu.Unlock()
	events := s.signedEventsOf(aid)
	if s.notSentWhileRotatedElsewhere(aid) {
		// Somebody who holds the identity's next keys rotated it, and the
		// log kept here does not hold that rotation: what is kept from that
		// place on is not sent to anybody.
		return events, false
	}
	held := s.WitnessService.BringUpToDate(ctx, aid, events, witnesses, toad)
	s.WitnessService.TellWitnessesCut(ctx, aid, events, witnesses, toad)
	return events, held
}

// signedEventsOf is an identity's key log as published and signed.
func (s *CoreServer) signedEventsOf(aid string) []witness.SignedEvent {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil
	}
	out := make([]witness.SignedEvent, 0, len(events))
	for _, ev := range events {
		out = append(out, witness.SignedEvent{RawBytesB64: ev.RawBytesB64,
			CesrSignature: ev.CesrSignature, Signatures: ev.ControllerSignatures()})
	}
	return out
}

// keyLogOf is the key log kept here for aid: the bytes each of its events was
// published as, in order. The witnesses an identity designates, and the
// threshold it asks of them, are read from it by one rule
// (drivers.WitnessingOf), so an identity founded when the registry listed more
// witnesses keeps reaching, and counting receipts from, every one it designates.
//
// A log that cannot be read is an error, never a shorter log: an event that
// will not decode could be the rotation that cut a witness, so reading past it
// would leave that witness in force. An identifier with no events is an error
// too, not an empty log: nothing was read.
func (s *CoreServer) keyLogOf(aid string) ([][]byte, error) {
	if s.DataStore == nil {
		return nil, fmt.Errorf("there is no key log to read for %s", aid)
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, fmt.Errorf("the key log of %s cannot be read: %w", aid, err)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("the key log of %s holds no events", aid)
	}
	raw, err := rawEventsOf(events)
	if err != nil {
		return nil, fmt.Errorf("the key log of %s: %w", aid, err)
	}
	return raw, nil
}

// rawEventsOf is the bytes each stored event was published as, in order. An
// event with none that decode is an error, not a shorter log.
func rawEventsOf(events []store.EventRecord) ([][]byte, error) {
	raw := make([][]byte, 0, len(events))
	for i, e := range events {
		b, err := drivers.DecodeRawBytes(e.RawBytesB64)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("event %d has no readable bytes", i)
		}
		raw = append(raw, b)
	}
	return raw, nil
}

// witnessOwnLog brings the identity's witnesses up to date with its own key
// log: every Identity Agent, whether or not it anchors a record, after it
// appends to its log and on every tick, so no witness is left with a gap it
// would have to hold the next event back for.
func (s *CoreServer) witnessOwnLog() {
	if s.itIsNotTheIdentityYet() {
		return // the restore sends its own rotation; nothing else goes out as it
	}
	// An owner identity's log whose witnesses did not all take it is sent
	// again until they do: a tick starts a pass for it once its gap has
	// passed, and not before.
	if s.WitnessService != nil && s.ownerLogsDue() {
		s.kickWitnessing()
	}
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	if !ok || s.DataStore == nil {
		return
	}
	owner, err := s.DataStore.GetIdentity()
	if err != nil || owner == nil {
		return
	}
	s.dropJobsOfOtherIdentities(owner.AID)
	s.witnessLogOf(keeper, owner.AID, false)
	s.witnessRootsMovedOn(keeper)
	// A pairwise identity's registry events may be waiting for its own
	// witnesses, whether or not the owner names any.
	if s.WitnessService != nil {
		if p, err := s.DataStore.PendingTELPushes(1); err == nil && len(p) > 0 {
			s.kickWitnessing()
		}
	}
}

// dropJobsOfOtherIdentities removes the own-log job of an identity that is no
// longer the one kept here (a restore replaced it in this process), so it is
// not sent on every pass until restart. A root moved on from has its own job
// and stays while that is open, and so does an owner identity's log, which
// was never the identity kept here and ends when its witnesses hold it.
func (s *CoreServer) dropJobsOfOtherIdentities(kept string) {
	// The runs are read before the map: a run writes its map entry before it
	// forgets itself, so a root that is in neither list here had its entry
	// written and is in the map read next, never in neither.
	running := s.rootsInAnUnfinishedRun()
	open := s.rootsMovedOnToWitness()
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	for aid, job := range s.witnessing.witnessJobs {
		_, moved := open[aid]
		if aid != kept && !moved && !running[aid] && !job.ownerLog {
			delete(s.witnessing.witnessJobs, aid)
		}
	}
}

// rootsInAnUnfinishedRun are the old roots of the break-glass runs begun and
// not finished. The identity record moves to the new root partway through a
// run and the root map entry is written at its end, so for that while the old
// root is neither the identity kept here nor yet a root moved on from, and its
// job is not dropped.
func (s *CoreServer) rootsInAnUnfinishedRun() map[string]bool {
	out := map[string]bool{}
	runs, err := recovery.RunningRootAIDRotations(s.DataDir)
	if err != nil {
		return out
	}
	for _, run := range runs {
		out[run.OldRootAID] = true
	}
	return out
}

// beginWitnessing is what a start does: a root this core gave up on is tried
// again, because its rotation is what tells that root's witnesses the old key is
// retired, and the tries already counted are forgotten.
func (s *CoreServer) beginWitnessing() {
	s.witnessing.witnessMu.Lock()
	s.witnessing.movedOnTries = nil
	s.witnessing.movedOnEnded = nil
	s.witnessing.witnessMu.Unlock()
	if s.DataDir == "" {
		return
	}
	if err := recovery.ClearRootAIDWitnessingGaveUp(s.DataDir); err != nil {
		log.Printf("[witness] could not reopen the witnessing of the roots given up on: %v", err)
	}
}

// rootsMovedOnToWitness are the roots this core rotated away from by
// break-glass whose witnesses are still to be brought up to date, by old root.
// Only an entry the signed rotation wrote counts: break-glass was ungated, and
// wrote this file with no signature on the rotation, before 746602a8
// (2026-06-21), and an install from then would otherwise start sending
// witnesses the possibly unsigned logs of those old roots on every tick.
func (s *CoreServer) rootsMovedOnToWitness() map[string]recovery.RootAIDMapEntry {
	out := map[string]recovery.RootAIDMapEntry{}
	if s.DataDir == "" {
		return out
	}
	moved, err := recovery.LoadRootAIDMap(s.DataDir)
	if err != nil {
		return out
	}
	for _, entry := range moved.Entries {
		if entry.WitnessingIsOpen() {
			out[entry.OldRootAID] = entry
		}
	}
	return out
}

// witnessRootsMovedOn brings up to date the witnesses of every root this core
// rotated away from by break-glass, until they hold the rotation. The identity
// kept here is the new root by then, so the pass above does not reach the old
// one, whose last event is the rotation. A witness that already holds the log
// is not asked again, a root that names no witness has nothing to send, and
// one whose witnesses never hold the log is given up on (movedOnGiveUpAfter).
func (s *CoreServer) witnessRootsMovedOn(keeper drivers.KELKeeper) {
	open := s.rootsMovedOnToWitness()
	s.witnessing.witnessMu.Lock()
	hook := s.witnessing.afterMovedOnRead
	s.witnessing.witnessMu.Unlock()
	if hook != nil {
		hook()
	}
	for aid, entry := range open {
		witnesses, toad, err := keeper.WitnessConfig(aid)
		if err != nil {
			continue
		}
		if len(witnesses) == 0 {
			s.endMovedOn(entry, false)
			continue
		}
		s.addWitnessJob(aid, "", witnesses, toad, true)
	}
}

// movedOnWait is how long to wait after the given number of tries (1 first):
// movedOnBackoff, doubling to movedOnLongestBackoff.
func movedOnWait(attempts int) time.Duration {
	return backoff.Wait(movedOnBackoff.get(), movedOnLongestBackoff.get(), max(0, attempts-1))
}

// endOrDelayMovedOn is what a pass that tried a moved-on root's witnesses
// concludes: they hold the log and the job ends, or they do not and it is tried
// again later, or no more.
func (s *CoreServer) endOrDelayMovedOn(entry recovery.RootAIDMapEntry, held bool) {
	if held {
		s.endMovedOn(entry, false)
		return
	}
	s.witnessing.witnessMu.Lock()
	if s.witnessing.movedOnTries == nil {
		s.witnessing.movedOnTries = map[string]movedOnTry{}
	}
	try := s.witnessing.movedOnTries[entry.OldRootAID]
	try.attempts++
	gaveUp := try.attempts >= movedOnGiveUpAfter.get()
	wait := movedOnWait(try.attempts)
	try.notBefore = witnessNow().Add(wait)
	// The job leaves the list now and is added again only after notBefore, so
	// passes that other work asks for do not count as tries.
	delete(s.witnessing.witnessJobs, entry.OldRootAID)
	s.witnessing.movedOnTries[entry.OldRootAID] = try
	s.witnessing.witnessMu.Unlock()
	if gaveUp {
		log.Printf("[witness] the witnesses of %s, which this core rotated away from, still do not hold its log after %d tries; giving up",
			entry.OldRootAID, try.attempts)
		s.endMovedOn(entry, true)
	}
}

// endMovedOn ends the job that sends a moved-on root's log to its witnesses and
// records, in the root map, why it ended.
func (s *CoreServer) endMovedOn(entry recovery.RootAIDMapEntry, gaveUp bool) {
	s.witnessing.witnessMu.Lock()
	if s.witnessing.movedOnEnded == nil {
		s.witnessing.movedOnEnded = map[string]bool{}
	}
	s.witnessing.movedOnEnded[entry.OldRootAID] = true
	delete(s.witnessing.witnessJobs, entry.OldRootAID)
	delete(s.witnessing.movedOnTries, entry.OldRootAID)
	s.witnessing.witnessMu.Unlock()
	if err := recovery.RecordRootAIDWitnessing(s.DataDir, entry.OldRootAID, entry.AuthorizationEventSAID, gaveUp, time.Now()); err != nil {
		log.Printf("[witness] could not record how the witnessing of %s ended: %v", entry.OldRootAID, err)
	}
}

// witnessLogOf brings the witnesses of aid up to date with its log: the
// identity kept here, or, with movedOn, a root it was just moved on from, whose
// job is not added before its next try is due, or once its witnessing has ended.
func (s *CoreServer) witnessLogOf(keeper drivers.KELKeeper, aid string, movedOn bool) {
	witnesses, toad, err := keeper.WitnessConfig(aid)
	switch {
	case err != nil:
	case len(witnesses) > 0:
		s.addWitnessJob(aid, "", witnesses, toad, movedOn)
	case !movedOn:
		s.tellTheLastWitnessesCut(aid)
	}
}

// tellTheLastWitnessesCut has a pass tell the witnesses of a log that names none
// any more of the rotation that cut them. The job names no witness, and one that
// still names those is dropped whether or not they were told: it would send them
// what comes after the rotation. A job due to send a record identity is left as
// it is: that identity's witnesses are its own, and the pass that sends it tells
// the witnesses cut as well.
func (s *CoreServer) tellTheLastWitnessesCut(aid string) {
	if s.WitnessService == nil {
		return
	}
	tell := s.WitnessService.CutWitnessesToTell(aid, s.signedEventsOf(aid))
	s.witnessing.witnessMu.Lock()
	if s.witnessing.witnessJobs[aid].record == "" {
		delete(s.witnessing.witnessJobs, aid)
		if tell {
			if s.witnessing.witnessJobs == nil {
				s.witnessing.witnessJobs = map[string]witnessJob{}
			}
			s.witnessing.witnessJobs[aid] = witnessJob{owner: aid}
		}
	}
	s.witnessing.witnessMu.Unlock()
	if tell {
		s.kickWitnessing()
	}
}
