package server

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/devicekind"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// holdsItsOwnLog fails where the activity log of s is not the one it had.
func holdsItsOwnLog(t *testing.T, s *CoreServer) {
	t.Helper()
	if own, copied := rowsOf(t, s.ActivityLog.DB(), "of_this_device"), rowsOf(t, s.ActivityLog.DB(), "of_the_copy"); own != 1 || copied != 0 {
		t.Errorf("its activity log holds %d of its rows and %d of the recovery's", own, copied)
	}
}

// recoversByItsWords fails where the backup of r does not recover onto s.
func (r *anImportedRecovery) recoversByItsWords(t *testing.T, s *CoreServer) {
	t.Helper()
	if w := restoreThrough(t, s, r.backup, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("not recovered by its words after the reset: %d %s", w.Code, w.Body)
	}
	if err := s.keyCanSign(); err != nil {
		t.Errorf("the recovered identity cannot sign: %v", err)
	}
}

func resets(t *testing.T, s *CoreServer, want int) string {
	t.Helper()
	w := answers(s, http.MethodPost, "/api/reset")
	if w.Code != want {
		t.Fatalf("the reset answers %d, not %d: %s", w.Code, want, w.Body)
	}
	return w.Body.String()
}

func cannotBeRead(t *testing.T, path string) (again func()) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a file nobody may read cannot be made here")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Where only the root seed in use cannot be read now, a reset puts back all the
// device had, its root seed among it.
func TestAResetGoesOnWhereTheRootSeedInUseCannotBeRead(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	cannotBeRead(t, filepath.Join(dir, seedsFile))
	s := r.startedOn(t, dir)
	now := s.lockState()
	if !s.aPutBackIsUnfinished() || now.PutBackNeedsReset ||
		!strings.Contains(now.PutBack, "abandon it again") || !strings.Contains(now.PutBack, "where that does not help, reset") {
		t.Fatalf("a retry may help, and a reset does where it does not, and it says: %t %q", now.PutBackNeedsReset, now.PutBack)
	}
	resets(t, s, http.StatusOK)
	holdsWhatWasIts(t, dir, its, "after the reset")
	holdsItsOwnLog(t, s)
	nothingButTheSeedKeptIsLeft(t, s)
	r.recoversByItsWords(t, s)
}

// A copy that cannot be read now is not given up: the reset changes nothing and
// is asked again.
func TestAResetWaitsForACopyThatCannotBeRead(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, rel := range []string{activitylog.FileName, seedsFile, "record.json"} {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			copied := filepath.Join(keptBy(t, dir), "files", rel)
			if rel == "record.json" {
				copied = filepath.Join(keptBy(t, dir), rel)
			}
			// Its database can never be put back, so only the reset is left.
			if err := os.Remove(filepath.Join(keptBy(t, dir), "identity.db")); err != nil {
				t.Fatal(err)
			}
			again := cannotBeRead(t, copied)
			s := r.startedOn(t, dir)
			was := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions"))
			if said := resets(t, s, http.StatusConflict); !strings.Contains(said, "Ask for the reset again") {
				t.Errorf("it is not said to be asked again: %s", said)
			}
			if now := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions")); !maps.Equal(now, was) {
				t.Error("a reset that waits changed what is kept")
			}
			if id, err := s.DataStore.GetIdentity(); err != nil || id == nil {
				t.Errorf("a reset that waits cleared the identity: %v", err)
			}
			signsNothing(t, s, "after a reset that waits")
			again()
			resets(t, s, http.StatusOK)
			holdsWhatWasIts(t, dir, its, "after the reset")
			holdsItsOwnLog(t, s)
			nothingOfTheRecoveryIsLeft(t, s)
			r.recoversByItsWords(t, s)
		})
	}
}

// While it cannot be told whether the key that is here opens the messaging keys
// the device had, the copy of their own key is not given up either.
func TestTheMessagingKeysKeyIsNotGivenUpUnread(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	again := cannotBeRead(t, filepath.Join(dir, keysetfiles.DeviceKeyFile))
	s := r.startedOn(t, dir)
	resets(t, s, http.StatusConflict)
	if !isThere(filepath.Join(keptBy(t, dir), "files", keysetfiles.DeviceKeyFile)) {
		t.Error("its copy was given up")
	}
	again()
	resets(t, s, http.StatusOK)
	holdsWhatWasIts(t, dir, its, "after the reset")
	nothingOfTheRecoveryIsLeft(t, s)
}

// A person who logs out in the middle of a reset loses nothing of what their
// device had. What cannot be put back while they are logged out is waited for,
// and is back after the next log-in.
func TestALogOutInTheMiddleOfAResetLosesNothing(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	again := cannotBeRead(t, filepath.Join(dir, seedsFile)) // so the start puts nothing back
	s := r.startedOn(t, dir)
	if !isThere(filepath.Join(keptBy(t, dir), "files", seedsFile)) {
		t.Fatal("the start put the files back, so this proves nothing")
	}
	err := s.recoveryService().EndAtAReset(r.id, func() error {
		if err := s.DataStore.ResetAll(); err != nil {
			return err
		}
		return s.lock.sess.Lock()
	})
	var waits *recovery.ErrAskTheResetAgain
	if !errors.As(err, &waits) || !s.aPutBackIsUnfinished() {
		t.Errorf("the reset a log-out overtook answers %v, unfinished %t", err, s.aPutBackIsUnfinished())
	}
	again()
	if code, reply := logsIn(s, "after it", itsSecret); code != http.StatusOK || reply.PutBack != "" {
		t.Fatalf("log-in: %d %+v", code, reply)
	}
	holdsWhatWasIts(t, dir, its, "after the log-in")
	holdsItsOwnLog(t, s)
	nothingOfTheRecoveryIsLeft(t, s)
	r.recoversByItsWords(t, s)
}

// A root seed in use that is damaged is replaced by the copy of the one the
// device had, where that is sound; where it is not, the damaged one goes. Either
// way the device takes a recovery after the reset.
func TestAResetLeavesNoDamagedRootSeed(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	truncate := func(rel string) func(string) error {
		return func(kept string) error { return os.Truncate(filepath.Join(kept, rel), 0) }
	}
	for name, c := range map[string]struct {
		lose  func(kept string) error
		whole bool
	}{
		"its copy is sound":          {func(kept string) error { return os.Remove(filepath.Join(kept, "identity.db")) }, true},
		"the record is empty":        {truncate("record.json"), true},
		"its copy is damaged too":    {truncate(filepath.Join("files", seedsFile)), false},
		"its copy is cut off":        {func(kept string) error { return os.Truncate(filepath.Join(kept, "files", seedsFile), 60) }, false},
		"its copy is gone":           {func(kept string) error { return os.Remove(filepath.Join(kept, "files", seedsFile)) }, false},
		"its copy no longer unseals": {spoilsTheSealOf, false},
		"the record and its copy damaged": {func(kept string) error {
			return firstOf(truncate("record.json")(kept), truncate(filepath.Join("files", seedsFile))(kept))
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			if err := firstOf(c.lose(keptBy(t, dir)), os.WriteFile(filepath.Join(dir, seedsFile), []byte("damaged"), 0o600)); err != nil {
				t.Fatal(err)
			}
			s := r.startedOn(t, dir)
			if now := s.lockState(); !now.PutBackNeedsReset || !strings.Contains(now.PutBack, "reset") {
				t.Errorf("only a reset helps, and it says: %t %q", now.PutBackNeedsReset, now.PutBack)
			}
			if said := answers(s, http.MethodGet, "/api/contacts").Body.String(); !strings.Contains(said, "reset this device") {
				t.Errorf("a refusal does not name the way out: %s", said)
			}
			resets(t, s, http.StatusOK)
			if c.whole {
				holdsWhatWasIts(t, dir, its, "after the reset")
			}
			holdsItsOwnLog(t, s)
			nothingButTheSeedKeptIsLeft(t, s)
			r.recoversByItsWords(t, s)
			if left, err := os.ReadDir(filepath.Join(dir, "recovery_sessions")); err != nil || len(left) != 0 {
				t.Errorf("once a recovery has finished %v is left, %v", left, err)
			}
		})
	}
	t.Run("nothing else is wrong", func(t *testing.T) {
		dir := diskOf(t, stops.at["put-back: no file written"])
		if err := os.WriteFile(filepath.Join(dir, seedsFile), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := r.startedOn(t, dir) // the start finishes it, with no reset
		holdsWhatWasIts(t, dir, its, "after the start")
		nothingOfTheRecoveryIsLeft(t, s)
	})
}

func firstOf(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// spoilsTheSealOf changes the sealed content of the root seed's copy, in an
// envelope that still reads as one.
func spoilsTheSealOf(kept string) error {
	path := filepath.Join(kept, "files", seedsFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	at := bytes.Index(raw, []byte(`"blob":"`)) + len(`"blob":"`) + 20
	if raw[at]++; raw[at] == '0'+10 || raw[at] == 'z'+1 || raw[at] == 'Z'+1 || raw[at] == ',' || raw[at] == '0'+1 && raw[at-1] == '/' {
		raw[at] = 'A'
	}
	return os.WriteFile(path, raw, 0o600)
}

// A kept database that is damaged inside, and still begins as one, is never put
// back: the reset is named, and ends it.
func TestAKeptDatabaseDamagedInsideNeedsAReset(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := os.Truncate(filepath.Join(keptBy(t, dir), "files", activitylog.FileName), 5000); err != nil {
		t.Fatal(err)
	}
	s := r.startedOn(t, dir)
	if now := s.lockState(); !now.PutBackNeedsReset {
		t.Errorf("only a reset helps, and it says %q", now.PutBack)
	}
	resets(t, s, http.StatusOK)
	holdsWhatWasIts(t, dir, its, "after the reset")
	nothingOfTheRecoveryIsLeft(t, s)
	r.recoversByItsWords(t, s)
}

// Where the device has come to hold another identity, every answer names the
// cancel, which is what ends the put-back, and its work begins then.
func TestAPutBackThatIsRefusedIsEndedByACancel(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	s := r.startsLoggedOut(t, diskOf(t, stops.at["put-back: no file written"]), "")
	inTheDatabase(t, s, "UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000'")
	code, reply := logsIn(s, "another", itsSecret)
	if code != http.StatusOK || !strings.Contains(reply.PutBack, "cancelled") || reply.PutBackNeedsReset || itsWorkRuns(s) {
		t.Errorf("log-in: %d %+v, its work runs %t", code, reply, itsWorkRuns(s))
	}
	for name, w := range map[string]string{
		"a refusal":   answers(s, http.MethodGet, "/api/contacts").Body.String(),
		"the abandon": abandons(t, s, r.id, local).Body.String(),
	} {
		if !strings.Contains(strings.ToLower(w), "cancel it to end it") || strings.Contains(w, "bandon it again") {
			t.Errorf("%s does not name the way out alone: %s", name, w)
		}
	}
	if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
		t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
	}
	if s.aPutBackIsUnfinished() || answers(s, http.MethodGet, "/api/contacts").Code != http.StatusOK || !itsWorkRuns(s) {
		t.Errorf("after the cancel: unfinished %t, its work runs %t", s.aPutBackIsUnfinished(), itsWorkRuns(s))
	}
}

// A reset does not write over a root seed that makes the key of the identity held
// and is neither the recovery's nor the one the device had. It changes nothing and names the cancel, and goes through after it.
func TestAResetDoesNotReplaceARootSeedTheRecoveryDidNotWrite(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := os.WriteFile(filepath.Join(dir, seedsFile), anotherSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	theIdentityHeldIsMadeBy(t, dir, anotherSeed)
	s := r.startedOn(t, dir)
	was := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions"))
	if said := resets(t, s, http.StatusConflict); !strings.Contains(said, "Cancel it") {
		t.Errorf("the way out is not named: %s", said)
	}
	if now := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions")); !maps.Equal(now, was) {
		t.Error("the refused reset changed what is kept")
	}
	if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
		t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
	}
	resets(t, s, http.StatusOK)
	nothingButTheSeedKeptIsLeft(t, s)
}

// aStoreThatIsWatched counts what the background work asks of it, by the
// functions named in the stack that asks.
type aStoreThatIsWatched struct {
	store.Store
	asked atomic.Int32
}

func (s *aStoreThatIsWatched) note() {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for more := true; more; {
		var f runtime.Frame
		f, more = frames.Next()
		for _, name := range []string{").tick", ").keepWitnessing", ").witnessOwnLog", ").onRelayEndpointChanged"} {
			if strings.Contains(f.Function, name) {
				s.asked.Add(1)
				return
			}
		}
	}
}

func (s *aStoreThatIsWatched) GetIdentity() (*store.IdentityState, error) {
	s.note()
	return s.Store.GetIdentity()
}

func (s *aStoreThatIsWatched) GetContacts() ([]store.ContactRecord, error) {
	s.note()
	return s.Store.GetContacts()
}

func (s *aStoreThatIsWatched) GetEvents(aid string) ([]store.EventRecord, error) {
	s.note()
	return s.Store.GetEvents(aid)
}

// What runs in the background does nothing as the identity while its put-back
// is unfinished, and goes on once that is finished.
func TestTheBackgroundWorkWaitsForAPutBack(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	again := cannotBeRead(t, filepath.Join(keptBy(t, dir), "identity.db"))
	var watched *aStoreThatIsWatched
	s := starts(t, dir, devicekind.PersonsDevice, func(s *CoreServer) {
		s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
		endWhatNewStarted(t, s)
		s.recoveryService() // on the store itself, which it puts back into
		watched = &aStoreThatIsWatched{Store: s.DataStore}
		replaceStore(t, s, watched)
	})
	if s.WitnessService == nil {
		t.Fatal("it has no witnessing, so this proves nothing")
	}
	work := map[string]func(){
		"the tick":              s.tick,
		"its own log":           s.witnessOwnLog,
		"a new address":         func() { s.onRelayEndpointChanged("EOurs")("https://relay.example.org/a", true) },
		"the witnessing worker": func() { onePassOfTheWitnessingWorker(t, s) },
	}
	for name, runs := range work {
		watched.asked.Store(0)
		runs()
		if n := watched.asked.Load(); n != 0 {
			t.Errorf("%s worked as the identity while it is put back: asked %d times", name, n)
		}
	}
	again()
	if w := abandons(t, s, r.id, local); w.Code != http.StatusOK {
		t.Fatalf("not finished: %d %s", w.Code, w.Body)
	}
	for name, runs := range work {
		watched.asked.Store(0)
		runs()
		if watched.asked.Load() == 0 {
			t.Errorf("%s does nothing after the put-back either, so this proves nothing", name)
		}
	}
}

// onePassOfTheWitnessingWorker has the worker take one job, and waits until it
// asks for the next.
func onePassOfTheWitnessingWorker(t *testing.T, s *CoreServer) {
	t.Helper()
	s.witnessing.witnessMu.Lock()
	s.witnessing.witnessJobs = map[string]witnessJob{"EOurs": {owner: "EOurs"}}
	s.witnessing.witnessMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kick := make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); s.keepWitnessing(ctx, nil, kick) }()
	for range 2 { // the second is taken once the first pass is over
		select {
		case kick <- struct{}{}:
		case <-time.After(30 * time.Second):
			t.Fatal("the worker does not end its pass")
		}
	}
	cancel()
	<-done
}

// A change of the secret that failed half way leaves the root seed in use under
// the key that comes, which the one in memory does not open. That is no damage: a
// reset meanwhile gives up nothing, and the next start has the seed.
func TestAChangeOfTheSecretThatFailedIsNoDamage(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: the seed written and its copy set aside"])
	if err := os.Remove(filepath.Join(keptBy(t, dir), "identity.db")); err != nil { // so that it stays unfinished
		t.Fatal(err)
	}
	s := r.startedOn(t, dir)
	back := filepath.Dir(whereTheSeedIsSetAside(t, dir))
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder nobody may write in cannot be made here")
	}
	if err := os.Chmod(back, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := s.lock.sess.ChangeSecret(itsSecret, itsNextSecret); err == nil {
		t.Fatal("the change went through, so this proves nothing")
	}
	if err := os.Chmod(back, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secureenclave.CheckTheSeedAt(dir, filepath.Join(dir, seedsFile)); err == nil || errors.Is(err, secureenclave.ErrTheSeedIsDamaged) {
		t.Errorf("a seed under the key that comes is found to be: %v", err)
	}
	answers(s, http.MethodPost, "/api/reset")
	s.Stop()
	s = r.startedOn(t, diskOf(t, dir))
	logsIn(s, "after it", itsNextSecret)
	holdsWhatWasIts(t, s.DataDir, its, "at the next start")
}

// Where the recovery is no longer to be seen on the device, whose own root seed is
// gone as well, the kept copy is the only one there is. It stays until it is back.
func TestTheOnlyCopyOfARootSeedIsNotGivenUp(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := firstOf(os.Remove(filepath.Join(dir, seedsFile)), os.Truncate(filepath.Join(keptBy(t, dir), "record.json"), 0)); err != nil {
		t.Fatal(err)
	}
	s := r.startsLoggedOut(t, dir, "")
	inTheDatabase(t, s, "DELETE FROM identity")
	logsIn(s, "with no identity", itsSecret)
	if !s.aPutBackIsUnfinished() || !isThere(filepath.Join(keptBy(t, dir), "files", seedsFile)) {
		t.Fatal("its only root seed was given up")
	}
	resets(t, s, http.StatusOK)
	holdsWhatWasIts(t, dir, its, "after the reset")
	r.recoversByItsWords(t, s)
}

// What signs asks for an unfinished put-back also before a start has read the
// recoveries kept, and is refused for one that is on the disk.
func TestAPutBackIsSeenBeforeAnythingReadIt(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	s, err := New(Config{DataDir: diskOf(t, stops.at["put-back: no file written"]), EntityType: "individual",
		LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.PersonsDevice})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopsForReal(s) })
	if s.RecoveryService != nil {
		t.Fatal("the recoveries were read already, so this proves nothing")
	}
	if err := s.keyCanSign(); err == nil || !s.aPutBackIsUnfinished() {
		t.Errorf("it signs as the identity of %s, which is being put back", r.id)
	}
}
