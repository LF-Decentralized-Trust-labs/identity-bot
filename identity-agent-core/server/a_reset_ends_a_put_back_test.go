package server

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A put-back whose kept copies are missing or damaged is never finished. Every
// answer of the device then names the reset, and the reset ends it: nothing of
// the recovery is under way, and the same backup is recovered by its words, with
// no new start in between.
func TestAResetEndsAPutBackThatCanNeverBeFinished(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for name, c := range map[string]struct {
		lose  func(before string) error
		whole bool // what the device had, its database aside, is back
	}{
		"the kept database is gone":     {func(b string) error { return os.Remove(filepath.Join(b, "identity.db")) }, true},
		"the kept database is cut off":  {func(b string) error { return os.Truncate(filepath.Join(b, "identity.db"), 0) }, true},
		"the kept root seed is gone":    {func(b string) error { return os.Remove(filepath.Join(b, "files", seedsFile)) }, false},
		"the record of it all is empty": {func(b string) error { return os.Truncate(filepath.Join(b, "record.json"), 0) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			if err := c.lose(keptBy(t, dir)); err != nil {
				t.Fatal(err)
			}
			s := r.startedOn(t, dir)
			signsNothing(t, s, "once started")
			if said := answers(s, http.MethodGet, "/api/contacts").Body.String(); !strings.Contains(said, "reset this device") {
				t.Errorf("a refusal does not name the way out: %s", said)
			}
			if now := s.lockState(); !strings.Contains(now.PutBack, "reset") || !now.PutBackNeedsReset {
				t.Errorf("a log-in does not name the way out: %t %q", now.PutBackNeedsReset, now.PutBack)
			}
			if w := abandons(t, s, r.id, local); w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "reset this device") {
				t.Errorf("abandoned again: %d %s", w.Code, w.Body)
			}

			from := local(http.MethodPost, "/api/reset", "")
			from.Header.Set("X-Forwarded-For", "203.0.113.9")
			refused := httptest.NewRecorder()
			if s.router.ServeHTTP(refused, from); refused.Code == http.StatusOK || !s.aPutBackIsUnfinished() {
				t.Fatalf("reset by somebody who is not the owner here: %d", refused.Code)
			}

			if w := answers(s, http.MethodPost, "/api/reset"); w.Code != http.StatusOK {
				t.Fatalf("not reset: %d %s", w.Code, w.Body)
			}
			nothingOfTheRecoveryIsLeft(t, s)
			if s.aPutBackIsUnfinished() || s.lockState().PutBack != "" || s.lockState().PutBackNeedsReset || !itsWorkRuns(s) {
				t.Error("the reset did not end the put-back")
			}
			if c.whole {
				holdsWhatWasIts(t, dir, its, "after the reset")
			}
			if w := restoreThrough(t, s, r.backup, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("not recovered by its words after the reset: %d %s", w.Code, w.Body)
			}
			if err := s.keyCanSign(); err != nil {
				t.Errorf("the recovered identity cannot sign: %v", err)
			}
		})
	}
}

// A reset does not give up the root seed a device had before the recovery where
// its copy is there and cannot be written back now: it is asked again.
func TestAResetKeepsTheRootSeedThatIsNotBackYet(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder nobody may write to cannot be made here")
	}
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := os.Remove(filepath.Join(keptBy(t, dir), "identity.db")); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, "secureenclave")
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
	s := r.startedOn(t, dir)
	if w := answers(s, http.MethodPost, "/api/reset"); w.Code == http.StatusOK || !s.aPutBackIsUnfinished() {
		t.Fatalf("the reset gave the root seed up: %d %s", w.Code, w.Body)
	}
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if w := answers(s, http.MethodPost, "/api/reset"); w.Code != http.StatusOK {
		t.Fatalf("not reset once it can be: %d %s", w.Code, w.Body)
	}
	holdsWhatWasIts(t, dir, its, "after the reset")
	nothingOfTheRecoveryIsLeft(t, s)
	if !secureenclave.ARootSeedIsStored(dir) {
		t.Error("no root seed is stored")
	}
}

// aStoreNotReset refuses to clear its records until it is let.
type aStoreNotReset struct {
	store.Store
	let atomic.Bool
}

func (s *aStoreNotReset) ResetAll() error {
	if !s.let.Load() {
		return errors.New("these records are not cleared")
	}
	return s.Store.ResetAll()
}

// A reset that is refused, or fails, ends nothing: the mark, the session and all
// that was kept are as they were. So a put-back that can be finished still is,
// and one that cannot is ended by the reset that goes through.
func TestARefusedResetLeavesAPutBackAsItWas(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, canFinish := range []bool{true, false} {
		t.Run(fmt.Sprintf("it can be finished %t", canFinish), func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			db := filepath.Join(keptBy(t, dir), "identity.db")
			spoil := func() error { return os.Truncate(db, 0) }
			if canFinish {
				spoil = func() error { return os.Chmod(db, 0) }
			}
			if err := spoil(); err != nil {
				t.Fatal(err)
			}
			var records *aStoreNotReset
			s := starts(t, dir, devicekind.PersonsDevice, func(s *CoreServer) {
				s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
				endWhatNewStarted(t, s)
				s.recoveryService() // on the store itself, which it puts back into
				records = &aStoreNotReset{Store: s.DataStore}
				replaceStore(t, s, records)
			})
			was := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions"))
			if len(was) == 0 {
				t.Fatal("nothing is kept, so this proves nothing")
			}
			if w := answers(s, http.MethodPost, "/api/reset"); w.Code == http.StatusOK {
				t.Fatalf("reset though its records are not cleared: %s", w.Body)
			}
			if now := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions")); !maps.Equal(now, was) {
				t.Errorf("of the recovery %d files are kept, and %d were, or not the same", len(now), len(was))
			}
			if id, err := s.DataStore.GetIdentity(); err != nil || id == nil {
				t.Errorf("a refused reset cleared the identity: %v", err)
			}
			if now := s.lockState(); !s.aPutBackIsUnfinished() || now.PutBackNeedsReset == canFinish {
				t.Errorf("unfinished %t, needs a reset %t", s.aPutBackIsUnfinished(), now.PutBackNeedsReset)
			}
			signsNothing(t, s, "after a refused reset")

			if canFinish {
				if err := os.Chmod(db, 0o600); err != nil {
					t.Fatal(err)
				}
				if w := abandons(t, s, r.id, local); w.Code != http.StatusOK {
					t.Fatalf("not finished: %d %s", w.Code, w.Body)
				}
			} else {
				records.let.Store(true)
				if w := answers(s, http.MethodPost, "/api/reset"); w.Code != http.StatusOK {
					t.Fatalf("not reset: %d %s", w.Code, w.Body)
				}
			}
			holdsWhatWasIts(t, dir, its, "at the end")
			nothingOfTheRecoveryIsLeft(t, s)
		})
	}
}

// A reset that fails once the first of its records are cleared, the key log, has
// left an identity without one. The put-back and all that was kept stay, no answer
// names a cancel, which would keep that identity, and asking again ends cleanly,
// also after a new start.
func TestAResetThatFailedHalfwayEndsWhenItIsAskedAgain(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, canFinish := range []bool{true, false} {
		for _, again := range []string{"reset", "start", "abandon"} {
			if !canFinish && again != "reset" {
				continue // only a reset ends it
			}
			t.Run(fmt.Sprintf("it can be finished %t, then %s", canFinish, again), func(t *testing.T) {
				dir := diskOf(t, stops.at["put-back: no file written"])
				db := filepath.Join(keptBy(t, dir), "identity.db")
				readable := func() {}
				if canFinish {
					readable = cannotBeRead(t, db)
				} else if err := os.Remove(db); err != nil {
					t.Fatal(err)
				}
				s := r.startedOn(t, dir)
				was := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions"))
				inTheDatabase(t, s, "CREATE TRIGGER fails BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'not cleared'); END")
				resets(t, s, http.StatusInternalServerError)
				held, err := s.DataStore.GetIdentity()
				if err != nil || held == nil {
					t.Fatalf("the identity went, so this proves nothing: %v", err)
				}
				if events, err := s.DataStore.GetEvents(held.AID); err != nil || len(events) != 0 {
					t.Fatalf("the key log is not cleared, so this proves nothing: %d, %v", len(events), err)
				}
				if now := whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions")); !maps.Equal(now, was) {
					t.Error("what was kept is not as it was")
				}
				now := s.lockState()
				if now.PutBack == "" || strings.Contains(now.PutBack, "ancel") || now.PutBackNeedsReset == canFinish {
					t.Errorf("it says %t %q", now.PutBackNeedsReset, now.PutBack)
				}
				signsNothing(t, s, "after half a reset")

				inTheDatabase(t, s, "DROP TRIGGER fails")
				readable()
				switch again {
				case "reset":
					resets(t, s, http.StatusOK)
				case "abandon":
					if w := abandons(t, s, r.id, local); w.Code != http.StatusOK {
						t.Fatalf("not finished: %d %s", w.Code, w.Body)
					}
				case "start":
					s.Stop()
					s = r.startedOn(t, dir)
				}
				if s.aPutBackIsUnfinished() {
					t.Error("the put-back is not ended")
				}
				holdsWhatWasIts(t, dir, its, "at the end")
				holdsItsOwnLog(t, s)
				nothingOfTheRecoveryIsLeft(t, s)
				r.recoversByItsWords(t, s)
			})
		}
	}
}

// whatIsKeptUnder is what each file under dir holds and who may read it.
func whatIsKeptUnder(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		files[path] = fmt.Sprint(info.Mode(), err != nil) + string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
