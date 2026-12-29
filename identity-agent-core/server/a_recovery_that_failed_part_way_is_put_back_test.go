package server

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/activitylog"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// theFilesOf is every file under s's data directory by its path and content,
// but the databases, which are read through the store, and the record of the
// newest backup this device was shown, which opening one writes and a recovery
// that is given up keeps.
func theFilesOf(t *testing.T, s *CoreServer) map[string]string {
	t.Helper()
	held := map[string]string{}
	err := filepath.WalkDir(s.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(s.DataDir, path)
		if strings.Contains(rel, ".db") || rel == "backup_newest_seen.json" {
			return nil
		}
		raw, err := os.ReadFile(path)
		held[rel] = fmt.Sprintf("%x", sha256.Sum256(raw))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// isAsItWas fails unless s holds the files it held before, no more and no
// less, and an empty store with no root seed.
func isAsItWas(t *testing.T, s *CoreServer, before map[string]string) {
	t.Helper()
	theStoreIsEmpty(t, s)
	events := 0
	if err := s.DataStore.(*store.SQLiteStore).DB().QueryRow(`SELECT count(*) FROM kel`).Scan(&events); err != nil || events != 0 {
		t.Fatalf("%d events were left (%v)", events, err)
	}
	after := theFilesOf(t, s)
	for rel, was := range before {
		if after[rel] != was {
			t.Errorf("%s is not as it was", rel)
		}
	}
	for rel := range after {
		if _, held := before[rel]; !held {
			t.Errorf("%s was left", rel)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

func inTheDatabase(t *testing.T, s *CoreServer, statement string) {
	t.Helper()
	if _, err := s.DataStore.(*store.SQLiteStore).DB().Exec(statement); err != nil {
		t.Fatal(err)
	}
}

// onceTheSeedIsStored has do run once, as soon as a restore on s has stored
// the root seed.
func onceTheSeedIsStored(s *CoreServer, do func()) {
	svc := s.recoveryService()
	real, done := svc.TheRootSeedChanged, false
	svc.TheRootSeedChanged = func() {
		real()
		if !done {
			done = true
			do()
		}
	}
}

func cancels(s *CoreServer, id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+id+"/cancel", ""))
	return w
}

// An import that fails once it has written something is under way, and says so:
// it is listed with why it stopped, and no cancel forgets it. After a restart,
// and a second failed attempt, an abandon still puts back what it wrote, and the
// same backup is then recovered on that device.
func TestARecoveryWhoseImportFailedPartWayIsPutBack(t *testing.T) {
	for _, stop := range []struct {
		name       string
		begin, end func(t *testing.T, s *CoreServer)
		// failsAgain is that a second attempt meets the same stop. Past the
		// identity it does not: what is recorded is not recorded again.
		failsAgain bool
	}{
		{"after the seed", func(t *testing.T, s *CoreServer) {
			if err := os.Mkdir(filepath.Join(s.DataDir, "backup_config.json"), 0o700); err != nil {
				t.Error(err)
			}
		}, func(*testing.T, *CoreServer) {}, true},
		{"in the database", func(t *testing.T, s *CoreServer) {
			inTheDatabase(t, s, `CREATE TRIGGER stops BEFORE INSERT ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
		}, func(t *testing.T, s *CoreServer) { inTheDatabase(t, s, `DROP TRIGGER stops`) }, true},
		{"after the identity", func(t *testing.T, s *CoreServer) {
			inTheDatabase(t, s, `CREATE TRIGGER stops BEFORE UPDATE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
		}, func(t *testing.T, s *CoreServer) { inTheDatabase(t, s, `DROP TRIGGER stops`) }, false},
	} {
		t.Run(stop.name, func(t *testing.T) {
			archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
			device.recoveryService()
			before := theFilesOf(t, device)
			onceTheSeedIsStored(device, func() { stop.begin(t, device) })
			if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
				t.Fatal("the import did not fail")
			}
			if _, err := secureenclave.LoadRootSeed(device.DataDir); err != nil {
				t.Fatalf("the import wrote no seed, so this proves nothing: %v", err)
			}
			sess := theOnlySession(t, device)
			if sess.State != recovery.SessionActivating || sess.Error == "" || !device.aRecoveryIsNotYetLive() {
				t.Fatalf("a device written in part is not said to be: %+v", sess)
			}
			restartsItsRecoveryService(device)
			if stop.failsAgain {
				if w := activateAgain(t, device, sealTestMnemonic); w.Code == http.StatusOK {
					t.Fatal("the second import did not fail")
				}
			}
			if w := cancels(device, sess.ID); w.Code == http.StatusOK {
				t.Fatalf("cancelled, so what it wrote is left: %s", w.Body)
			}
			if w := abandonsOnceItWaits(t, device, sess.ID); w.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
			}
			stop.end(t, device)
			isAsItWas(t, device, before)
			if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
			}
		})
	}
}

// killedInTheImport begins the recovery of archive on s and ends it as a killed
// process would: at stop, with nothing written down after it.
func killedInTheImport(t *testing.T, s *CoreServer, archive []byte, stopAt func(kill func())) string {
	t.Helper()
	stopAt(func() { panic(http.ErrAbortHandler) })
	func() {
		defer func() { _ = recover() }()
		restoreThrough(t, s, archive, sealTestMnemonic)
	}()
	restartsItsRecoveryService(s)
	return theOnlySession(t, s).ID
}

// A process killed in the middle of the import leaves a recovery that is put
// back, or carried on, after the restart.
func TestARecoveryKilledInItsImportIsPutBackOrFinished(t *testing.T) {
	for _, abandoned := range []bool{true, false} {
		archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
		device.recoveryService()
		before := theFilesOf(t, device)
		id := killedInTheImport(t, device, archive, func(kill func()) { onceTheSeedIsStored(device, kill) })
		if _, err := secureenclave.LoadRootSeed(device.DataDir); err != nil {
			t.Fatalf("killed before anything was written, so this proves nothing: %v", err)
		}
		if !abandoned {
			if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("not carried on: %d %s", w.Code, w.Body)
			}
			continue
		}
		if w := abandonsOnceItWaits(t, device, id); w.Code != http.StatusOK {
			t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
		}
		isAsItWas(t, device, before)
		if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
			t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
		}
	}
}

// Stopped after the activation is written down and before anything is written
// here, a recovery has nothing to put back, and is ended all the same.
func TestARecoveryStoppedBeforeItsImportWroteAnythingIsEnded(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	svc := device.recoveryService()
	before := theFilesOf(t, device)
	real, inTheWay := svc.CheckWitnessedLog, ""
	svc.CheckWitnessedLog = func(in recovery.WitnessCheck) (*recovery.BeyondBackup, string, error) {
		// What is kept before an import cannot be kept.
		inTheWay = filepath.Join(device.DataDir, "recovery_sessions", theOnlySession(t, device).ID+".before")
		if err := os.WriteFile(inTheWay, nil, 0o600); err != nil {
			t.Error(err)
		}
		return real(in)
	}
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the import did not stop")
	}
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	restartsItsRecoveryService(device)
	if w := abandonsOnceItWaits(t, device, theOnlySession(t, device).ID); w.Code != http.StatusOK {
		t.Fatalf("a recovery that wrote nothing is not ended: %d %s", w.Code, w.Body)
	}
	isAsItWas(t, device, before)
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
	}
}

// A put-back that fails part way is only ever finished: the recovery is not
// carried on from what is left, and an abandon asked again, or the next start,
// puts back the rest.
func TestAPutBackThatFailsIsFinished(t *testing.T) {
	for _, byAStart := range []bool{false, true} {
		archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
		device.recoveryService()
		before := theFilesOf(t, device)
		goesOn := stopsBeforeItsRotation(device)
		if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
			t.Fatal("the recovery finished without its rotation")
		}
		id := theOnlySession(t, device).ID
		inTheDatabase(t, device, `CREATE TRIGGER stops BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
		if w := abandonsOnceItWaits(t, device, id); w.Code != http.StatusInternalServerError {
			t.Fatalf("the put-back did not fail: %d %s", w.Code, w.Body)
		}
		if _, err := secureenclave.LoadRootSeed(device.DataDir); err == nil {
			t.Fatal("nothing was put back, so this proves nothing")
		}
		inTheDatabase(t, device, `DROP TRIGGER stops`)
		goesOn()
		for _, restarted := range []bool{false, true} {
			if restarted {
				restartsItsRecoveryService(device)
			}
			if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusConflict ||
				!strings.Contains(w.Body.String(), "being put back") {
				t.Fatalf("carried on from what a put-back left (restarted: %t): %d %s", restarted, w.Code, w.Body)
			}
			if w := cancels(device, id); w.Code == http.StatusOK {
				t.Fatalf("cancelled in the middle of its put-back: %s", w.Body)
			}
		}
		if byAStart {
			device.finishPuttingBack()
		} else if w := abandonsOnceItWaits(t, device, id); w.Code != http.StatusOK {
			t.Fatalf("not abandoned when asked again: %d %s", w.Code, w.Body)
		}
		isAsItWas(t, device, before)
		if len(device.recoveryService().InProgress()) != 0 {
			t.Fatal("the recovery is still held")
		}
		if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
			t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
		}
	}
}

// What the running Identity Agent records while a recovery is under way goes
// with it: the activity log is put back, though the archive has none.
func TestWhatIsRecordedDuringARecoveryIsPutBack(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	al, err := activitylog.Open(device.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	was := device.ActivityLog
	t.Cleanup(func() { was.Close(); al.Close() })
	device.ActivityLog = al
	device.recordTraffic("", "m0", "", "didcomm.message.sent", "ok", "this device's own", nil)
	stopsBeforeItsRotation(device)
	restoreThrough(t, device, archive, sealTestMnemonic)
	sess := theOnlySession(t, device)
	device.recordWatcherFinding("kel_watcher_flagged", map[string]interface{}{"aid": sess.IdentityAID, "watcher": "EWatcher"})
	device.recordTraffic(sess.IdentityAID, "m1", "", "didcomm.message.sent", "ok", "to a contact of the restored person", nil)
	if w := abandonsOnceItWaits(t, device, sess.ID); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	for _, text := range []string{sess.IdentityAID, "to a contact of the restored person"} {
		if at := theFilesThatSay(t, device, text); len(at) != 0 {
			t.Fatalf("%q is left in %v", text, at)
		}
	}
	if len(theFilesThatSay(t, device, "this device's own")) == 0 {
		t.Fatal("what this device had recorded before is gone")
	}
	device.recordTraffic("", "m2", "", "didcomm.message.sent", "ok", "recorded since", nil)
	if len(theFilesThatSay(t, device, "recorded since")) == 0 {
		t.Fatal("nothing is recorded any more")
	}
}

func theFilesThatSay(t *testing.T, s *CoreServer, text string) (found []string) {
	t.Helper()
	err := filepath.WalkDir(s.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if bytes.Contains(raw, []byte(text)) {
			found = append(found, filepath.Base(path))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}
