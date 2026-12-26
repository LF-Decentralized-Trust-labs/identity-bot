package server

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/activitylog"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/sqlitedb"
)

// The device stops at any step of a put-back, and the record of what the recovery
// replaced is then found empty. The start, or the reset it asks for, leaves the
// device its own root seed and its own activity log, and does not put the identity
// database back again over what was written once it was back.
func TestAStartPutsBackWhatIsNotBackYetWithoutItsRecord(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	ended := 0
	for _, point := range stops.points {
		if _, err := os.Stat(filepath.Join(keptBy(t, stops.at[point]), "record.json")); err != nil {
			continue
		}
		t.Run(point, func(t *testing.T) {
			dir := diskOf(t, stops.at[point])
			if err := os.Truncate(filepath.Join(keptBy(t, dir), "record.json"), 0); err != nil {
				t.Fatal(err)
			}
			isBack := !isThere(filepath.Join(keptBy(t, dir), "identity.db"))
			if isBack {
				writesInTheIdentityDatabase(t, dir)
			}
			s := r.startedOn(t, dir)
			if s.aPutBackIsUnfinished() {
				resets(t, s, http.StatusOK)
			} else {
				ended++
				if n := rowsOf(t, theIdentityDatabase(t, dir), "written_since"); isBack && n != 1 {
					t.Error("the identity database was put back over what was written since")
				}
			}
			nothingOfTheRecoveryIsLeft(t, s)
			holdsItsOwnLog(t, s)
			holdsWhatWasIts(t, dir, its, "after "+point)
		})
	}
	if ended < 3 {
		t.Errorf("a start ended %d of them", ended)
	}
}

// The seed was put back and is damaged since, and the record is empty. The start puts
// the kept copy in its place again, once more than the put-back did.
func TestAStartRepairsASeedThatWasPutBackWithoutTheRecord(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	ended := 0
	for _, point := range stops.points {
		if from := stops.at[point]; !isThere(whereTheSeedIsSetAside(t, from)) || isThere(filepath.Join(keptBy(t, from), "identity.db")) {
			continue
		}
		dir := diskOf(t, stops.at[point])
		if err := errors.Join(os.Truncate(filepath.Join(keptBy(t, dir), "record.json"), 0),
			os.WriteFile(filepath.Join(dir, seedsFile), anotherSeed, 0o600)); err != nil {
			t.Fatal(err)
		}
		s := r.startedOn(t, dir)
		if s.aPutBackIsUnfinished() {
			t.Errorf("%s: the start did not end it", point)
		}
		holdsWhatWasIts(t, dir, its, "after "+point)
		s.Stop()
		ended++
	}
	if ended == 0 {
		t.Error("the device never stopped with its seed and its database back")
	}
}

// Another identity is held here, so the put-back is refused, and damage changed the
// seed in use. The seed the device had does not make that identity's key: the cancel
// leaves what is in use, and the copy beside it.
func TestACancelBesideAnotherIdentityLeavesWhatIsInUse(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := os.WriteFile(filepath.Join(dir, seedsFile), anotherSeed, 0o600); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(keptBy(t, dir), "files", seedsFile)
	db := theIdentityDatabase(t, dir)
	if _, err := db.Exec("UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000', public_key = 'DAnotherKeyThanTheRestoredOne00000000000000'"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s := r.startedOn(t, dir)
	if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
		t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
	}
	if s.aPutBackIsUnfinished() {
		t.Error("the cancel did not end it")
	}
	s.Stop()
	s = r.startedOn(t, dir)
	release := secureenclave.KeepTheGateKey(dir)
	defer release()
	now, err := secureenclave.TheSeedAt(dir, filepath.Join(dir, seedsFile))
	if err != nil || !bytes.Equal(now, anotherSeed) {
		t.Errorf("what was in use is not: %v", err)
	}
	if kept, err := secureenclave.TheSeedAt(dir, copied); err != nil || !bytes.Equal(kept, its) {
		t.Errorf("the copy is not kept: %v", err)
	}
}

// Another identity is held here, so the put-back is refused, and a root seed cannot be read,
// the one in use or the kept copy. The cancel is what is named, and does not wait for it:
// what is in use stays, and the copy beside it, which a later start asks for again.
func TestACancelBesideAnotherIdentityWaitsForNoSeed(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, unread := range []string{"the one in use", "the copy"} {
		t.Run(unread, func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			copied := filepath.Join(keptBy(t, dir), "files", seedsFile)
			if err := os.WriteFile(filepath.Join(dir, seedsFile), anotherSeed, 0o600); err != nil {
				t.Fatal(err)
			}
			db := theIdentityDatabase(t, dir)
			if _, err := db.Exec("UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000', public_key = 'DAnotherKeyThanTheRestoredOne00000000000000'"); err != nil {
				t.Fatal(err)
			}
			db.Close()
			path := copied
			if unread == "the one in use" {
				path = filepath.Join(dir, seedsFile)
			}
			readable := cannotBeRead(t, path)
			s := r.startedOn(t, dir)
			if said := strings.ToLower(answers(s, http.MethodGet, "/api/contacts").Body.String()); !strings.Contains(said, "cancel it") {
				t.Errorf("the way out is not named: %s", said)
			}
			if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
				t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
			}
			if s.aPutBackIsUnfinished() {
				t.Error("the cancel did not end it")
			}
			s.Stop()
			readable()
			s = r.startedOn(t, dir)
			defer s.Stop()
			defer secureenclave.KeepTheGateKey(dir)()
			if now, err := secureenclave.TheSeedAt(dir, filepath.Join(dir, seedsFile)); err != nil || !bytes.Equal(now, anotherSeed) {
				t.Errorf("what was in use is not: %v", err)
			}
			if kept, err := secureenclave.TheSeedAt(dir, copied); err != nil || !bytes.Equal(kept, its) {
				t.Errorf("the copy is not kept: %v", err)
			}
		})
	}
}

func theIdentityDatabase(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sqlitedb.Open(filepath.Join(dir, "identity.db"), sqlitedb.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func writesInTheIdentityDatabase(t *testing.T, dir string) {
	t.Helper()
	db := theIdentityDatabase(t, dir)
	if _, err := db.Exec("CREATE TABLE written_since(x TEXT); INSERT INTO written_since VALUES ('y')"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// A device that had no root seed is told of none that would come back, and what is
// named to it ends the put-back.
func TestADeviceThatHadNoRootSeedGetsOutOfAPutBack(t *testing.T) {
	r := aRecoveryImportedAndNotRotated(t)
	stops := &disks{}
	stops.eachStep(t, r.device.recoveryService(), r.device.DataDir, func() bool { return true })
	if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	r.device.Stop()
	from := stops.at["put-back: no file written"]
	if isThere(filepath.Join(keptBy(t, from), "files", seedsFile)) {
		t.Fatal("the device had a root seed")
	}
	for name, inUse := range map[string][]byte{isDamaged: []byte("damaged"), isAnother: anotherSeed, isUnknown: anUnknownSeed, isMissing: nil} {
		for _, noRecord := range []bool{false, true} {
			t.Run(name+", record empty "+map[bool]string{true: "yes", false: "no"}[noRecord], func(t *testing.T) {
				dir := diskOf(t, from)
				at := filepath.Join(dir, seedsFile)
				var err error
				if inUse == nil {
					err = os.Remove(at)
				} else {
					err = os.WriteFile(at, inUse, 0o600)
				}
				if err == nil && noRecord {
					err = os.Truncate(filepath.Join(keptBy(t, dir), "record.json"), 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				s := r.startedOn(t, dir)
				if s.aPutBackIsUnfinished() {
					said := answers(s, http.MethodGet, "/api/contacts").Body.String()
					if strings.Contains(said, "puts back the root seed it had") && !strings.Contains(said, "if it had one") {
						t.Errorf("it is told of a root seed it never had: %s", said)
					}
					named := theWaysNamedIn(said)
					code, answer := r.asks(t, s, named[len(named)-1])
					if code != http.StatusOK && !(name == isUnknown && noRecord) { // that waits for the version named
						t.Fatalf("%s: %d %s", named, code, answer)
					}
					if code != http.StatusOK {
						if !strings.Contains(answer, "another version") && !strings.Contains(answer, "this build cannot open") || !isThere(at) {
							t.Errorf("the seed is there %t: %s", isThere(at), answer)
						}
						return
					}
				}
				if now, err := os.ReadFile(at); name == isAnother && (err != nil || len(now) == 0) {
					t.Errorf("a root seed that opens was removed, and none took its place: %v", err)
				}
			})
		}
	}
}

// A reset that stops at any of its steps is gone on with by the next start, or the
// next reset, and the device holds its own root seed after it.
func TestAResetCutOffAtAnyStepLosesNoSeed(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, copied := range []string{isSound, isAside} {
		for _, seed := range []string{isSound, isDamaged, isMissing, isAnother} {
			t.Run("seed "+seed+", copy "+copied, func(t *testing.T) {
				dir := diskOf(t, stops.at["put-back: no file written"])
				aStateOfThePutBack{seed: seed, copied: copied, databaseGone: true}.on(t, r, dir, its)
				s := r.startedOn(t, dir)
				if !s.aPutBackIsUnfinished() {
					t.Fatal("the start ended it, so no reset does")
				}
				in := &disks{}
				in.eachStep(t, s.recoveryService(), dir, func() bool { return true })
				if err := s.recoveryService().EndAtAReset(r.id, func() error {
					in.keep(t, "before the records go", dir)
					err := s.DataStore.ResetAll()
					in.keep(t, "the records gone", dir)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				holdsWhatWasIts(t, dir, its, "after the reset")
				s.Stop()
				if len(in.points) < 4 {
					t.Fatalf("stopped at %q", in.points)
				}
				for _, point := range in.points {
					again := diskOf(t, in.at[point])
					s := r.startedOn(t, again)
					if s.aPutBackIsUnfinished() {
						resets(t, s, http.StatusOK)
					}
					if seed == isAnother {
						nothingButTheSeedKeptIsLeft(t, s) // what was in use may be a seed
					} else {
						nothingOfTheRecoveryIsLeft(t, s)
					}
					holdsWhatWasIts(t, again, its, "after a stop at "+point)
					s.Stop()
				}
			})
		}
	}
}

// The activity log in use is damaged or gone while the program has it open, and is
// put back. What is logged after that is in it at the next start.
func TestWhatIsLoggedAfterADamagedLogIsPutBackIsKept(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a database a program has open is neither removed nor written over here")
	}
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	for how, spoil := range map[string]func(path string) error{
		"gone": os.Remove,
		"damaged": func(path string) error {
			info, err := os.Stat(path)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.WriteAt(bytes.Repeat([]byte("x"), int(info.Size())), 0)
			return err
		},
	} {
		for _, way := range []string{tryAgain, resetIt} {
			t.Run(how+", "+way, func(t *testing.T) {
				dir := diskOf(t, stops.at["put-back: no file written"])
				readable := cannotBeRead(t, filepath.Join(keptBy(t, dir), "identity.db"))
				s := r.startedOn(t, dir)
				if !s.aPutBackIsUnfinished() {
					t.Fatal("the start ended it")
				}
				if err := spoil(filepath.Join(dir, activitylog.FileName)); err != nil {
					t.Fatal(err)
				}
				readable()
				if code, answer := r.asks(t, s, way); code != http.StatusOK {
					t.Fatalf("%d %s", code, answer)
				}
				holdsItsOwnLog(t, s)
				logs(t, s, "afterwards", 3)
				s.Stop()
				s = r.startedOn(t, dir)
				holdsItsOwnLog(t, s)
				if n := rowsOf(t, s.ActivityLog.DB(), "afterwards"); n != 3 {
					t.Errorf("the log holds %d of the 3 rows written after it was put back", n)
				}
			})
		}
	}
}

// The root seed in use is damaged while a recovery that can be put back waits, and
// opens as another. The recovery can still be put back, since the copy takes its
// place, so nothing is written meanwhile in a log that would go with the database.
func TestNoOtherLogIsWrittenWhileADamagedSeedCanBeRepaired(t *testing.T) {
	r := aRecoveryImportedAndNotRotatedOn(t, func(t *testing.T, rl *relaytest.Relay) *CoreServer {
		s := aStartedDevice(t, rl)
		if w := handsOver(t, s); w.Code != http.StatusCreated {
			t.Fatal(w.Code, w.Body)
		}
		return s
	})
	its, err := secureenclave.LoadRootSeed(r.device.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	r.device.Stop()
	for name, repaired := range map[string]bool{"repaired by hand": true, "left as it is": false} {
		t.Run(name, func(t *testing.T) {
			dir := diskOf(t, r.device.DataDir)
			at := filepath.Join(dir, seedsFile)
			if err := os.WriteFile(at, anotherSeed, 0o600); err != nil {
				t.Fatal(err)
			}
			s := r.startedOn(t, dir, func(s *CoreServer) { stopsBeforeItsRotation(s) })
			written := false
			if err := s.recoveryService().KeepInAnotherLog(func() error { written = true; return nil }); err == nil || written {
				t.Errorf("an entry of another log is written, and may be taken away: %v", err)
			}
			if repaired {
				if err := os.WriteFile(at, its, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if w := abandons(t, s, r.id, local); w.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
			}
			if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, its) {
				t.Errorf("it does not hold its own root seed: %v", err)
			}
			if err := s.recoveryService().KeepInAnotherLog(func() error { written = true; return nil }); err != nil || !written {
				t.Errorf("once it has ended nothing is written: %v", err)
			}
		})
	}
}
