package recovery

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/sqlitedb"
	"identity-agent-core/store"
)

// A put-back reaches the file a restore wrote and no other, whatever its name
// holds, and whoever has another database open.
func TestAPutBackReachesTheFileItNames(t *testing.T) {
	names := []string{"ai-memory.db#x", "ai-memory.db%3Fx", "ai-memory%2Edb"}
	if runtime.GOOS != "windows" {
		names = append(names, "ai-memory.db?x", "identity.db?x")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			var live *sql.DB
			svc, id := aRestoreToAbandon(t, name, databaseBytes(t, ofTheArchive), func(dir string) {
				live = openStore(t, filepath.Join(dir, "ai-memory.db"), "of this device")
				t.Cleanup(func() { live.Close() })
			})
			says(t, live, "of this device")
			if err := svc.Abandon(id); err != nil {
				t.Fatal(err)
			}
			says(t, live, "of this device")
			if _, err := os.Stat(filepath.Join(svc.DataDir, name)); !os.IsNotExist(err) {
				t.Fatalf("what the restore made is left: %v", err)
			}
			nothingIsLeftOfTheArchive(t, svc)
			if _, err := svc.Store.GetIdentity(); err != nil {
				t.Fatalf("the identity database cannot be read: %v", err)
			}
		})
	}
}

// What was beside a database SQLite could not use is put back with it, and so
// is what was there with no database.
func TestWhatWasBesideADatabaseIsPutBack(t *testing.T) {
	for _, damaged := range []bool{true, false} {
		held := map[string]string{"notes-journal": "a file of the person's own", "notes-wal": "a log that still holds rows"}
		if damaged {
			held["notes"] = "SQLite format 3\x00 and nothing SQLite can read"
		}
		svc, id := aRestoreToAbandon(t, "notes", databaseBytes(t, ofTheArchive), func(dir string) {
			for name, body := range held {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
		if err := svc.Abandon(id); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"notes", "notes-wal", "notes-journal", "notes-shm"} {
			got, err := os.ReadFile(filepath.Join(svc.DataDir, name))
			if string(got) != held[name] || (held[name] == "") != os.IsNotExist(err) {
				t.Fatalf("%s is %q (%v), want %q", name, got, err, held[name])
			}
		}
		nothingIsLeftOfTheArchive(t, svc)
	}
}

// A database that is open where the archive has a file that is none is the same
// database after an abandon, for whoever has it open and whoever opens it next,
// with what they wrote in between.
func TestAnOpenDatabaseWhereTheArchiveHasAFileIsKept(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows moves no file that is open, so the restore stops before it writes there")
	}
	var live *sql.DB
	svc, id := aRestoreToAbandon(t, "ai-memory.db", []byte(ofTheArchive), func(dir string) {
		live = openStore(t, filepath.Join(dir, "ai-memory.db"), "of this device")
		t.Cleanup(func() { live.Close() })
	})
	if got, err := os.ReadFile(filepath.Join(svc.DataDir, "ai-memory.db")); err != nil || string(got) != ofTheArchive {
		t.Fatalf("the archive's file is not there: %q (%v)", got, err)
	}
	if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('meanwhile')`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('since')`); err != nil {
		t.Fatalf("whoever has it open cannot write to it: %v", err)
	}
	says(t, opened(t, filepath.Join(svc.DataDir, "ai-memory.db")), "of this device,meanwhile,since")
	nothingIsLeftOfTheArchive(t, svc)
}

// What was written to a database after it was put back stays when the put-back
// is asked again for what could not be put back the first time.
func TestAPutBackAskedAgainPutsBackOnlyWhatIsMissing(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	var live, log *sql.DB
	svc, id := aRestoreToAbandon(t, "ai-memory.db", databaseBytes(t, ofTheArchive), func(dir string) {
		live = openStore(t, filepath.Join(dir, "ai-memory.db"), "of this device")
		log = openStore(t, filepath.Join(dir, activitylog.FileName), "of this device")
		t.Cleanup(func() { live.Close(); log.Close() })
		if err := os.WriteFile(filepath.Join(dir, "backup_config.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := log.Exec(`INSERT INTO messages (body) VALUES (?)`, ofTheArchive); err != nil {
		t.Fatal(err)
	}
	identity := svc.Store.(*store.SQLiteStore).DB()
	if _, err := identity.Exec(`CREATE TRIGGER stops BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
		t.Fatal(err)
	}
	backup.RestoreWaitsForABusyDatabase = 2 * time.Second
	if err := svc.Abandon(id); err == nil {
		t.Fatal("put back while the identity database could not be")
	}
	if got, err := svc.GetSession(id); err != nil || got.CanFinishNow || got.PuttingBack != AbandonedByAnOwner {
		t.Fatalf("a recovery being put back is answered as %+v (%v)", got, err)
	}
	says(t, live, "of this device")
	if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('since')`); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Exec(`DROP TRIGGER stops`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	says(t, live, "of this device,since")
	// The activity log is put back last, whether or not the archive has one.
	says(t, log, "of this device")
	nothingIsLeftOfTheArchive(t, svc)
}

// Where something is back and that could not be written down, asking again does
// not put it back over what was written since.
func TestWhatIsBackIsNotPutBackAgainWhereThatWasNotWrittenDown(t *testing.T) {
	var live, log *sql.DB
	svc, id := aRestoreToAbandon(t, "ai-memory.db", databaseBytes(t, ofTheArchive), func(dir string) {
		live = openStore(t, filepath.Join(dir, "ai-memory.db"), "of this device")
		log = openStore(t, filepath.Join(dir, activitylog.FileName), "of this device")
		t.Cleanup(func() { live.Close(); log.Close() })
		if err := os.WriteFile(filepath.Join(dir, "backup_config.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	made := filepath.Join(svc.DataDir, "login_relationships.json") // taken away as the restore's
	kept := svc.beforeDir(id)
	record, err := os.ReadFile(filepath.Join(kept, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	// What is left can be written down no more: a folder is where it goes.
	replaced := false
	reload := svc.TheRootSeedChanged
	svc.TheRootSeedChanged = func() {
		if reload != nil {
			reload()
		}
		if !replaced { // before the activity log is put back
			replaced = true
			_ = os.Remove(filepath.Join(kept, "record.json"))
			_ = os.Mkdir(filepath.Join(kept, "record.json"), 0o700)
		}
	}
	if err := svc.Abandon(id); err == nil {
		t.Fatal("abandoned though what is left could not be written down")
	}
	// The record as it was before any of it was back.
	if err := os.Remove(filepath.Join(kept, "record.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kept, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*sql.DB{live, log} {
		says(t, db, "of this device")
		if _, err := db.Exec(`INSERT INTO messages (body) VALUES ('since')`); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Store.SaveContact(store.ContactRecord{AID: "ESince"}); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(svc.DataDir, "backup_config.json")
	if _, err := os.Stat(made); !os.IsNotExist(err) {
		t.Fatalf("what the restore made is not taken away: %v", err)
	}
	for path, body := range map[string]string{config: `{"since":true}`, made: `[]`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	says(t, live, "of this device,since")
	says(t, log, "of this device,since")
	if got, err := svc.Store.GetContact("ESince"); err != nil || got == nil {
		t.Errorf("a contact written since is %v (%v)", got, err)
	}
	if got, _ := os.ReadFile(made); string(got) != `[]` {
		t.Errorf("a file made since holds %q", got)
	}
	if got, _ := os.ReadFile(config); string(got) != `{"since":true}` {
		t.Errorf("a file written since holds %s", got)
	}
	nothingIsLeftOfTheArchive(t, svc)
}

// A database the restore made that keeps no write-ahead log, and that somebody
// has written to, is emptied and stays for them.
func TestADatabaseWithNoLogThatSomebodyUsesStays(t *testing.T) {
	for _, used := range []bool{true, false} {
		svc, id := aRestoreToAbandon(t, "store.db", databaseBytes(t, ofTheArchive), func(string) {})
		path := filepath.Join(svc.DataDir, "store.db")
		live, err := sql.Open("sqlite", sqlitedb.URI(path))
		if err != nil {
			t.Fatal(err)
		}
		defer live.Close()
		if used {
			if _, err := live.Exec(`INSERT INTO messages (body) VALUES (?)`, ofTheArchive); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.Abandon(id); err != nil {
			t.Fatal(err)
		}
		nothingIsLeftOfTheArchive(t, svc)
		if _, err := os.Stat(path); os.IsNotExist(err) == used {
			t.Fatalf("used %t: %v", used, err)
		}
		if used {
			if _, err := live.Exec(`CREATE TABLE messages (body TEXT); INSERT INTO messages (body) VALUES ('since')`); err != nil {
				t.Fatalf("whoever has it open cannot write to it: %v", err)
			}
		}
	}
}

// A recovery an earlier version saved as failed, with something of its own to
// put back, is under way again and is abandoned. One whose device has gone on to
// hold another recovery's identity is not, and that identity stays.
func TestARecoverySavedAsFailedIsPutBackOnlyWhereItIsItsOwn(t *testing.T) {
	for _, another := range []bool{false, true} {
		dir := t.TempDir()
		ds, err := store.NewSQLiteStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ds.Close() })
		svc := aServiceOnAPersonsDevice(dir, ds, nil)
		svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
		svc.RotateRestored = func(string, RotateWith) (*RotationResult, error) { return &RotationResult{}, nil }
		start := func() string {
			sess, err := svc.Start(StartRequest{Mnemonic: testMnemonic, ArchiveB64: base64.StdEncoding.EncodeToString(
				buildTestArchiveWith(t, testMnemonic, nil, map[string][]byte{backup.FileSectionPrefix + "note.txt": []byte(ofTheArchive)}))})
			if err != nil {
				t.Fatal(err)
			}
			return sess.ID
		}
		first := start()
		stop := errors.New("stopped here")
		svc.SetAsideWhatThisMachinesSeedMade = nil
		if err := svc.keepWhatTheImportReplaces(first, &checkedPayload{files: []fileSection{{rel: "note.txt"}}}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte(ofTheArchive), 0o600); err != nil {
			t.Fatal(err)
		}
		svc.mu.Lock()
		rec := svc.sessions[first]
		rec.Session.State, rec.Session.Error, rec.Session.FreshMachine, rec.Archive = SessionFailed, stop.Error(), true, nil
		svc.mu.Unlock()
		if err := svc.writeSession(rec); err != nil {
			t.Fatal(err)
		}
		if another {
			second := start()
			// The earlier version ended no other, so the first is out of sight
			// while the second finishes.
			svc.mu.Lock()
			delete(svc.sessions, first)
			svc.mu.Unlock()
			away := t.TempDir()
			for _, name := range []string{first + ".json", first + ".before"} {
				from, to := filepath.Join(svc.sessionsDir(), name), filepath.Join(away, name)
				if err := os.Rename(from, to); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := svc.Activate(second, ActivateRequest{Mnemonic: testMnemonic}); err != nil {
				t.Fatal(err)
			}
			if err := os.CopyFS(svc.sessionsDir(), os.DirFS(away)); err != nil {
				t.Fatal(err)
			}
		}
		started := aServiceOnAPersonsDevice(dir, ds, nil)
		if _, err := started.LoadSessions(); err != nil {
			t.Fatal(err)
		}
		got, err := started.GetSession(first)
		if err != nil || (got.State == SessionActivating) == another || got.CanFinishNow {
			t.Fatalf("another %t: brought back as %+v (%v)", another, got, err)
		}
		err = started.Abandon(first)
		held, herr := ds.GetIdentity()
		if herr != nil || (held != nil) != another || (err == nil) == another {
			t.Fatalf("another %t: abandoned with %v, and the device holds %+v (%v)", another, err, held, herr)
		}
		if _, err := os.Stat(filepath.Join(dir, "note.txt")); os.IsNotExist(err) == another {
			t.Fatalf("another %t: %v", another, err)
		}
	}
}

// A path the record names is inside the data directory, whichever list has it.
func TestEveryListOfARecordNamesPathsHere(t *testing.T) {
	for _, list := range []string{"existed", "created", "databases", "aside", "folders"} {
		svc, id := aRestoreToAbandon(t, "note.txt", []byte(ofTheArchive), func(string) {})
		if err := os.WriteFile(filepath.Join(svc.beforeDir(id), "record.json"),
			[]byte(`{"`+list+`":["../elsewhere"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := svc.Abandon(id); err == nil || !strings.Contains(err.Error(), "nothing was put back") {
			t.Fatalf("%s: %v", list, err)
		}
	}
}
