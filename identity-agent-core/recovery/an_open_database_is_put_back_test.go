package recovery

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/sqlitedb"
	"identity-agent-core/store"
)

// ofTheArchive marks what only the restored person's archive holds.
const ofTheArchive = "written on the restored person's device"

// aRestoreToAbandon is a restore of an archive that carries the database body
// under name, stopped before its rotation, on a device begin has prepared.
func aRestoreToAbandon(t *testing.T, name string, body []byte, begin func(dir string)) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	ds, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ds.Close() })
	begin(dir)
	svc := aServiceOnAPersonsDevice(dir, ds, nil)
	svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	svc.RotateRestored = func(string, RotateWith) (*RotationResult, error) { return nil, errors.New("not made") }
	archive := buildTestArchiveWith(t, testMnemonic,
		[]ContactPairwiseExpectation{{ContactRecord: store.ContactRecord{AID: "EContact", Alias: ofTheArchive}}},
		map[string][]byte{backup.FileSectionPrefix + name: body})
	sess, err := svc.Start(StartRequest{ArchiveB64: base64.StdEncoding.EncodeToString(archive), Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic}); err == nil {
		t.Fatal("the restore finished, so there is nothing to abandon")
	}
	if len(whereItSays(t, dir, ofTheArchive)) == 0 {
		t.Fatal("the restore wrote nothing of the archive, so this proves nothing")
	}
	return svc, sess.ID
}

// whereItSays are the files under dir that hold text anywhere in them.
func whereItSays(t *testing.T, dir, text string) (found []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if bytes.Contains(raw, []byte(text)) {
			rel, _ := filepath.Rel(dir, path)
			found = append(found, rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func says(t *testing.T, db *sql.DB, want string) {
	t.Helper()
	var got sql.NullString
	if err := db.QueryRow(`SELECT group_concat(body) FROM messages`).Scan(&got); err != nil || got.String != want {
		t.Fatalf("the database reads %q (%v), want %q", got.String, err, want)
	}
}

func opened(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sqlitedb.Open(path, sqlitedb.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func nothingIsLeftOfTheArchive(t *testing.T, svc *Service) {
	t.Helper()
	if at := whereItSays(t, svc.DataDir, ofTheArchive); len(at) != 0 {
		t.Fatalf("the restored person's data is left in %v", at)
	}
}

// A database that is open while a restore runs holds after an abandon what it
// held before, for whoever has it open and whoever opens it next, and nothing
// on disk holds the archive's. Whichever database it is: the restore finds it by
// what the archive carries, an older archive's name for the activity log too.
func TestADatabaseThatIsOpenIsPutBack(t *testing.T) {
	for section, name := range map[string]string{
		"ai-memory.db":             "ai-memory.db",
		"add-on/kept without.name": "add-on/kept without.name",
		activitylog.FileName:       activitylog.FileName,
		activitylog.LegacyFileName: activitylog.FileName,
	} {
		t.Run(section, func(t *testing.T) {
			var live *sql.DB
			svc, id := aRestoreToAbandon(t, section, databaseBytes(t, ofTheArchive), func(dir string) {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
					t.Fatal(err)
				}
				live = openStore(t, filepath.Join(dir, name), "of this device")
				t.Cleanup(func() { live.Close() })
			})
			says(t, live, ofTheArchive)
			if err := svc.Abandon(id); err != nil {
				t.Fatal(err)
			}
			says(t, live, "of this device")
			nothingIsLeftOfTheArchive(t, svc)
			if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('since')`); err != nil {
				t.Fatalf("whoever has it open cannot write to it: %v", err)
			}
			says(t, opened(t, filepath.Join(svc.DataDir, name)), "of this device,since")
		})
	}
}

// A database opened and still empty when the restore began is empty again.
func TestAnEmptyDatabaseThatIsOpenIsPutBack(t *testing.T) {
	var live *sql.DB
	svc, id := aRestoreToAbandon(t, "ai-memory.db", databaseBytes(t, ofTheArchive), func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "ai-memory.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if live, err = sql.Open("sqlite", filepath.Join(dir, "ai-memory.db")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { live.Close() })
	})
	says(t, live, ofTheArchive)
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	holdsNoTable(t, live)
	nothingIsLeftOfTheArchive(t, svc)
}

func holdsNoTable(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := -1
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("%d tables (%v), want none", tables, err)
	}
}

// A database the restore made is removed with every file and folder it made for
// it. One somebody has open by then is emptied and stays, for them to go on
// with, on every system alike.
func TestADatabaseTheRestoreMadeIsTakenAway(t *testing.T) {
	for _, isOpen := range []bool{false, true} {
		svc, id := aRestoreToAbandon(t, "add-on/kept/store.db", databaseBytes(t, ofTheArchive), func(string) {})
		path := filepath.Join(svc.DataDir, "add-on", "kept", "store.db")
		live := opened(t, path)
		if _, err := live.Exec(`INSERT INTO messages (body) VALUES (?)`, ofTheArchive); err != nil {
			t.Fatal(err)
		}
		if !isOpen {
			live.Close()
		}
		if err := svc.Abandon(id); err != nil {
			t.Fatal(err)
		}
		nothingIsLeftOfTheArchive(t, svc)
		if !isOpen {
			if _, err := os.Stat(filepath.Join(svc.DataDir, "add-on")); !os.IsNotExist(err) {
				t.Fatalf("what the restore made is left: %v", err)
			}
			continue
		}
		holdsNoTable(t, live)
		if _, err := live.Exec(`CREATE TABLE messages (body TEXT); INSERT INTO messages (body) VALUES ('since')`); err != nil {
			t.Fatal(err)
		}
		live.Close()
		says(t, opened(t, path), "since")
	}
}

// A database SQLite could not use before the restore is as it was.
func TestADamagedDatabaseIsPutBackAsItWas(t *testing.T) {
	damaged := []byte("SQLite format 3\x00 and then nothing SQLite can read")
	svc, id := aRestoreToAbandon(t, "ai-memory.db", databaseBytes(t, ofTheArchive), func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "ai-memory.db"), damaged, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(svc.DataDir, "ai-memory.db")); err != nil || !bytes.Equal(got, damaged) {
		t.Fatalf("the damaged database is not as it was: %q (%v)", got, err)
	}
	nothingIsLeftOfTheArchive(t, svc)
}

// A database that is busy for longer than a put-back waits stops nothing else
// from being put back, and the next start finishes it.
func TestAPutBackABusyDatabaseStopsIsFinished(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	for _, writing := range []bool{true, false} {
		var live *sql.DB
		svc, id := aRestoreToAbandon(t, "ai-memory.db", databaseBytes(t, ofTheArchive), func(dir string) {
			live = openStore(t, filepath.Join(dir, "ai-memory.db"), "of this device")
			t.Cleanup(func() { live.Close() })
		})
		backup.RestoreWaitsForABusyDatabase = 200 * time.Millisecond
		// A writer keeps it from being written, and a reader keeps what the
		// restore wrote from leaving the disk.
		held, err := live.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if writing {
			_, err = held.Exec(`INSERT INTO messages (body) VALUES ('at that moment')`)
		} else {
			err = held.QueryRow(`SELECT body FROM messages`).Scan(new(string))
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Abandon(id); err == nil || !strings.Contains(err.Error(), "ai-memory.db") {
			t.Fatalf("put back while somebody was using the database (writing: %t): %v", writing, err)
		}
		if held, err := svc.Store.GetIdentity(); err != nil || held != nil {
			t.Fatalf("the busy database kept the identity from being put back: %+v %v", held, err)
		}
		if err := held.Rollback(); err != nil {
			t.Fatal(err)
		}
		started := aServiceOnAPersonsDevice(svc.DataDir, svc.Store, nil)
		if _, err := started.LoadSessions(); err != nil {
			t.Fatal(err)
		}
		if _, marked := started.PuttingBack()[id]; !marked {
			t.Fatal("the next start does not know of the put-back")
		}
		if err := started.Abandon(id); err != nil {
			t.Fatal(err)
		}
		says(t, live, "of this device")
		nothingIsLeftOfTheArchive(t, started)
	}
}

// A restore that stopped with a database moved aside and nothing written in its
// place yet leaves that database in its place, whichever way the restore ends.
func TestADatabaseMovedAsideIsNeverLost(t *testing.T) {
	const name = "ai-memory.db"
	svc, id := aRestoreToAbandon(t, name, []byte(ofTheArchive), func(dir string) {
		if err := openStore(t, filepath.Join(dir, name), "of this device").Close(); err != nil {
			t.Fatal(err)
		}
	})
	path := filepath.Join(svc.DataDir, name)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := svc.endSession(id); err != nil {
		t.Fatal(err)
	}
	says(t, opened(t, path), "of this device")
}

// The same where only the log beside it was moved yet, with rows in it that the
// database itself does not hold.
func TestTheLogOfADatabaseMovedAsideIsNeverLost(t *testing.T) {
	const name = "ai-memory.db"
	inUse := t.TempDir()
	svc, id := aRestoreToAbandon(t, name, []byte(ofTheArchive), func(dir string) {
		live := openStore(t, filepath.Join(dir, name), "of this device")
		if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('in the log')`); err != nil {
			t.Fatal(err)
		}
		// As a program that stopped leaves it.
		if err := os.CopyFS(inUse, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		if err := live.Close(); err != nil {
			t.Fatal(err)
		}
	})
	path, aside := filepath.Join(svc.DataDir, name), filepath.Join(svc.beforeDir(id), "aside")
	if err := os.RemoveAll(aside); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(aside, 0o700); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{name: path, name + "-wal": filepath.Join(aside, name+"-wal")} {
		body, err := os.ReadFile(filepath.Join(inUse, from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.endSession(id); err != nil {
		t.Fatal(err)
	}
	says(t, opened(t, path), "of this device,in the log")
}

// Where somebody reads a database for so long that only its log could not be
// emptied, it is back: asked again, what was written since stays.
func TestADatabaseReadWhileItIsPutBackKeepsWhatIsWrittenSince(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	for _, name := range []string{"ai-memory.db", activitylog.FileName} {
		t.Run(name, func(t *testing.T) {
			var live *sql.DB
			svc, id := aRestoreToAbandon(t, name, databaseBytes(t, ofTheArchive), func(dir string) {
				live = openStore(t, filepath.Join(dir, name), "of this device")
				t.Cleanup(func() { live.Close() })
			})
			backup.RestoreWaitsForABusyDatabase = 300 * time.Millisecond
			reader, err := live.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.QueryRow(`SELECT body FROM messages`).Scan(new(string)); err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err == nil {
				t.Fatal("the log of a database somebody reads was emptied")
			}
			if err := reader.Rollback(); err != nil {
				t.Fatal(err)
			}
			says(t, live, "of this device")
			if _, err := live.Exec(`INSERT INTO messages (body) VALUES ('since')`); err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err != nil {
				t.Fatal(err)
			}
			says(t, live, "of this device,since")
			nothingIsLeftOfTheArchive(t, svc)
		})
	}
}

// The same for a database the restore made: it is emptied once, and stays with
// what somebody writes to it from then on.
func TestADatabaseTheRestoreMadeIsEmptiedOnce(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	for _, name := range []string{"ai-memory.db", activitylog.FileName} {
		t.Run(name, func(t *testing.T) {
			svc, id := aRestoreToAbandon(t, name, databaseBytes(t, ofTheArchive), func(string) {})
			backup.RestoreWaitsForABusyDatabase = 300 * time.Millisecond
			live := opened(t, filepath.Join(svc.DataDir, name))
			if _, err := live.Exec(`PRAGMA journal_mode = WAL`); err != nil {
				t.Fatal(err)
			}
			reader, err := live.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.QueryRow(`SELECT body FROM messages`).Scan(new(string)); err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err == nil {
				t.Fatal("the log of a database somebody reads was emptied")
			}
			if err := reader.Rollback(); err != nil {
				t.Fatal(err)
			}
			if _, err := live.Exec(`CREATE TABLE messages (body TEXT); INSERT INTO messages VALUES ('since')`); err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err != nil {
				t.Fatal(err)
			}
			says(t, live, "since")
			nothingIsLeftOfTheArchive(t, svc)
		})
	}
}

// An emptied database that is gone when the put-back is asked for again does not
// keep it from ending.
func TestAnEmptiedDatabaseThatIsGoneEndsThePutBack(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	for _, gone := range []string{"alone", "with its folder"} {
		t.Run(gone, func(t *testing.T) {
			const name = "add-on/kept.db"
			svc, id := aRestoreToAbandon(t, name, databaseBytes(t, ofTheArchive), func(string) {})
			backup.RestoreWaitsForABusyDatabase = 300 * time.Millisecond
			path := filepath.Join(svc.DataDir, name)
			live := opened(t, path)
			if _, err := live.Exec(`PRAGMA journal_mode = WAL`); err != nil {
				t.Fatal(err)
			}
			reader, err := live.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.QueryRow(`SELECT body FROM messages`).Scan(new(string)); err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err == nil {
				t.Fatal("the log of a database somebody reads was emptied")
			}
			if err := reader.Rollback(); err != nil {
				t.Fatal(err)
			}
			live.Close()
			if gone == "alone" {
				err = os.Remove(path)
			} else {
				err = os.RemoveAll(filepath.Dir(path))
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Abandon(id); err != nil {
				t.Fatal(err)
			}
			nothingIsLeftOfTheArchive(t, svc)
		})
	}
}

// A database whose log cannot be moved with it stays where it was, whole.
func TestADatabaseIsMovedWithItsLogOrNotAtAll(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "aside.db"), filepath.Join(dir, "back.db")
	for _, suffix := range []string{"", "-wal"} {
		if err := os.WriteFile(from+suffix, []byte("of this device"+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refused := errors.New("refused")
	err := moveTheDatabase(from, to, func(a, b string) error {
		if a == from+"-wal" {
			return refused
		}
		return os.Rename(a, b)
	})
	if !errors.Is(err, refused) {
		t.Fatalf("got %v, want the refusal", err)
	}
	if _, err := os.Lstat(to); !os.IsNotExist(err) {
		t.Fatalf("the database is moved without its log: %v", err)
	}
	if err := moveTheDatabase(from, to, os.Rename); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal"} {
		if got, err := os.ReadFile(to + suffix); err != nil || string(got) != "of this device"+suffix {
			t.Errorf("%q holds %q (%v)", suffix, got, err)
		}
	}
}

// Where the way back fails too, the log of the database is still there when the
// put-back is asked for again.
func TestADatabaseThatCannotGoBackKeepsItsLog(t *testing.T) {
	data := t.TempDir()
	dir := filepath.Join(data, "kept")
	aside, path := filepath.Join(dir, "aside", "kept.db"), filepath.Join(data, "kept.db")
	if err := os.MkdirAll(filepath.Dir(aside), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.WriteFile(aside+suffix, []byte("of this device"+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refused := errors.New("refused")
	err := moveTheDatabase(aside, path, func(from, to string) error {
		if from == aside+"-shm" || from == path+"-wal" {
			return refused
		}
		return os.Rename(from, to)
	})
	if !errors.Is(err, refused) {
		t.Fatalf("got %v, want the refusal", err)
	}
	if err := (&Service{DataDir: data}).moveBack(dir, "kept.db"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if got, err := os.ReadFile(path + suffix); err != nil || string(got) != "of this device"+suffix {
			t.Errorf("%q holds %q (%v)", suffix, got, err)
		}
	}
}

// What is beside a database SQLite cannot read is put back after it, also where
// the first try finds the path in use.
func TestWhatWasBesideADatabaseSurvivesABusyFirstTry(t *testing.T) {
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	held := map[string]string{"notes": "SQLite format 3\x00 and nothing SQLite can read", "notes-wal": "a log that still holds rows"}
	svc, id := aRestoreToAbandon(t, "notes", databaseBytes(t, ofTheArchive), func(dir string) {
		for name, body := range held {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	backup.RestoreWaitsForABusyDatabase = 300 * time.Millisecond
	live, err := sql.Open("sqlite", filepath.Join(svc.DataDir, "notes"))
	if err != nil {
		t.Fatal(err)
	}
	live.SetMaxOpenConns(1)
	if _, err := live.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Abandon(id); err == nil {
		t.Fatal("put back over a database in use")
	}
	if _, err := live.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	for name, want := range held {
		if got, err := os.ReadFile(filepath.Join(svc.DataDir, name)); string(got) != want {
			t.Errorf("%s holds %q (%v)", name, got, err)
		}
	}
}
