package server

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/backup"
	"identity-agent-core/endpoint"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// A machine that stops while its restore waits past the import, at stage
// written or rotated, carries it on when it starts again and goes live; it
// proves nothing as the identity until then.
func TestARestartPastTheImportCarriesOnToLive(t *testing.T) {
	for _, receipts := range []bool{false, true} {
		name := map[bool]string{false: "written", true: "rotated"}[receipts]
		t.Run(name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.founded.srv.Close()
			id, _ := stoppedAt(t, w, receipts)
			if st := w.proofAnswers(t); st != http.StatusServiceUnavailable {
				t.Fatalf("a proof before the restart answered %d", st)
			}
			// The test waits for the restart's own work, not the stopped one.
			var made atomic.Bool
			setFor(t, aRestoredIdentityMadeItsFirstArchive, func(*backup.ExportResult) { made.Store(true) })
			w.restartedFresh(t)
			if st := w.proofAnswers(t); st != http.StatusServiceUnavailable && st != http.StatusOK {
				t.Fatalf("a proof right after the restart answered %d", st)
			}
			if state, c := w.settledLive(t, id); state != restoreStateLive {
				t.Fatalf("after the restart the restore ended %s (%s)", state, c)
			}
			afterAPass(t, "the restored identity made its first archive", func() bool { return made.Load() })
			if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
				jsonOf(map[string]string{"exchange_id": id}))); st != http.StatusOK || out["state"] != restoreStateLive {
				t.Fatalf("outcome: %d %v", st, out)
			}
		})
	}
}

// listing is every file under dir but the store's and the activity log's own,
// by its digest. Those two are databases, which are the same where they hold
// the same (rowCounts, everyRow) however their files are laid out.
func listing(dir string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if name := filepath.Base(rel); strings.HasPrefix(name, "identity.db") || strings.HasPrefix(name, activitylog.FileName) {
			return nil
		}
		raw, _ := os.ReadFile(p)
		out[rel] = fmt.Sprintf("%x", sha256.Sum256(raw))
		return nil
	})
	return out
}

// everyRow is all that the database db holds: how each table and index is made,
// and every row of every table, in order.
func everyRow(t *testing.T, db *sql.DB) []string {
	t.Helper()
	var out []string
	read := func(from, query string) {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatalf("read %s: %v", from, err)
		}
		defer rows.Close()
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			row, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range row {
				into[i] = &row[i]
			}
			if err := rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s: %v", from, row))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	read("sqlite_master", `SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name`)
	var tables []string
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	for _, name := range tables {
		read(name, fmt.Sprintf(`SELECT * FROM %q ORDER BY 1`, name))
	}
	return out
}

// rowCounts is how many rows each table of s's store holds.
func rowCounts(t *testing.T, s *CoreServer) map[string]int {
	t.Helper()
	db := s.DataStore.(*store.SQLiteStore).DB()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		names = append(names, n)
	}
	rows.Close()
	out := map[string]int{}
	for _, n := range names {
		var c int
		if db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %q`, n)).Scan(&c) == nil {
			out[n] = c
		}
	}
	return out
}

// A restore refused after its rotation reached the witness leaves the machine
// as it began, files and rows alike, but for the ended exchange's record. The
// witness keeps the rotation (ADR-029 Amendment 8, limit 13), and the restore
// begun again from the same archive goes live from it.
func TestARestoreRefusedAfterItsRotationLeavesTheRotationAndIsBegunAgain(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	prev := restoreReceiptsWait.get()
	setFor(t, restoreReceiptsWait, 300*time.Millisecond)
	svc := w.fresh.recoveryService()
	real := svc.RotationReceipted
	svc.RotationReceipted = func(aid string) (bool, string, error) {
		_, _, _ = real(aid) // the rotation reaches the witness
		return false, "not yet", nil
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	files, rows := listing(w.fresh.DataDir), rowCounts(t, w.fresh)
	recorded := everyRow(t, w.fresh.ActivityLog.DB())
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateRefused {
		t.Fatalf("the first restore ended %s (%s)", state, c)
	}
	after := listing(w.fresh.DataDir)
	for name, digest := range files {
		if after[name] != digest {
			t.Errorf("the refused restore changed or removed %s", name)
		}
	}
	for name := range after {
		if _, ok := files[name]; !ok && name != restoredKeySaltFile {
			t.Errorf("the refused restore left %s", name)
		}
	}
	if now := everyRow(t, w.fresh.ActivityLog.DB()); !slices.Equal(now, recorded) {
		t.Errorf("the refused restore left the activity log holding\n%s\nwant\n%s",
			strings.Join(now, "\n"), strings.Join(recorded, "\n"))
	}
	// Except the salt of the key its rotation named for this machine, which
	// the witness holds: the restore begun again signs with it.
	if _, ok := after[restoredKeySaltFile]; !ok {
		t.Error("the refused restore did not keep the salt of the key its rotation named")
	}
	for table, n := range rowCounts(t, w.fresh) {
		if table == "sqlite_sequence" {
			continue // the counters of autoincrement keys, which never go back
		}
		want := rows[table]
		if table == "founding_exchanges" {
			want++
		}
		if n != want {
			t.Errorf("the refused restore left %d rows in %s, want %d", n, table, want)
		}
	}
	if held := w.wit.holds(t, w.aid); len(held) != 2 {
		t.Fatalf("the witness holds %d events, want the inception and the refused restore's rotation", len(held))
	}

	restoreReceiptsWait.set(prev)
	svc.RotationReceipted = real
	code, id = w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore begun again ended %s (%s)", state, c)
	}
}

// A device that holds no address for the identity, or no record of it at
// all, cannot ask whether it still runs: the person must say it has stopped
// before the approval goes. Once live, the device learns it and records where
// the identity now runs.
func TestADeviceWithNoAddressForTheIdentityLearnsLive(t *testing.T) {
	for _, mode := range []string{"no record", "no address"} {
		t.Run(mode, func(t *testing.T) {
			w := aCheckOfABackup(t)
			w.founded.srv.Close()
			db := w.owner.DataStore.(*store.SQLiteStore).DB()
			q := `DELETE FROM adopted_agents WHERE aid = ?`
			if mode == "no address" {
				q = `UPDATE adopted_agents SET url = '' WHERE aid = ?`
			}
			if _, err := db.Exec(q, w.aid); err != nil {
				t.Fatal(err)
			}
			w.told(t, store.ExchangeKindRestoreIdentity)
			code, id := w.begun(t)
			st, consent := w.looked(t, code)
			if st != http.StatusOK || consent["running_not_checked"] != true {
				t.Fatalf("look: %d %v", st, consent)
			}
			lookID := consent["look_id"].(string)
			if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
				jsonOf(map[string]string{"look_id": lookID}))); st != http.StatusUnprocessableEntity || out["code"] != "stop_not_confirmed" {
				t.Fatalf("an approval without the person saying the identity stopped: %d %v", st, out)
			}
			if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
				jsonOf(map[string]any{"look_id": lookID, "identity_stopped": true}))); st != http.StatusAccepted {
				t.Fatalf("approve: %d %v", st, out)
			}
			if state, c := w.settledLive(t, id); state != restoreStateLive {
				t.Fatalf("the restore ended %s (%s)", state, c)
			}
			st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
				jsonOf(map[string]string{"exchange_id": id})))
			if st != http.StatusOK || out["state"] != restoreStateLive {
				t.Fatalf("the machine is live and the device answers %d %v", st, out)
			}
			if got := w.owner.recordedAddressOf(w.aid); got != w.freshSrv.URL {
				t.Fatalf("the device records the identity at %q, want %q", got, w.freshSrv.URL)
			}
		})
	}
}

// A device that restarted after it approved still learns the outcome: what
// it approved is kept on its disk, not only in memory.
func TestADeviceThatRestartedLearnsTheOutcome(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	restoreLooksOf.Delete(w.owner) // nothing held in memory
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
		jsonOf(map[string]string{"exchange_id": id}))); st != http.StatusOK || out["state"] != restoreStateLive {
		t.Fatalf("after a restart the device answers %d %v", st, out)
	}
	if got := w.owner.recordedAddressOf(w.aid); got != w.freshSrv.URL {
		t.Fatalf("the device records the identity at %q, want %q", got, w.freshSrv.URL)
	}
}

// Once live, the restored identity's address is published, signed by the
// identity: its witness holds a record naming the new machine's origin.
func TestTheRestoredIdentitysAddressIsPublished(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	held, err := w.wit.peer.store.GetEndpointRecords(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range held {
		if origin, _ := h.Record["origin"].(string); origin == w.freshSrv.URL {
			return
		}
	}
	t.Fatalf("the witness holds %d address records of the identity, none naming %s", len(held), w.freshSrv.URL)
}

// The device moves its record of the identity only once the new address
// proves the identity's key: a machine that answers live and proves nothing
// there leaves the record where it was.
func TestTheDeviceMovesNothingUntilTheNewAddressProvesTheKey(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	was := w.owner.recordedAddressOf(w.aid)
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	// The machine stops knowing it is reached at its origin, so it proves
	// nothing there.
	w.fresh.EndpointService = endpoint.New(nil, 1)
	st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome",
		jsonOf(map[string]string{"exchange_id": id})))
	if st != http.StatusOK || out["state"] != restoreStateRestoring {
		t.Fatalf("a live answer with no proof at the address: %d %v", st, out)
	}
	if got := w.owner.recordedAddressOf(w.aid); got != was {
		t.Fatalf("the device moved its record to %q with no proof there", got)
	}
}

// An approval of a restore that goes live naming a tip of the identity's log
// its witnesses do not hold is refused by the machine's own reading of the
// witnesses, before anything is imported.
func TestARestoreApprovedFromAnotherTipIsRefusedBeforeTheImport(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("look: %d %v", st, consent)
	}
	look := w.owner.takeLook(consent["look_id"].(string))
	look.witnessed.SAID = "EAnEventTheWitnessesDoNotHold000000000000000"
	body, err := w.owner.sealAndSign(look)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("a correctly signed approval was not taken: %d %v", st, out)
	}
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != "log_not_as_approved" {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if _, held := w.fresh.recoveryService().Stage(recovery.SessionIDFor(id)); held {
		t.Fatal("a restore refused before the import has a session")
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held != nil {
		t.Fatal("a restore refused before the import left an identity")
	}
}

// A machine that has come to hold an identity by the time a restore is
// approved takes no restore: it is refused before anything is written, and
// what it holds is left alone.
func TestAMachineThatHoldsAnIdentityTakesNoRestore(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	if err := store.RecordAFixtureIdentity(w.fresh.DataStore, store.IdentityState{AID: "EAnIdentityAlreadyHere0000000000000000000000"}); err != nil {
		t.Fatal(err)
	}
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != "machine_holds_an_identity" {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if held, _ := w.fresh.DataStore.GetIdentity(); held == nil || held.AID != "EAnIdentityAlreadyHere0000000000000000000000" {
		t.Fatalf("what the machine held was not left alone: %+v", held)
	}
}
