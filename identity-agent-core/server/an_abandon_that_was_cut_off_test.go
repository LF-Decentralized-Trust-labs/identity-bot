package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/devicekind"
	"identity-agent-core/recovery"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/store"
)

// A recovery by the words, imported on a person's new device and stopped before
// its rotation. The device kept a log of its own before.
type anImportedRecovery struct {
	rl     *relaytest.Relay
	device *CoreServer
	id     string // its session
	listed map[string]string
	front  *aWitnessThatMayStopTakingEvents
}

func aRecoveryImportedAndNotRotated(t *testing.T) *anImportedRecovery {
	t.Helper()
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	r := &anImportedRecovery{rl: rl, front: frontOf(t, bob)}
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	logs(t, old, "of_the_copy", 1)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")

	r.device = aStartedDevice(t, rl)
	r.listed = whatItLists(t, r.device)
	logs(t, r.device, "of_this_device", 1)
	pointTheBootstrapPoolAt(t, bob.witnessKey, r.front.url)
	stopsBeforeItsRotation(r.device)
	if w := restoreThrough(t, r.device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	r.id = theOnlySession(t, r.device).ID
	return r
}

// startedOn is a start on a copied disk.
func (r *anImportedRecovery) startedOn(t *testing.T, dir string, beforeItStarts ...func(*CoreServer)) *CoreServer {
	t.Helper()
	s, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.PersonsDevice})
	if err != nil {
		t.Fatal(err)
	}
	s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
	for _, do := range beforeItStarts {
		do(s)
	}
	started := make(chan error, 1)
	go func() { started <- s.Start() }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the start does not end")
	}
	t.Cleanup(s.Stop)
	return s
}

func (r *anImportedRecovery) isAsItBegan(t *testing.T, s *CoreServer) {
	t.Helper()
	nothingWasMadeOn(t, s)
	if lists := whatItLists(t, s); !maps.Equal(lists, r.listed) {
		t.Errorf("it lists %v, and listed %v", lists, r.listed)
	}
	if rowsOf(t, s.ActivityLog.DB(), "of_this_device") != 1 || rowsOf(t, s.ActivityLog.DB(), "of_the_copy") != 0 {
		t.Error("its activity log is not its own")
	}
}

func diskOf(t *testing.T, dir string) (to string) {
	t.Helper()
	var err error
	for range 20 { // a running device may rename a file as it is copied
		to = filepath.Join(t.TempDir(), filepath.Base(dir))
		if err = os.CopyFS(to, os.DirFS(dir)); err == nil {
			return to
		}
	}
	t.Error(err)
	return to
}

func keptBy(t *testing.T, dir string) string {
	t.Helper()
	found, _ := filepath.Glob(filepath.Join(dir, "recovery_sessions", "*.before"))
	if len(found) != 1 {
		t.Fatalf("kept by an import: %v", found)
	}
	return found[0]
}

func logs(t *testing.T, s *CoreServer, table string, n int) {
	t.Helper()
	db := s.ActivityLog.DB()
	if _, err := db.Exec("CREATE TABLE " + table + "(x TEXT)"); err != nil {
		t.Fatal(err)
	}
	for range n {
		if _, err := db.Exec("INSERT INTO " + table + " VALUES (hex(randomblob(400)))"); err != nil {
			t.Fatal(err)
		}
	}
}

func rowsOf(t *testing.T, db *sql.DB, table string) (n int) {
	t.Helper()
	if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil && !strings.Contains(err.Error(), "no such table") {
		t.Fatal(err)
	}
	return n
}

// The device stops part-way through an abandon, just before the root
// seed's file is removed, and starts. Whatever the person asks next, the
// recovery never finishes from what is left.
func TestAnAbandonCutOffIsNeverActivatedFromWhatIsLeft(t *testing.T) {
	r := aRecoveryImportedAndNotRotated(t)
	var disk string
	svc := r.device.recoveryService()
	hold := svc.HoldTheLists
	svc.HoldTheLists = func() func() { // held first as the put-back begins to write files
		if disk == "" {
			disk = diskOf(t, r.device.DataDir)
		}
		return hold()
	}
	if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	raw, err := os.ReadFile(filepath.Join(keptBy(t, disk), "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record struct{ Created []string }
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	var gone []string
	for _, rel := range record.Created { // not all of them: the root seed's file is reached later
		if strings.HasPrefix(rel, "secureenclave") {
			break
		}
		if err := os.Remove(filepath.Join(disk, rel)); err == nil {
			gone = append(gone, rel)
		}
	}
	if len(gone) == 0 {
		t.Fatal("no file is gone, so this proves nothing")
	}

	s := r.startedOn(t, disk)
	if len(s.recoveryService().InProgress()) == 0 { // the start finished the put-back
		nothingWasMadeOn(t, s)
		lists := whatItLists(t, s)
		// Published identifiers the start loaded before it put back stay in
		// memory until the next start.
		delete(lists, "minted")
		if !maps.Equal(lists, r.listed) {
			t.Errorf("it lists %v, and listed %v", lists, r.listed)
		}
		return
	}
	if w := activateAgain(t, s, sealTestMnemonic); w.Code == http.StatusOK {
		t.Errorf("activated with %v gone; it lists %v", gone, whatItLists(t, s))
	}
}

// A put-back that fails, with no stop, is only put back from then on.
func TestAPutBackThatFailedIsAskedForAgainAndNotActivated(t *testing.T) {
	r := aRecoveryImportedAndNotRotated(t)
	db := filepath.Join(keptBy(t, r.device.DataDir), "identity.db")
	if err := os.Chmod(db, 0); err != nil {
		t.Fatal(err)
	}
	if w := abandons(t, r.device, r.id, local); w.Code == http.StatusOK {
		t.Fatal("abandoned without what it kept")
	}
	if w := activateAgain(t, r.device, sealTestMnemonic); w.Code != http.StatusConflict {
		t.Errorf("part-way through a put-back, activating answers %d %s", w.Code, w.Body)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		t.Fatal(err)
	}
	if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
		t.Fatalf("not abandoned once it can be: %d %s", w.Code, w.Body)
	}
	r.isAsItBegan(t, r.device)
}

// A key change is refused with the code a front end keys on, by each route that
// records one, while a recovery is put back and while its put-back is not
// finished. Nothing of it is recorded, and the abandon then finishes.
func TestAKeyChangeWhileARecoveryIsPutBackIsRefusedByItsCode(t *testing.T) {
	for _, finished := range []bool{true, false} {
		t.Run(fmt.Sprintf("the put-back finishes %t", finished), func(t *testing.T) {
			r := aRecoveryImportedAndNotRotated(t)
			svc := r.device.recoveryService()
			hold := svc.HoldTheLists
			asked := false
			svc.HoldTheLists = func() func() {
				if !finished {
					panic("stopped")
				}
				if !asked { // the second time the database is back
					asked = true
					noKeyChangeIsRecordedOn(t, r.device)
				}
				return hold()
			}
			if !finished {
				func() {
					defer func() { _ = recover() }()
					_ = svc.Abandon(r.id)
				}()
				svc.HoldTheLists = hold
				noKeyChangeIsRecordedOn(t, r.device)
				asked = true
			}
			if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
			}
			if !asked {
				t.Fatal("nothing was asked while it was put back")
			}
			r.isAsItBegan(t, r.device)
		})
	}
}

func noKeyChangeIsRecordedOn(t *testing.T, s *CoreServer) {
	t.Helper()
	own, err := s.DataStore.GetIdentity()
	if err != nil || own == nil {
		t.Error("the identity is gone before the question", err)
		return
	}
	before, _ := s.DataStore.GetEvents(own.AID)
	refused := func(route string, body any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, ownerRequest(http.MethodPost, route, bytes.NewReader(raw), s))
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != recovery.CodeAnotherRecoveryIsUnderWay {
			t.Errorf("%s while a recovery is put back answers %d %s", route, w.Code, w.Body)
		}
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Error(err)
	}
	keys, err := s.ownRotationKeys()
	if err != nil {
		t.Error(err)
		return
	}
	refused("/api/rotation", map[string]string{"name": own.AID, "new_public_key": keys.Current, "new_next_public_key": keys.Next})
	made, err := s.rotateCarryingTheCommitment(own.AID, keys.Current, keys.Next)
	if err != nil {
		t.Error(err)
		return
	}
	event, _ := json.Marshal(made.RotationEvent)
	refused("/api/store/event", store.EventRecord{AID: made.AID, SequenceNumber: made.SequenceNumber, EventType: "rot",
		EventJSON: string(event), PublicKey: made.NewPublicKey, NextKeyDigest: made.NewNextKeyDigest,
		RawBytesB64: made.RawBytesB64, Signatures: made.Signatures, CesrSignature: made.Signatures[0]})
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Error(err)
	}
	refused("/api/events/commit", map[string]any{"name": own.AID, "raw_b64": made.RawBytesB64, "sigs": made.Signatures})
	if after, _ := s.DataStore.GetEvents(own.AID); len(after) != len(before) {
		t.Errorf("the key log grew from %d to %d events", len(before), len(after))
	}
}

// What the activity log is given after a put-back is on disk once the
// log is checkpointed, for a device that stops and for one that is cut off.
func TestWhatTheLogIsGivenAfterAPutBackIsKept(t *testing.T) {
	r := aRecoveryImportedAndNotRotated(t)
	if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	r.isAsItBegan(t, r.device)
	logs(t, r.device, "afterwards", 300)
	var busy, frames, moved int
	if err := r.device.ActivityLog.DB().QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &moved); err != nil || busy != 0 {
		t.Fatalf("the log was not checkpointed: %v, busy %d", err, busy)
	}
	cut := diskOf(t, r.device.DataDir)
	r.device.Stop()
	for when, dir := range map[string]string{"stopped": r.device.DataDir, "cut off": cut} {
		db, err := sql.Open("sqlite", filepath.Join(dir, "activity.db"))
		if err != nil {
			t.Fatal(err)
		}
		if n := rowsOf(t, db, "afterwards"); n != 300 {
			t.Errorf("%s: the log on disk holds %d of the 300 rows written after the put-back", when, n)
		}
		db.Close()
	}
}
