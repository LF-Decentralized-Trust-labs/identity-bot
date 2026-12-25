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

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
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
	bob    *peerAgent // the witness itself
	backup []byte
}

func aRecoveryImportedAndNotRotated(t *testing.T) *anImportedRecovery {
	t.Helper()
	return aRecoveryImportedAndNotRotatedOn(t, aStartedDevice)
}

// aRecoveryImportedAndNotRotatedOn is the same on the device made makes.
func aRecoveryImportedAndNotRotatedOn(t *testing.T, made func(*testing.T, *relaytest.Relay) *CoreServer) *anImportedRecovery {
	t.Helper()
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	r := &anImportedRecovery{rl: rl, front: frontOf(t, bob), bob: bob}
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	logs(t, old, "of_the_copy", 1)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")

	r.backup = archive
	r.device = made(t, rl)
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
	return starts(t, dir, devicekind.PersonsDevice, func(s *CoreServer) {
		s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
		for _, do := range beforeItStarts {
			do(s)
		}
	})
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
// seed's file is removed. The start finishes the abandon, so the recovery is never
// activated from what is left.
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

	s := r.startedOn(t, disk) // finishes the put-back
	if held := s.recoveryService().InProgress(); len(held) != 0 {
		t.Fatalf("the recovery is still held with %v gone: %v", gone, held)
	}
	nothingWasMadeOn(t, s)
	if lists := whatItLists(t, s); !maps.Equal(lists, r.listed) {
		t.Errorf("it lists %v, and listed %v", lists, r.listed)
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
			signed := aRotationSignedOn(t, r.device)
			svc := r.device.recoveryService()
			hold := svc.HoldTheLists
			asked := false
			svc.HoldTheLists = func() func() {
				if !finished {
					panic("stopped")
				}
				if !asked { // the second time the database is back
					asked = true
					noKeyChangeIsRecordedOn(t, r.device, signed)
				}
				return hold()
			}
			if !finished {
				func() {
					defer func() { _ = recover() }()
					_ = svc.Abandon(r.id)
				}()
				svc.HoldTheLists = hold
				noKeyChangeIsRecordedOn(t, r.device, signed)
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

// aRotationSignedOn is a rotation s signed before the put-back, and did not
// record. From then on it signs none.
func aRotationSignedOn(t *testing.T, s *CoreServer) *drivers.DriverRotationResponse {
	t.Helper()
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	keys, err := s.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	made, err := s.rotateCarryingTheCommitment(s.thisIdentityAgentsIdentifier(), keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	return made
}

func noKeyChangeIsRecordedOn(t *testing.T, s *CoreServer, made *drivers.DriverRotationResponse) {
	t.Helper()
	own, err := s.DataStore.GetIdentity()
	if err != nil || own == nil {
		t.Error("the identity is gone before the question", err)
		return
	}
	before, _ := s.DataStore.GetEvents(own.AID)
	// By the router, and by the route itself for a request that was let in just
	// before the put-back began.
	refused := func(route string, itself http.HandlerFunc, body any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		for by, h := range map[string]http.Handler{"the router": s.buildRouter(), "the route itself": itself} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, ownerRequest(http.MethodPost, route, bytes.NewReader(raw), s))
			if w.Code != http.StatusConflict || codeOfTheAnswer(w) != recovery.CodeAnotherRecoveryIsUnderWay {
				t.Errorf("%s, by %s, while a recovery is put back answers %d %s", route, by, w.Code, w.Body)
			}
		}
		if err := s.reloadIdentityIntoDriver(); err != nil {
			t.Error(err)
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
	refused("/api/rotation", s.handleRotation, map[string]string{"name": own.AID, "new_public_key": made.NewPublicKey, "new_next_public_key": keys.Next})
	event, _ := json.Marshal(made.RotationEvent)
	refused("/api/store/event", s.handleStoreEvent, store.EventRecord{AID: made.AID, SequenceNumber: made.SequenceNumber, EventType: "rot",
		EventJSON: string(event), PublicKey: made.NewPublicKey, NextKeyDigest: made.NewNextKeyDigest,
		RawBytesB64: made.RawBytesB64, Signatures: made.Signatures, CesrSignature: made.Signatures[0]})
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Error(err)
	}
	refused("/api/events/commit", s.handleCommitEvent, map[string]any{"name": own.AID, "raw_b64": made.RawBytesB64, "sigs": made.Signatures})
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
