package recovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/sqlitedb"
	"identity-agent-core/store"
)

// anActivation is a recovery waited out and ready to activate, on a machine
// with a store, whose Identity Agent holds the restored identity's key.
type anActivation struct {
	// onAMachine is that the device is a machine that waits to be owned, and
	// not a person's device.
	onAMachine bool
	dir        string
	store      *store.SQLiteStore
	session    string
	// rotations counts the rotations made, and failRotation, when set, is
	// returned by the next one: before the rotation is made, or after it is
	// made and before it is recorded, as rotationLands says.
	rotations     atomic.Int32
	failRotation  error
	rotationLands bool
	// receipted is what the witnesses answer.
	receipted atomic.Bool
	// hold, when set, keeps a rotation waiting until it is closed.
	hold chan struct{}
}

func anActivationReady(t *testing.T) *anActivation {
	t.Helper()
	dir := t.TempDir()
	ds, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	t.Cleanup(func() { ds.Close() })
	archive := buildTestArchive(t, testMnemonic, nil)
	a := &anActivation{dir: dir, store: ds}
	a.receipted.Store(true)
	svc := a.service(t)
	sess, err := svc.Start(StartRequest{ArchiveB64: base64.StdEncoding.EncodeToString(archive), Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	a.session = sess.ID
	return a
}

// service is the recovery service as the Identity Agent makes it, reading
// the sessions on disk, as it does after a restart.
func (a *anActivation) service(t *testing.T) *Service {
	t.Helper()
	svc := aServiceOnAPersonsDevice(a.dir, a.store, nil)
	if a.onAMachine {
		svc = aServiceOnAMachine(t, a.dir, a.store, nil)
	}
	if _, err := svc.LoadSessions(); err != nil {
		t.Fatal(err)
	}
	svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	svc.RotateRestored = func(aid string) (*RotationResult, error) {
		if a.hold != nil {
			<-a.hold
		}
		if err := a.failRotation; err != nil && !a.rotationLands {
			a.failRotation = nil
			return nil, err
		}
		a.rotations.Add(1)
		if err := a.store.SaveEvent(store.EventRecord{AID: aid, SequenceNumber: 1, EventType: "rot",
			PublicKey: "DArotated", EventJSON: `{"t":"rot","p":"` + testRecoveryAID + `","d":"Erotated","s":"1"}`}); err != nil {
			return nil, err
		}
		if err := a.failRotation; err != nil {
			a.failRotation = nil
			return nil, err
		}
		return &RotationResult{AID: aid, NewPublicKey: "DArotated", SequenceNumber: 1}, nil
	}
	svc.RotationReceipted = func(string) (bool, string, error) {
		return a.receipted.Load(), "the witness has not receipted it", nil
	}
	return svc
}

func (a *anActivation) activate(svc *Service) (*Session, error) {
	return svc.Activate(a.session, ActivateRequest{Mnemonic: testMnemonic})
}

// somethingDoneSince marks the restored identity as the restored machine
// would change it after the import, so a second import would show.
func (a *anActivation) somethingDoneSince(t *testing.T) {
	t.Helper()
	id, err := a.store.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("the identity was not restored: %v", err)
	}
	id.EventCount = 99
	if err := a.store.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
}

func (a *anActivation) notImportedAgain(t *testing.T) {
	t.Helper()
	if id, _ := a.store.GetIdentity(); id == nil || id.EventCount != 99 {
		t.Fatalf("the archive was imported again over the restored identity: %+v", id)
	}
}

// Stopped after the import and before the rotation: the next activation, by
// a service that read the session from disk, rotates and does not import
// again.
func TestAnActivationStoppedAfterTheImportResumesAtTheRotation(t *testing.T) {
	a := anActivationReady(t)
	a.failRotation = errors.New("stopped")
	if _, err := a.activate(a.service(t)); err == nil {
		t.Fatal("the first activation did not stop")
	}
	a.somethingDoneSince(t)
	sess, err := a.activate(a.service(t))
	if err != nil {
		t.Fatalf("resuming: %v", err)
	}
	a.notImportedAgain(t)
	if sess.State != SessionActivated || !sess.RotationDone || a.rotations.Load() != 1 {
		t.Fatalf("resumed to %+v with %d rotations", sess, a.rotations.Load())
	}
}

// Stopped after the rotation was made and before it was recorded: the next
// activation finds it in the key log and does not rotate again.
func TestAnActivationStoppedAfterItsRotationDoesNotRotateAgain(t *testing.T) {
	a := anActivationReady(t)
	a.failRotation, a.rotationLands = errors.New("stopped"), true
	if _, err := a.activate(a.service(t)); err == nil {
		t.Fatal("the first activation did not stop")
	}
	a.somethingDoneSince(t)
	if _, err := a.activate(a.service(t)); err != nil {
		t.Fatalf("resuming: %v", err)
	}
	a.notImportedAgain(t)
	if n := a.rotations.Load(); n != 1 {
		t.Fatalf("%d rotations, want 1", n)
	}
}

// Waiting for the witnesses' receipts, the session is on disk at its rotation:
// after a restart the next activation only asks the witnesses again.
func TestAnActivationWaitingForReceiptsResumesThere(t *testing.T) {
	a := anActivationReady(t)
	a.receipted.Store(false)
	_, err := a.activate(a.service(t))
	var waiting *ErrWaitingForWitnesses
	if !errors.As(err, &waiting) {
		t.Fatalf("not waiting for the receipts: %v", err)
	}
	a.somethingDoneSince(t)
	a.receipted.Store(true)
	sess, err := a.activate(a.service(t))
	if err != nil || sess.State != SessionActivated {
		t.Fatalf("resuming: %+v %v", sess, err)
	}
	a.notImportedAgain(t)
	if n := a.rotations.Load(); n != 1 {
		t.Fatalf("%d rotations, want 1", n)
	}
}

// Two activations at once: the second is refused while the first runs, and
// the first finishes with one import and one rotation.
func TestTwoActivationsAtOnceAreOne(t *testing.T) {
	a := anActivationReady(t)
	a.hold = make(chan struct{})
	svc := a.service(t)
	var wg sync.WaitGroup
	var first error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, first = a.activate(svc)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		svc.mu.Lock()
		running := svc.activating[a.session]
		svc.mu.Unlock()
		if running || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := a.activate(svc); !errors.Is(err, ErrActivationInProgress) {
		t.Fatalf("a second activation was not refused: %v", err)
	}
	close(a.hold)
	wg.Wait()
	if first != nil {
		t.Fatalf("the first activation: %v", first)
	}
	if n := a.rotations.Load(); n != 1 {
		t.Fatalf("%d rotations, want 1", n)
	}
}

// stoppedDuringTheImport is an activation that stopped part way through the
// import, after the files and the seed were written: the session is on disk
// as activating, at no stage.
func stoppedDuringTheImport(t *testing.T) *anActivation {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	defer func(was time.Duration) { backup.RestoreWaitsForABusyDatabase = was }(backup.RestoreWaitsForABusyDatabase)
	backup.RestoreWaitsForABusyDatabase = 200 * time.Millisecond
	a := anActivationReady(t)
	// An Identity Agent with owners, whose archive carries a machine's own
	// seed, restored onto a machine.
	a.onAMachine = true
	keys, _ := json.Marshal([]string{sealKeyOf(t, testMnemonic)})
	archive := buildTestArchiveWith(t, testMnemonic, nil, map[string][]byte{
		"root_seed": bytes.Repeat([]byte{9}, 64), backup.SealRecipientsSection: keys,
		backup.FileSectionPrefix + "ai-memory.db": databaseBytes(t, "from the archive"),
	})
	svc := a.service(t)
	sess, err := svc.Start(StartRequest{ArchiveB64: base64.StdEncoding.EncodeToString(archive), Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	a.session = sess.ID

	// An add-on's store, held by a writer, so the import stops part way.
	live, err := sqlitedb.Open(filepath.Join(a.dir, "ai-memory.db"), sqlitedb.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := live.Exec(`CREATE TABLE messages (body TEXT)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	writer, err := live.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, `BEGIN IMMEDIATE; INSERT INTO messages (body) VALUES ('mid-write')`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.activate(svc); err == nil {
		t.Fatal("the activation did not stop")
	}
	_, _ = writer.ExecContext(ctx, `ROLLBACK`)
	writer.Close()
	live.Close()
	return a
}

// A recovery that stopped during its import may have written the identity in
// part. It cannot be cancelled then, after a restart either, since a cancel
// would leave it so; activating again finishes it.
func TestARecoveryStoppedDuringItsImportCannotBeCancelled(t *testing.T) {
	a := stoppedDuringTheImport(t)
	restarted := a.service(t)
	if _, err := restarted.Cancel(a.session); err == nil {
		t.Fatal("a recovery stopped during its import was cancelled")
	}
	if sess, err := a.activate(restarted); err != nil || sess.State != SessionActivated {
		t.Fatalf("activating again did not finish it: %+v %v", sess, err)
	}
}

// A session being activated, or waiting for the identity's witnesses, is
// never forgotten as abandoned, however long it has been since it was written.
func TestASessionBeingActivatedIsNeverForgottenAsAbandoned(t *testing.T) {
	a := stoppedDuringTheImport(t)
	path := filepath.Join(a.dir, "recovery_sessions", a.session+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p persistedSession
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p.WrittenAt = time.Now().Add(-2 * sessionMaxAge).UTC().Format(time.RFC3339)
	raw, _ = json.Marshal(p)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	svc := a.service(t)
	if n := svc.ForgetExpiredSessions(); n != 0 {
		t.Fatalf("%d sessions forgotten", n)
	}
	if _, err := svc.GetSession(a.session); err != nil {
		t.Fatalf("the session was not loaded: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the session was removed: %v", err)
	}
}

// What an import replaced is kept only while the restore can be abandoned: a
// finished restore leaves no copy of it on disk.
func TestAFinishedRestoreKeepsNoCopyOfWhatItReplaced(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	a := anActivationReady(t)
	svc := a.service(t)
	if _, err := a.activate(svc); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(svc.beforeDir(a.session)); !os.IsNotExist(err) {
		t.Fatalf("the copy of what the import replaced was left: %v", err)
	}
}
