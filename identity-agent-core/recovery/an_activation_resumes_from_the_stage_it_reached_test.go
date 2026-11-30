package recovery

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/store"
)

// anActivation is a recovery waited out and ready to activate, on a machine
// with a store, whose Identity Agent holds the restored identity's key.
type anActivation struct {
	dir     string
	store   *store.SQLiteStore
	session string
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
	events, _ := json.Marshal([]store.EventRecord{{AID: "EtestRecoveryAID", SequenceNumber: 0, EventType: "icp",
		EventJSON: `{"t":"icp","d":"EtestRecoveryAID","s":"0"}`}})
	archive := buildTestArchiveWith(t, testMnemonic, nil, map[string][]byte{"kel_events": events})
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
	svc := NewService(a.dir, a.store, nil)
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
			PublicKey: "DArotated", EventJSON: `{"t":"rot","p":"EtestRecoveryAID","d":"Erotated","s":"1"}`}); err != nil {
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
