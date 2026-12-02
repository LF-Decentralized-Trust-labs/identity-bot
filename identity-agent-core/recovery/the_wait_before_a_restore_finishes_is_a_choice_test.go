package recovery

import (
	"testing"
	"time"
)

// startedFrom starts a recovery on svc from an archive the test words open.
func startedFrom(t *testing.T, svc *Service) *Session {
	t.Helper()
	archive := buildTestArchive(t, testMnemonic, nil)
	sess, err := svc.Start(StartRequest{ArchiveB64: encodeB64(archive), Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// By default a restore waits for nothing: it may be activated as soon as it
// has been started, and its session says so.
func TestARestoreMayBeFinishedAsSoonAsItIsStartedByDefault(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	if svc.LoadRestoreWait().Wait {
		t.Fatal("a restore waits unless somebody chose that it should")
	}
	sess := startedFrom(t, svc)
	if !sess.CanFinishNow || sess.CompleteAfter != sess.StartedAt || sess.CancelWindow != "0s" {
		t.Fatalf("a restore with no wait says it can finish %v, after %s, window %s",
			sess.CanFinishNow, sess.CompleteAfter, sess.CancelWindow)
	}
	if got, _ := svc.GetSession(sess.ID); !got.CanFinishNow {
		t.Fatal("read again, the session does not say it can finish now")
	}
	if listed := svc.InProgress(); len(listed) != 1 || !listed[0].CanFinishNow {
		t.Fatalf("the listed session does not say it can finish now: %+v", listed)
	}
	_, _ = svc.RecordRotation(sess.ID, RotationResult{AID: testRecoveryAID, NewPublicKey: "x", SequenceNumber: 1})
	activated, err := svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatalf("a restore with no wait was not activated at once: %v", err)
	}
	if activated.State != SessionActivated {
		t.Fatalf("state %s", activated.State)
	}
}

// With the wait chosen, a restore waits out today's window for its band, the
// longest where nothing measured the band, and says until when.
func TestWithTheWaitChosenARestoreWaitsOutItsWindow(t *testing.T) {
	dir := t.TempDir()
	if err := aServiceOnAPersonsDevice(dir, nil, nil).SaveRestoreWait(RestoreWait{Wait: true}); err != nil {
		t.Fatal(err)
	}
	// Kept across a restart: a new service reads what was chosen.
	svc := aServiceOnAPersonsDevice(dir, nil, nil)
	if !svc.LoadRestoreWait().Wait {
		t.Fatal("the choice to wait was not kept")
	}
	sess := startedFrom(t, svc)
	started, _ := time.Parse(time.RFC3339, sess.StartedAt)
	after, _ := time.Parse(time.RFC3339, sess.CompleteAfter)
	if sess.CanFinishNow || after.Sub(started) != CancelWindowForBand(BandUnknown) || sess.State != SessionPending {
		t.Fatalf("a restore that waits says it can finish %v, after %s, in state %s",
			sess.CanFinishNow, after.Sub(started), sess.State)
	}
	_, _ = svc.RecordRotation(sess.ID, RotationResult{AID: testRecoveryAID, NewPublicKey: "x", SequenceNumber: 1})
	if _, err := svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic}); err == nil {
		t.Fatal("a restore that waits was activated inside its window")
	} else if _, ok := err.(*ErrCancelWindowActive); !ok {
		t.Fatalf("expected ErrCancelWindowActive, got %T: %v", err, err)
	}
	svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	if got, _ := svc.GetSession(sess.ID); !got.CanFinishNow {
		t.Fatal("past its window the session does not say it can finish now")
	}
	if _, err := svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("past its window the restore was not activated: %v", err)
	}
}
