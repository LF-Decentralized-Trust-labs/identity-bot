package recovery

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestRotationMandatoryBeforeActivate(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	// Past the longest window. An agent with no assurance provider now waits
	// 72 hours rather than the minimum, because an unmeasured band is not a
	// reason to wait less.
	svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	archive := buildTestArchive(t, testMnemonic, nil)
	sess, err := svc.Start(StartRequest{
		ArchiveB64: encodeB64(archive),
		Mnemonic:   testMnemonic,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic})
	if err == nil {
		t.Fatal("activate without rotation must fail")
	}
	if _, ok := err.(*ErrRotationMandatory); !ok {
		t.Fatalf("expected ErrRotationMandatory, got %T: %v", err, err)
	}
}

func TestActivateAfterRotationWhenWindowElapsed(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	archive := buildTestArchive(t, testMnemonic, nil)
	sess, err := svc.Start(StartRequest{
		ArchiveB64: encodeB64(archive),
		Mnemonic:   testMnemonic,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.RecordRotation(sess.ID, RotationResult{
		AID:            testRecoveryAID,
		NewPublicKey:   "newpub",
		SequenceNumber: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	activated, err := svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if activated.State != SessionActivated {
		t.Fatalf("state %s", activated.State)
	}
}

func TestCancelWindowBlocksActivate(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	if err := svc.SaveRestoreWait(RestoreWait{Wait: true}); err != nil {
		t.Fatal(err)
	}
	archive := buildTestArchive(t, testMnemonic, nil)
	sess, err := svc.Start(StartRequest{
		ArchiveB64: encodeB64(archive),
		Mnemonic:   testMnemonic,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = svc.RecordRotation(sess.ID, RotationResult{AID: testRecoveryAID, NewPublicKey: "x", SequenceNumber: 1})

	_, err = svc.Activate(sess.ID, ActivateRequest{Mnemonic: testMnemonic})
	if err == nil {
		t.Fatal("activate during cancel window must fail")
	}
	if _, ok := err.(*ErrCancelWindowActive); !ok {
		t.Fatalf("expected ErrCancelWindowActive, got %T: %v", err, err)
	}
}

func TestCancelWindowMinimum24Hours(t *testing.T) {
	gate := NewCancelWindowGate(NewStubAuthProviderGate())
	start := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	complete, window, _, err := gate.Schedule(start)
	if err != nil {
		t.Fatal(err)
	}
	if window < MinCancelWindow {
		t.Fatalf("window %s below minimum", window)
	}
	if complete.Sub(start) < MinCancelWindow {
		t.Fatalf("complete-after %s too soon", complete.Sub(start))
	}
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
