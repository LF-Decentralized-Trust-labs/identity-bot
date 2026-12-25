package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/witness"
)

// aRecoveryWithTwoWitnesses is a person's backup, whose identity names bob and
// carol and needs both, and a new device of theirs with each witness behind a
// front that may stop taking events.
func aRecoveryWithTwoWitnesses(t *testing.T) (archive []byte, device *CoreServer, bob, carol *aWitnessThatMayStopTakingEvents) {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	b, c := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 2, nil, b, c)
	takesTheFounding(t, person, b, c)
	archive = aPersonsArchive(t, person)
	bob, carol = frontOf(t, b), frontOf(t, c)
	device = aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{b: bob.url, c: carol.url})
	return archive, device, bob, carol
}

// A recovery whose rotation one of two witnesses holds, where both must, is
// not abandoned: only this device sends that rotation to the other, and a
// later recovery would wait for it. Kept, it finishes once the other takes it.
func TestARecoveryIsNotAbandonedOnceItsRotationIsMade(t *testing.T) {
	archive, device, _, carol := aRecoveryWithTwoWitnesses(t)
	carol.closed.Store(true)
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "by 1 of the 2") {
		t.Fatalf("the recovery does not wait with one of two witnesses holding its rotation: %d %s", w.Code, w.Body)
	}
	id := theOnlySession(t, device).ID
	for _, restarted := range []bool{false, true} {
		if restarted {
			restartsItsRecoveryService(device)
		}
		if w := abandonsOnceItWaits(t, device, id); w.Code != http.StatusConflict ||
			!strings.Contains(w.Body.String(), "reached its recovery rotation") {
			t.Fatalf("abandoned with its rotation at one witness (restarted: %t): %d %s", restarted, w.Code, w.Body)
		}
	}
	carol.closed.Store(false)
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the recovery that was kept does not finish: %d %s", w.Code, w.Body)
	}
}

// stopsBeforeItsRotationIsRecorded begins the recovery of archive on device,
// which stops after its rotation is made and before the session says so.
func stopsBeforeItsRotationIsRecorded(t *testing.T, device *CoreServer, archive []byte) recovery.Session {
	t.Helper()
	svc := device.recoveryService()
	real := svc.RotateRestored
	svc.RotateRestored = func(aid string, with recovery.RotateWith) (*recovery.RotationResult, error) {
		if _, err := real(aid, with); err != nil {
			return nil, err
		}
		return nil, errors.New("stopped before it was recorded")
	}
	defer func() { svc.RotateRestored = real }()
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished, so its stop proves nothing")
	}
	sess := theOnlySession(t, device)
	if sess.RotationDone || sess.Stage != recovery.StageWritten {
		t.Fatalf("the session records the rotation, so this proves nothing: %+v", sess)
	}
	return sess
}

// Asked again after such a stop, a recovery still reads what its witnesses
// hold: the identity recovered on a second device meanwhile is taken up.
func TestARecoveryThatStoppedTakesUpWhatCameMeanwhile(t *testing.T) {
	archive, first, _, _ := aRecoveryWithTwoWitnesses(t)
	stopsBeforeItsRotationIsRecorded(t, first, archive)
	aid := first.thisIdentityAgentsIdentifier()
	second := aFreshPersonsDevice(t)
	w := restoreThrough(t, second, archive, sealTestMnemonic)
	for i := 0; i < 4 && w.Code != http.StatusOK; i++ {
		w = activateAgain(t, second, sealTestMnemonic)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("the second device does not recover: %d %s", w.Code, w.Body)
	}
	theirs, err := second.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	if w := activateAgain(t, first, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the first device does not go on: %d %s", w.Code, w.Body)
	}
	if ours, err := first.DataStore.GetEvents(aid); err != nil || len(ours) < len(theirs) {
		t.Fatalf("the first device holds %d events and the second %d: %v", len(ours), len(theirs), err)
	}
}

// aRivalOfItsRotation begins the recovery of an archive on a new device, up to
// where begin stops it with its rotation made, and has the other of its two
// witnesses take a different rotation of the identity at the same place.
func aRivalOfItsRotation(t *testing.T, begin func(device *CoreServer, archive []byte)) *CoreServer {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	b, c := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 2, nil, b, c)
	takesTheFounding(t, person, b, c)
	archive := aPersonsArchive(t, person)
	bob, carol := frontOf(t, b), frontOf(t, c)
	device := aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{b: bob.url, c: carol.url})
	carol.closed.Store(true)
	begin(device, archive)
	aid := person.thisIdentityAgentsIdentifier()
	keys, err := person.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	other := make([]byte, 32)
	other[0] = 9
	rotated, err := person.KeriDriver.RotateAid(aid, keys.Current, verkeyOf(other))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(rotated.RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.takes(t, aid, raw, rotated.Signatures[0]); err != nil {
		t.Fatal(err)
	}
	return device
}

// And another event at the place of its own rotation is said, not waited for.
func TestARecoveryThatStoppedSaysThatTheKeysWereUsed(t *testing.T) {
	device := aRivalOfItsRotation(t, func(device *CoreServer, archive []byte) {
		stopsBeforeItsRotationIsRecorded(t, device, archive)
	})
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), "is duplicitous at") {
		t.Fatalf("another event at the rotation's place is answered %d %s", w.Code, w.Body)
	}
	saysItCanDoNeither(t, device)
}

// Once the rotation is recorded, its receipts do not come while a witness holds
// that other event, and the recovery says that it can do neither.
func TestARecoveryWaitingForReceiptsSaysThatItCanDoNeither(t *testing.T) {
	device := aRivalOfItsRotation(t, func(device *CoreServer, archive []byte) {
		if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("the recovery does not wait for the second witness: %d %s", w.Code, w.Body)
		}
	})
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "another history") {
		t.Fatalf("another event at the rotation's place is answered %d %s", w.Code, w.Body)
	}
	saysItCanDoNeither(t, device)
}

// saysItCanDoNeither fails unless an abandon is refused, also after a restart,
// without sending the person to an activation that is refused too.
func saysItCanDoNeither(t *testing.T, device *CoreServer) {
	t.Helper()
	id := theOnlySession(t, device).ID
	for _, restarted := range []bool{false, true} {
		if restarted {
			restartsItsRecoveryService(device)
		}
		w := abandonsOnceItWaits(t, device, id)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), recovery.NeitherFinishedNorAbandoned) ||
			strings.Contains(w.Body.String(), "activate it again") {
			t.Fatalf("an abandon is answered (restarted: %t) %d %s", restarted, w.Code, w.Body)
		}
	}
}

// The same where the recovery stopped after its rotation was made and before
// that was recorded: the session does not say so, and the key log does.
func TestARecoveryIsNotAbandonedWhereOnlyItsKeyLogShowsTheRotation(t *testing.T) {
	archive, device, _, carol := aRecoveryWithTwoWitnesses(t)
	carol.closed.Store(true)
	sess := stopsBeforeItsRotationIsRecorded(t, device, archive)
	if w := abandonsOnceItWaits(t, device, sess.ID); w.Code != http.StatusConflict {
		t.Fatalf("abandoned with its rotation made and not recorded: %d %s", w.Code, w.Body)
	}
	// Asked again while no witness can be found, it waits: it is never told to
	// abandon what it may not.
	at := witness.BootstrapPool()
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
	if w := activateAgain(t, device, sealTestMnemonic); strings.Contains(w.Body.String(), "Abandon it") {
		t.Fatalf("told to abandon a recovery whose rotation is made: %d %s", w.Code, w.Body)
	}
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return at })
	carol.closed.Store(false)
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the recovery that was kept does not finish: %d %s", w.Code, w.Body)
	}
}

// stopsBeforeItsRotation keeps a recovery on device from making its rotation,
// until what it returns is called.
func stopsBeforeItsRotation(device *CoreServer) (goesOn func()) {
	svc := device.recoveryService()
	real := svc.RotateRestored
	svc.RotateRestored = func(string, recovery.RotateWith) (*recovery.RotationResult, error) {
		return nil, errors.New("not made")
	}
	return func() { svc.RotateRestored = real }
}

// What real witnesses gave a recovery is told from what was made here: it is
// abandoned with the events they gave, and not once another one follows them.
func TestWhatTheWitnessesGaveIsAbandonedWithTheRecovery(t *testing.T) {
	for _, here := range []bool{false, true} {
		t.Run(map[bool]string{false: "theirs alone", true: "and one made here"}[here], func(t *testing.T) {
			seedwraptest.ThisMachineCanProtectASeed(t)
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			bob := startPeer(t, "bob")
			person := aPersonWitnessedBy(t, bob)
			archive := aPersonsArchive(t, person)
			aid := person.thisIdentityAgentsIdentifier()
			for _, d := range []string{"one", "two"} {
				raw, sig := interacts(t, person, d)
				if err := bob.takes(t, aid, raw, sig); err != nil {
					t.Fatal(err)
				}
			}
			device := aFreshPersonsDevice(t)
			pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
			stopsBeforeItsRotation(device)
			if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
				t.Fatal("the recovery did not stop before its rotation")
			}
			events, err := device.DataStore.GetEvents(aid)
			if err != nil || len(events) != 3 {
				t.Fatalf("%d events after two were taken, want 3 (%v)", len(events), err)
			}
			if here {
				last := events[2]
				last.SequenceNumber++
				last.EventJSON = strings.Replace(last.EventJSON, `"d":"`, `"d":"Ehere`, 1)
				if err := device.DataStore.SaveEvent(last); err != nil {
					t.Fatal(err)
				}
			}
			w := abandonsOnceItWaits(t, device, theOnlySession(t, device).ID)
			held, err := device.DataStore.GetIdentity()
			if err != nil {
				t.Fatal(err)
			}
			if (w.Code == http.StatusOK) == here || (held != nil) != here {
				t.Errorf("abandon answers %d %s, and the identity is held: %t", w.Code, w.Body, held != nil)
			}
		})
	}
}

// Before its rotation is made a recovery is abandoned, no activation starts
// while it is put back, and the same backup is recovered again afterwards.
func TestARecoveryAbandonedBeforeItsRotationIsDoneAgain(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	svc := device.recoveryService()
	goesOn, putBack := stopsBeforeItsRotation(device), svc.TheRestoreWasPutBack
	meanwhile := ""
	svc.TheRestoreWasPutBack = func(id string) {
		if putBack != nil {
			putBack(id)
		}
		meanwhile = activateAgain(t, device, sealTestMnemonic).Body.String()
	}
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	if w := abandonsOnceItWaits(t, device, theOnlySession(t, device).ID); w.Code != http.StatusOK {
		t.Fatalf("a recovery that made no rotation was not abandoned: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(meanwhile, "being put back") {
		t.Fatalf("an activation while it was put back answered %s", meanwhile)
	}
	theStoreIsEmpty(t, device)
	goesOn()
	svc.TheRestoreWasPutBack = putBack
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
	}
}
