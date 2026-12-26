package recovery

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

const (
	oneRecovery     = "00000000-0000-4000-8000-00000000000a"
	anotherRecovery = "00000000-0000-4000-8000-00000000000b"
)

// aRecoveryThatIsToFinish is a device whose recovery has made its rotation, as rec says
// it, and has only its finish left. The device makes its identity's key in a way of its
// own, so no root seed is shown to be the identity's by the key it makes.
func aRecoveryThatIsToFinish(t *testing.T, rec sessionRecord) *aDevice {
	t.Helper()
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	const key = "DAKeyThatNoRootSeedHereMakes0000000000000000"
	if err := store.RecordAFixtureIdentity(d.store, store.IdentityState{AID: testRecoveryAID, PublicKey: key, KeyGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	for n, kind := range []string{"icp", "rot"} {
		if err := d.store.SaveEvent(store.EventRecord{AID: testRecoveryAID, SequenceNumber: n, EventType: kind, PublicKey: key,
			EventJSON: fmt.Sprintf(`{"t":%q,"k":[%q],"s":"%d","d":"E%d"}`, kind, key, n, n)}); err != nil {
			t.Fatal(err)
		}
	}
	rec.Session = Session{ID: oneRecovery, State: SessionActivating, Stage: StageRotated, FreshMachine: true, IdentityAID: testRecoveryAID, RotationDone: true}
	if err := d.svc.writeSession(&rec); err != nil {
		t.Fatal(err)
	}
	return d
}

func holdsInUse(t *testing.T, d *aDevice, seed []byte) {
	t.Helper()
	if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || !bytes.Equal(now, seed) {
		t.Errorf("the seed in use is not the one that is to be: %v", err)
	}
}

// The recovery's own seed is in use and opens. It is known by its mark, or by being in use
// in a session from before that was recorded, whose identity's key the front end holds. So
// all that was kept goes.
func TestAFinishKnowsTheRecoverysOwnSeedWithoutItsKey(t *testing.T) {
	had, own := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 64)
	for name, wrote := range map[string]*whatTheRestoreWrote{"by its mark": {Seed: seedMark(own)}, "in a session from before": nil} {
		t.Run(name, func(t *testing.T) {
			d := aRecoveryThatIsToFinish(t, sessionRecord{Wrote: wrote, SeedBefore: seedMark(had)})
			writes(t, filepath.Join(d.svc.beforeDir(oneRecovery), whereTheSeedIsKept), had)
			writes(t, filepath.Join(d.dir, theSeedsFile), own)
			d.starts(t)
			d.svc.KeyIsElsewhere = func() bool { return wrote == nil }
			if err := d.activates(oneRecovery); err != nil {
				t.Fatal(err)
			}
			holdsInUse(t, d, own)
			if _, err := os.Lstat(d.svc.beforeDir(oneRecovery)); !os.IsNotExist(err) {
				t.Errorf("what was kept stays: %v", err)
			}
		})
	}
}

// The seed in use is damaged, and the only sound copy of the recovery's own is one that
// another recovery kept, from which it was once taken away on purpose. The recovery wrote
// it again since, so that copy takes its place.
func TestAFinishTakesACopyThatWasOnceTakenAwayElsewhere(t *testing.T) {
	own := bytes.Repeat([]byte{8}, 64)
	d := aRecoveryThatIsToFinish(t, sessionRecord{Wrote: &whatTheRestoreWrote{Seed: seedMark(own)}})
	other := &sessionRecord{Session: Session{ID: anotherRecovery, State: SessionActivating, Stage: StageWritten, FreshMachine: true, IdentityAID: testRecoveryAID},
		Wrote: &whatTheRestoreWrote{Seed: seedMark(own)}, SeedBefore: seedMark(own), SeedTaken: true}
	if err := d.svc.writeSession(other); err != nil {
		t.Fatal(err)
	}
	writes(t, filepath.Join(d.svc.beforeDir(anotherRecovery), whereTheSeedIsKept), own)
	writes(t, filepath.Join(d.dir, theSeedsFile), []byte("damaged"))
	d.starts(t)
	if err := d.activates(oneRecovery); err != nil {
		t.Fatal(err)
	}
	holdsInUse(t, d, own)
}

// An earlier attempt was refused and kept the only copy of the root seed the device had.
// A new attempt does not remove it, and says what to do.
func TestANewAttemptDoesNotRemoveTheOnlyCopyOfASeed(t *testing.T) {
	had := bytes.Repeat([]byte{7}, 64)
	d := aDeviceToRecoverOnto(t)
	id := d.begins(t)
	dir := d.svc.beforeDir(id)
	copied := filepath.Join(dir, whereTheSeedIsKept)
	writes(t, copied, had)
	if err := (&whatTheImportReplaced{Existed: []string{theSeedsFile}}).writeTo(dir); err != nil {
		t.Fatal(err)
	}
	if err := d.activates(id); err == nil || !strings.Contains(err.Error(), "cancel it, and recover again") {
		t.Errorf("the new attempt answers %v", err)
	}
	if now, err := os.ReadFile(copied); err != nil || !bytes.Equal(now, had) {
		t.Errorf("the only copy is gone: %v", err)
	}
}

// What a recovery kept cannot be looked at now. That does not say that it kept nothing, so
// it may still be put back, and nothing is written in another key log meanwhile.
func TestARecoveryWhoseFolderCannotBeReadMayStillBePutBack(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, 4)
	d.starts(t)
	written := func() (did bool) {
		_ = d.svc.KeepInAnotherLog(func() error { did = true; return nil })
		return did
	}
	if written() {
		t.Fatal("this recovery cannot be put back, so this proves nothing")
	}
	readable := nobodyMayRead(t, d.svc.beforeDir(id))
	if written() {
		t.Error("an entry a put-back would take away is written")
	}
	readable()
}

// A session that has ended left the recovery's own seed set aside, and the one the device
// had is in use. The recovery's was put back on purpose, so nothing of it stays.
func TestTheRecoverysSeedThatWasSetAsideGoes(t *testing.T) {
	had, wrote := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 64)
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	dir := d.svc.beforeDir(oneRecovery)
	writes(t, filepath.Join(dir, whereSeedsAreSetAside, "1", filepath.Base(theSeedsFile)), wrote)
	writes(t, whereItIsSaidWhatIsLeft(dir), []byte(`{"seed_before":"`+seedMark(had)+`","wrote":"`+seedMark(wrote)+`"}`))
	writes(t, filepath.Join(d.dir, theSeedsFile), had)
	d.svc.PutBackASeedThatWasLeft()
	holdsInUse(t, d, had)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("the recovery's own seed stays: %v", err)
	}
}

// A folder that may hold a root seed cannot be looked at. The start says so and names it.
func TestAFolderOfSeedsThatCannotBeReadIsNamedInTheLog(t *testing.T) {
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	dir := d.svc.beforeDir(oneRecovery)
	writes(t, whereItIsSaidWhatIsLeft(dir), []byte(`{}`))
	readable := nobodyMayRead(t, dir)
	var said bytes.Buffer
	was := log.Writer()
	log.SetOutput(&said)
	d.svc.PutBackASeedThatWasLeft()
	log.SetOutput(was)
	readable()
	if !strings.Contains(said.String(), filepath.Base(dir)) {
		t.Errorf("the log does not name it: %q", said.String())
	}
}
