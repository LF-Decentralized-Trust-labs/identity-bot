package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/store"
)

// anotherEvent writes an interaction in the key log of the identity held here.
func (d *aDevice) anotherEvent(t *testing.T) {
	t.Helper()
	id, err := d.store.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("no identity is held: %v", err)
	}
	events, err := d.store.GetEvents(id.AID)
	if err != nil || len(events) == 0 {
		t.Fatalf("no key log is held: %v", err)
	}
	n := len(events)
	if err := d.store.SaveEvent(store.EventRecord{AID: id.AID, SequenceNumber: n, EventType: "ixn",
		EventJSON: fmt.Sprintf(`{"t":"ixn","p":%q,"d":"Eanother%d","s":"%d"}`, digestOf(events[n-1]), n, n)}); err != nil {
		t.Fatal(err)
	}
}

// An entry of another log waits exactly as long as an abandon could take it away:
// wherever a recovery stopped, whichever version saved it, and whatever happened to
// it since, it is refused where an abandon then puts back what was here, and
// written where the abandon is refused.
func TestAnotherLogWaitsOnlyWhereAnAbandonPutsBack(t *testing.T) {
	since := map[string]func(t *testing.T, d *aDevice, id string){
		"nothing": func(*testing.T, *aDevice, string) {},
		"its record is damaged": func(t *testing.T, d *aDevice, id string) {
			if err := os.WriteFile(filepath.Join(d.svc.beforeDir(id), "record.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"another event in the key log": func(t *testing.T, d *aDevice, _ string) { d.anotherEvent(t) },
	}
	waited, written := 0, 0
	for at := afterItsSeed; at < len(whereARecoveryStops); at++ {
		for _, earlier := range []bool{false, true} {
			for name, happens := range since {
				if name == "another event in the key log" && at == afterItsSeed {
					continue // no key log is there yet
				}
				t.Run(fmt.Sprintf("%s, saved by an earlier version %t, since then %s", whereARecoveryStops[at].name, earlier, name), func(t *testing.T) {
					d := aDeviceToRecoverOnto(t)
					id := d.stopsAt(t, at)
					d.saves(t, id, earlier)
					happens(t, d, id)
					d.starts(t)
					wrote := false
					err := d.svc.KeepInAnotherLog(func() error { wrote = true; return nil })
					if err := d.svc.KeepAKeyChange(func() error { return nil }); err != nil {
						t.Errorf("an entry of the identity's own: %v", err)
					}
					abandoned := d.svc.Abandon(id)
					var underWay *ErrAnotherRecoveryIsUnderWay
					if wrote == (abandoned == nil) || errors.As(err, &underWay) == wrote {
						t.Errorf("written %t (%v), and the abandon answers: %v", wrote, err, abandoned)
					}
					if wrote {
						written++
					} else {
						waited++
					}
				})
			}
		}
	}
	if waited == 0 || written == 0 {
		t.Errorf("waited %d times and written %d times, so one of the two was never seen", waited, written)
	}
}

// Where what a recovery replaced cannot be read now, whether it can be put back is
// not known and an entry of another log waits. That does not last: the recovery is
// finished by activating it, and then holds nothing up.
func TestARecordThatCannotBeReadHoldsAnotherLogUpOnlyUntilTheRecoveryIsFinished(t *testing.T) {
	for _, at := range []int{afterItsSeed, beforeItsRotation} {
		for _, earlier := range []bool{false, true} {
			d := aDeviceToRecoverOnto(t)
			id := d.stopsAt(t, at)
			d.saves(t, id, earlier)
			record := filepath.Join(d.svc.beforeDir(id), "record.json")
			if err := errors.Join(os.Remove(record), os.Mkdir(record, 0o700)); err != nil {
				t.Fatal(err)
			}
			d.starts(t)
			nothing := func() error { return nil }
			var underWay *ErrAnotherRecoveryIsUnderWay
			if err := d.svc.KeepInAnotherLog(nothing); !errors.As(err, &underWay) {
				t.Errorf("stopped %s, earlier %t: %v", whereARecoveryStops[at].name, earlier, err)
			}
			if err := d.activates(id); err != nil {
				t.Errorf("stopped %s, earlier %t: it does not finish: %v", whereARecoveryStops[at].name, earlier, err)
			}
			if err := d.svc.KeepInAnotherLog(nothing); err != nil {
				t.Errorf("stopped %s, earlier %t, finished: %v", whereARecoveryStops[at].name, earlier, err)
			}
		}
	}
}

// A restore an owner approved may be put back by its exchange until it ends,
// its rotation made or not, unless what it replaced can never be read again.
func TestAnotherLogWaitsForARestoreAnOwnerApproved(t *testing.T) {
	for record, waits := range map[string]bool{"{}": true, "{": false} {
		d := aDeviceToRecoverOnto(t)
		d.svc.sessions["one"] = &sessionRecord{Session: Session{ID: "one", State: SessionActivating, FreshMachine: true,
			RotationDone: true, ApprovedTip: "Etip"}}
		if err := os.MkdirAll(d.svc.beforeDir("one"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.svc.beforeDir("one"), "record.json"), []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := d.svc.MayBePutBack(); got != waits {
			t.Errorf("with the record %s it waits %t", record, got)
		}
	}
}

// A recovery whose session could not be read when this Identity Agent started is
// put back once it can, so an entry of another log waits for it: while the file
// cannot be read, and once it can be and was not yet. A damaged file is never read
// again, and holds nothing up.
func TestAnotherLogWaitsForASessionThatWasNotReadAtTheStart(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, beforeItsRotation)
	file := filepath.Join(d.svc.sessionsDir(), id+".json")
	aside := filepath.Join(t.TempDir(), "session")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	waits := func(when string, want bool) {
		t.Helper()
		var underWay *ErrAnotherRecoveryIsUnderWay
		if err := d.svc.KeepInAnotherLog(func() error { return nil }); errors.As(err, &underWay) != want {
			t.Errorf("%s: %v", when, err)
		}
	}
	whole, err := os.ReadFile(file)
	must(err)

	must(os.WriteFile(file, whole[:len(whole)/2], 0o600))
	d.starts(t)
	waits("its file is damaged", false)

	must(os.WriteFile(aside, whole, 0o600))
	must(os.Remove(file))
	must(os.Mkdir(file, 0o700)) // there, and not readable as a file on any system
	d.starts(t)
	if n := len(d.svc.InProgress()); n != 0 {
		t.Fatalf("%d sessions were read", n)
	}
	waits("its file cannot be read", true)
	must(os.Remove(file))
	must(os.Rename(aside, file))
	waits("its file can be read again", true)
	d.starts(t)
	waits("it was read", true)
	must(d.svc.Abandon(id))
	waits("it was abandoned", false)
}

// The import copies the database before it records what it kept: an entry of
// another log waits from the moment the activation runs, not from that record on.
func TestAnotherLogWaitsBeforeTheImportHasRecordedWhatItKept(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	d.svc.sessions["one"] = &sessionRecord{Session: Session{ID: "one", State: SessionActivating, FreshMachine: true}}
	for _, running := range []bool{true, false} {
		d.svc.activating = map[string]bool{"one": running}
		if got := d.svc.MayBePutBack(); got != running {
			t.Errorf("running %t, with nothing recorded as kept, it waits %t", running, got)
		}
	}
}
