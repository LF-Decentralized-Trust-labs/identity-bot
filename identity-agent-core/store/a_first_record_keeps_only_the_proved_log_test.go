package store

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof/foundingprooftest"
)

// When an identity's first record is written, the key log stored for it is
// made the log its proof checked, in the same write (ADR-029 Amendment 10,
// decision 4): rows the proof did not check are not kept, a checked event
// keeps only the signatures checked, and a checked event that is missing
// refuses the record.

// aRowNoProofChecks is a rotation of l's identity to a key of another seed's,
// signed by that key, as a record the store would hold.
func aRowNoProofChecks(l *foundingprooftest.Log) EventRecord {
	other := foundingprooftest.Of(bytes.Repeat([]byte{9}, 64))
	k1, _ := other.Key(1)
	stray := &foundingprooftest.Log{AID: l.AID}
	*stray = *l
	stray.Events = slices.Clone(l.Events)
	stray.Rotate([]string{other.Public(1)}, []string{other.Commitment(2)}, 1, foundingprooftest.Signature{Seed: k1})
	return theEventAt(stray, len(stray.Events)-1, "rot")
}

func onlyTheFounding(t *testing.T, st *SQLiteStore, l *foundingprooftest.Log, what string) {
	t.Helper()
	events, err := st.GetEvents(l.AID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].RawBytesB64 != l.Events[0].RawB64 ||
		!slices.Equal(events[0].ControllerSignatures(), l.Events[0].Sigs) {
		t.Fatalf("%s: the stored log is %d events: %+v", what, len(events), events)
	}
}

// The archive form: a backed-up database whose key log holds a row of the
// identity beyond the log the identity's proof checks. Its rows are copied
// before the identity is recorded; once it is, the row is gone. Tried where
// the database carries no identity record (the record is then written from
// the archive's parsed log) and where a row was already here before the
// restore began.
func TestAFirstRecordKeepsOnlyTheLogItsProofChecked(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	l := foundingprooftest.Founded(foundingprooftest.Of(seed), false)
	stray := aRowNoProofChecks(l)
	state := IdentityState{AID: l.AID, Created: "2026-12-01T00:00:00Z", EventCount: 1}

	t.Run("an archive's rows beyond the proved log", func(t *testing.T) {
		_, from := openStore(t)
		for _, ev := range append(eventsOf(l), stray) {
			if err := from.SaveEvent(ev); err != nil {
				t.Fatal(err)
			}
		}
		snap := snapshotOf(t, from)
		_, to := openStore(t)
		if _, err := to.ImportSnapshotProving(snap, SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); err != nil {
			t.Fatal(err)
		}
		if events, _ := to.GetEvents(l.AID); len(events) != 2 {
			t.Fatalf("the archive's rows were not copied as they are (%d), so this tries nothing", len(events))
		}
		if err := to.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
			t.Fatal(err)
		}
		onlyTheFounding(t, to, l, "after the record")
	})

	t.Run("a row stored before a restore that brings the record", func(t *testing.T) {
		snap := aSnapshotHolding(t, seed, l)
		_, to := openStore(t)
		if err := to.SaveEvent(stray); err != nil {
			t.Fatal(err)
		}
		far := stray
		far.SequenceNumber = 7
		if err := to.SaveEvent(far); err != nil {
			t.Fatal(err)
		}
		if _, err := to.ImportSnapshotProving(snap, SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); err != nil {
			t.Fatal(err)
		}
		if got, _ := to.GetIdentity(); got == nil || got.AID != l.AID {
			t.Fatalf("the restore did not record the identity: %+v", got)
		}
		onlyTheFounding(t, to, l, "after the restore")
	})

	t.Run("a checked event stored with other signatures", func(t *testing.T) {
		_, st := openStore(t)
		ev := eventsOf(l)[0]
		// A signature over another event, beside the one checked.
		ev.Signatures = append(slices.Clone(ev.Signatures),
			foundingprooftest.Founded(foundingprooftest.Of(bytes.Repeat([]byte{9}, 64)), false).Events[0].Sigs...)
		if err := st.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
			t.Fatal(err)
		}
		onlyTheFounding(t, st, l, "after the record")
	})

	t.Run("a checked event that is not stored", func(t *testing.T) {
		_, st := openStore(t)
		if err := st.SaveEvent(stray); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, seed, l)); !errors.Is(err, ErrStoredLogIsNotTheProvedLog) {
			t.Fatalf("an identity was recorded over a log that lacks its founding: %v", err)
		}
		if got, _ := st.GetIdentity(); got != nil {
			t.Fatalf("a refused record left %+v", got)
		}
		if events, _ := st.GetEvents(l.AID); len(events) != 1 {
			t.Fatalf("a refused record changed the log: %d events", len(events))
		}
	})
}
