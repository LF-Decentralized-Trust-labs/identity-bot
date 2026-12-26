package witness

import (
	"testing"
	"time"

	"identity-agent-core/store"
)

// A recovery's rotation reaches a witness while something else is being written in
// the same database. The witness waits for that writer and keeps the rotation, in
// place of the event it supersedes.
func TestARecoverysRotationIsKeptThoughSomethingElseIsBeingWritten(t *testing.T) {
	keeps, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { keeps.DB().Close() })
	s := NewSQLiteStore(keeps.DB())
	for i, said := range []string{"E0", "E1"} {
		if err := s.StoreKelEvent(KelEvent{SignerAID: "EX", SequenceNum: i, EventJSON: "{}", EventSAID: said}); err != nil {
			t.Fatal(err)
		}
	}
	other, err := keeps.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	if _, err := other.Exec(`INSERT INTO witness_config (key, value) VALUES ('written', 'meanwhile')`); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	time.AfterFunc(300*time.Millisecond, func() { wrote <- other.Commit() })
	if err := s.SupersedeKelEvents("EX", KelEvent{SignerAID: "EX", SequenceNum: 1, EventJSON: "{}", EventSAID: "Erotation"}, 1); err != nil {
		t.Errorf("the rotation is refused: %v", err)
	}
	if err := <-wrote; err != nil {
		t.Errorf("the other writer is refused: %v", err)
	}
	held, err := s.GetKelEvents("EX")
	if err != nil || len(held) != 2 || held[1].EventSAID != "Erotation" {
		t.Errorf("the witness holds %+v (%v)", held, err)
	}
	if was, err := s.GetSupersededKelEvents("EX"); err != nil || len(was) != 1 || was[0].EventSAID != "E1" {
		t.Errorf("what was superseded is %+v (%v)", was, err)
	}
}
