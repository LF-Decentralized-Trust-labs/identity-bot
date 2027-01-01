package store

import "testing"

// Whoever keeps a key log it has read asks the mark before each use: it stays
// while nothing is written, and changes with an event added, one changed, and
// one removed, so the kept log is never used past any of them.
func TestTheMarkChangesWithEveryChangeOfAKeyLog(t *testing.T) {
	s := eventStore(t)
	mark := func() string {
		t.Helper()
		m, err := s.ChangeMark()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	rec := EventRecord{AID: "EIdentity", EventType: "icp", EventJSON: `{"t":"icp"}`, PublicKey: "Dkey", Timestamp: "now", RawBytesB64: "cmF3"}
	last := mark()
	for _, change := range []struct {
		what string
		make func() error
	}{
		{"an event added", func() error { return s.SaveEvent(rec) }},
		{"a signature attached", func() error { rec.CesrSignature = "0Blater"; return s.SaveEvent(rec) }},
		{"its copy changed", func() error {
			_, err := s.DB().Exec(`UPDATE kel SET event_json = '{"t":"icq"}' WHERE aid = 'EIdentity'`)
			return err
		}},
		{"it removed", func() error { _, err := s.DB().Exec(`DELETE FROM kel WHERE aid = 'EIdentity'`); return err }},
	} {
		if _, err := s.GetEvents("EIdentity"); err != nil {
			t.Fatal(err)
		}
		if mark() != last {
			t.Fatalf("before %s: reading changed the mark", change.what)
		}
		if err := change.make(); err != nil {
			t.Fatal(err)
		}
		now := mark()
		if now == last {
			t.Fatalf("%s didn't change the mark", change.what)
		}
		last = now
	}
}

func TestAClosedStoreHasNoMark(t *testing.T) {
	s := eventStore(t)
	if _, err := s.ChangeMark(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if m, err := s.ChangeMark(); err == nil {
		t.Fatalf("marked %q", m)
	}
}
