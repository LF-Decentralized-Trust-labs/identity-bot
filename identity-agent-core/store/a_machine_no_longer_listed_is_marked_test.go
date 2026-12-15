package store

import (
	"errors"
	"testing"
)

// The mark that a machine's witnessed log no longer lists its key (ADR-087
// Amendment 6, rule 10) is kept with the identity's record, survives a save
// that does not mention it, and is cleared, in both stores.
func TestTheNoLongerListedMarkIsKeptAndCleared(t *testing.T) {
	sq, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sq.Close() })
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	type marked interface {
		GetIdentity() (*IdentityState, error)
		SaveIdentity(IdentityState) error
		SetNoLongerListed(aid, said string) error
	}
	first := map[string]func(IdentityState) error{
		"sqlite": func(st IdentityState) error { return RecordAFixtureIdentity(sq, st) },
		"file":   func(st IdentityState) error { return fs.writeJSON(fs.dir+"/identity.json", st) },
	}
	for name, st := range map[string]marked{"sqlite": sq, "file": fs} {
		if err := st.SetNoLongerListed("EAnyIdentifier", "Esaid"); err != ErrNoIdentityToUpdate {
			t.Errorf("%s: a mark with no identity held: %v", name, err)
		}
		if err := first[name](IdentityState{AID: "EAnyIdentifier", PublicKey: "DKey"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := st.SetNoLongerListed("EOtherIdentifier", "Esaid"); err != ErrNoIdentityToUpdate {
			t.Errorf("%s: a mark on another identity: %v", name, err)
		}
		if err := st.SetNoLongerListed("EAnyIdentifier", "Esaid"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		held, _ := st.GetIdentity()
		held.NoLongerListed = ""
		if err := st.SaveIdentity(*held); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.NoLongerListed != "Esaid" || held.HandedOver {
			t.Errorf("%s: after a save the record says %q, handed over %v", name, held.NoLongerListed, held.HandedOver)
		}
		if err := st.SetNoLongerListed("EAnyIdentifier", ""); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.NoLongerListed != "" {
			t.Errorf("%s: the mark was not cleared: %q", name, held.NoLongerListed)
		}
	}
}

// A record handed over carries no mark, in both stores: it is not marked, and
// a save that hands it over takes away a mark it had. The hand-over is for
// good, and a machine stopped by its owners' rotation and one whose keys they
// were handed are told apart by it.
func TestAHandedOverRecordCarriesNoMark(t *testing.T) {
	sq, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sq.Close() })
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	type marked interface {
		GetIdentity() (*IdentityState, error)
		SaveIdentity(IdentityState) error
		SetNoLongerListed(aid, said string) error
	}
	first := map[string]func(IdentityState) error{
		"sqlite": func(st IdentityState) error { return RecordAFixtureIdentity(sq, st) },
		"file":   func(st IdentityState) error { return fs.writeJSON(fs.dir+"/identity.json", st) },
	}
	for name, st := range map[string]marked{"sqlite": sq, "file": fs} {
		if err := first[name](IdentityState{AID: "EAnyIdentifier", PublicKey: "DKey"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := st.SetNoLongerListed("EAnyIdentifier", "Esaid"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		held, _ := st.GetIdentity()
		held.HandedOver = true
		if err := st.SaveIdentity(*held); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); !held.HandedOver || held.NoLongerListed != "" {
			t.Errorf("%s: handed over, the record says handed_over %v, no_longer_listed %q", name, held.HandedOver, held.NoLongerListed)
		}
		if err := st.SetNoLongerListed("EAnyIdentifier", "Esaid"); !errors.Is(err, ErrHandedOverIsNotMarked) {
			t.Errorf("%s: a mark on a record handed over: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.NoLongerListed != "" {
			t.Errorf("%s: the record handed over was marked %q", name, held.NoLongerListed)
		}
		if err := st.SetNoLongerListed("EAnyIdentifier", ""); err != nil {
			t.Errorf("%s: clearing the mark of a record handed over: %v", name, err)
		}
		if err := st.SetNoLongerListed("EOtherIdentifier", "Esaid"); err != ErrNoIdentityToUpdate {
			t.Errorf("%s: a mark on another identity: %v", name, err)
		}
	}
}
