package store

import (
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
