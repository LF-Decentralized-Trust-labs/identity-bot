package store

import "testing"

// The mark that an identity's key log was rotated by somebody else and taken
// up here (ADR-016) is kept with the identity's record, on that identity
// only, and survives a save that does not mention it, in both stores. It is
// never emptied by a save: what ends the stop it stands for is read from the
// key log, not from the record.
func TestTheRotatedElsewhereMarkIsKeptThroughASave(t *testing.T) {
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
		SetRotatedElsewhere(aid, said string) error
		SetNoLongerListed(aid, said string) error
	}
	first := map[string]func(IdentityState) error{
		"sqlite": func(st IdentityState) error { return RecordAFixtureIdentity(sq, st) },
		"file":   func(st IdentityState) error { return fs.writeJSON(fs.dir+"/identity.json", st) },
	}
	for name, st := range map[string]marked{"sqlite": sq, "file": fs} {
		if err := st.SetRotatedElsewhere("EAnyIdentifier", "Esaid"); err != ErrNoIdentityToUpdate {
			t.Errorf("%s: a mark with no identity held: %v", name, err)
		}
		if err := first[name](IdentityState{AID: "EAnyIdentifier", PublicKey: "DKey"}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ := st.GetIdentity(); held.RotatedElsewhere != "" {
			t.Errorf("%s: a new record is marked %q", name, held.RotatedElsewhere)
		}
		if err := st.SetRotatedElsewhere("EOtherIdentifier", "Esaid"); err != ErrNoIdentityToUpdate {
			t.Errorf("%s: a mark on another identity: %v", name, err)
		}
		if err := st.SetRotatedElsewhere("EAnyIdentifier", "Esaid"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		held, _ := st.GetIdentity()
		if held.RotatedElsewhere != "Esaid" {
			t.Fatalf("%s: the record says %q", name, held.RotatedElsewhere)
		}
		held.RotatedElsewhere = ""
		if err := st.SaveIdentity(*held); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.RotatedElsewhere != "Esaid" {
			t.Errorf("%s: after a save the record says %q", name, held.RotatedElsewhere)
		}
		// The other mark is kept apart from it.
		if err := st.SetNoLongerListed("EAnyIdentifier", "Eother"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.RotatedElsewhere != "Esaid" || held.NoLongerListed != "Eother" {
			t.Errorf("%s: the two marks are %q and %q", name, held.RotatedElsewhere, held.NoLongerListed)
		}
		// The newest event taken up moves it.
		if err := st.SetRotatedElsewhere("EAnyIdentifier", "Enewer"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if held, _ = st.GetIdentity(); held.RotatedElsewhere != "Enewer" {
			t.Errorf("%s: the mark was not moved: %q", name, held.RotatedElsewhere)
		}
	}
}
