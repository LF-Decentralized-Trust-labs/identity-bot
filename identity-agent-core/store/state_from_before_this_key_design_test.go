package store

import (
	"errors"
	"strings"
	"testing"
)

// A store holding a row made at an index of the earlier tree names it, and a
// backup holding one is refused whole before anything is written (ADR-089
// Amendment 1, decision 14).
func TestABackupFromBeforeThisKeyDesignIsRefusedWhole(t *testing.T) {
	_, from := openStore(t)
	if rows, err := from.EarlierSchemeRows(); err != nil || len(rows) != 0 {
		t.Fatalf("an empty store names %v (%v)", rows, err)
	}
	if _, err := from.db.Exec(`INSERT INTO machine_owner_identities (aid, key_index) VALUES ('EOld', 5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := from.db.Exec(`INSERT INTO contacts (aid, relationship_aid, relationship_index) VALUES ('EPeer', 'EOurs', 3)`); err != nil {
		t.Fatal(err)
	}
	rows, err := from.EarlierSchemeRows()
	if err != nil || len(rows) != 2 {
		t.Fatalf("a store with an owner identity and a contact of the earlier scheme names %v (%v)", rows, err)
	}
	snap := snapshotOf(t, from)
	_, into := openStore(t)
	err = into.ImportSnapshot(snap)
	if !errors.Is(err, ErrStateFromBeforeThisKeyDesign) || !strings.Contains(err.Error(), "owner identities made at an index") {
		t.Fatalf("a backup from before this key design was answered %v", err)
	}
	if got, _ := into.GetContact("EPeer"); got != nil {
		t.Fatal("a refused backup's contact was written")
	}
}

// A contact's own identifier is never written by SaveContact: one written there
// would have no bytes to make its key from.
func TestSaveContactNeverWritesAnIdentifierOfOurs(t *testing.T) {
	_, s := openStore(t)
	if err := s.SaveContact(ContactRecord{AID: "EPeer", RelationshipAID: "EOurs"}); err == nil {
		t.Fatal("a contact was saved with an identifier of ours and no bytes")
	}
	if err := s.SaveContact(ContactRecord{AID: "EPeer", Alias: "peer"}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.EarlierSchemeRows(); len(rows) != 0 {
		t.Fatalf("a contact with no identifier of ours is named: %v", rows)
	}
}
