package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func drawn(b byte) []byte { return bytes.Repeat([]byte{b}, DrawnSize) }

// The table of draws refuses the same bytes twice, and says so as a repeat,
// not as some other failure.
func TestADrawIsRecordedOnce(t *testing.T) {
	_, s := openStore(t)
	if err := s.RecordDraw(1, drawn(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDraw(8, drawn(1)); !errors.Is(err, ErrDrawRepeated) {
		t.Fatalf("the same bytes were recorded twice (%v)", err)
	}
	if ok, err := s.DrawWasRecorded(drawn(1)); err != nil || !ok {
		t.Fatalf("the draw is not found (%v, %v)", ok, err)
	}
}

// A contact's key is given once. A second give, and any later save of the
// contact from a record that does not carry the key, leave its identifier and
// bytes as they were.
func TestAContactsKeyIsGivenOnceAndNeverTakenAway(t *testing.T) {
	_, s := openStore(t)
	c := ContactRecord{AID: "EPeer", Alias: "peer", RelationshipAID: "EOurs", KeyScheme: 1, KeyBytes: drawn(2)}
	if err := s.GiveContactItsKey(c); !errors.Is(err, ErrDrawNotRecorded) {
		t.Fatalf("a key whose draw was not recorded was kept (%v)", err)
	}
	if err := s.RecordDraw(1, drawn(2)); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveContactItsKey(c); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDraw(1, drawn(3)); err != nil {
		t.Fatal(err)
	}
	again := c
	again.RelationshipAID, again.KeyBytes = "EOther", drawn(3)
	if err := s.GiveContactItsKey(again); !errors.Is(err, ErrContactHasAKey) {
		t.Fatalf("a contact's identifier was replaced (%v)", err)
	}
	// A save from a record read before, or built afresh, carries no key.
	if err := s.SaveContact(ContactRecord{AID: "EPeer", Alias: "renamed"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetContact("EPeer")
	if err != nil || got == nil {
		t.Fatal(err)
	}
	if got.Alias != "renamed" || got.RelationshipAID != "EOurs" || got.KeyScheme != 1 || !bytes.Equal(got.KeyBytes, drawn(2)) {
		t.Fatalf("the save changed the contact's key: %+v", got)
	}
	if got.RelationshipIndex != 0 {
		t.Fatalf("a save allocated an index: %d", got.RelationshipIndex)
	}
	if err := s.SaveContact(ContactRecord{AID: "EPeer", KeyBytes: drawn(9)}); err == nil {
		t.Fatal("SaveContact wrote a key")
	}
}

// Two contacts can never hold the same bytes, even if the table of draws were
// bypassed.
func TestTwoContactsNeverShareBytes(t *testing.T) {
	_, s := openStore(t)
	if err := s.RecordDraw(1, drawn(4)); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveContactItsKey(ContactRecord{AID: "EA", RelationshipAID: "EA1", KeyScheme: 1, KeyBytes: drawn(4)}); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveContactItsKey(ContactRecord{AID: "EB", RelationshipAID: "EB1", KeyScheme: 1, KeyBytes: drawn(4)}); !errors.Is(err, ErrDrawRepeated) {
		t.Fatalf("two contacts were given the same bytes (%v)", err)
	}
}

// A backup's contact made from the bytes of another contact here refuses the
// restore, rather than deleting either contact.
func TestARestoredContactWithAnotherContactsBytesRefusesTheRestore(t *testing.T) {
	_, from := openStore(t)
	if err := from.RecordDraw(1, drawn(5)); err != nil {
		t.Fatal(err)
	}
	if err := from.GiveContactItsKey(ContactRecord{AID: "EX", RelationshipAID: "EX1", KeyScheme: 1, KeyBytes: drawn(5)}); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)
	_, into := openStore(t)
	if err := into.RecordDraw(1, drawn(5)); err != nil {
		t.Fatal(err)
	}
	if err := into.GiveContactItsKey(ContactRecord{AID: "EY", RelationshipAID: "EY1", KeyScheme: 1, KeyBytes: drawn(5)}); err != nil {
		t.Fatal(err)
	}
	if err := into.ImportSnapshot(snap); !errors.Is(err, ErrDrawRepeated) {
		t.Fatalf("the restore was not refused (%v)", err)
	}
	if got, _ := into.GetContact("EY"); got == nil || !bytes.Equal(got.KeyBytes, drawn(5)) {
		t.Fatal("the local contact was lost")
	}
}

// A restore brings each contact back with its bytes, keeps a local contact's
// own identifier where it has one, unions the table of draws, and never sets
// a counter back.
func TestARestoreKeepsEveryKeyAndEveryDraw(t *testing.T) {
	_, from := openStore(t)
	for _, b := range []byte{6, 7} {
		if err := from.RecordDraw(1, drawn(b)); err != nil {
			t.Fatal(err)
		}
	}
	if err := from.GiveContactItsKey(ContactRecord{AID: "EOnlyThere", RelationshipAID: "E1", KeyScheme: 1, KeyBytes: drawn(6)}); err != nil {
		t.Fatal(err)
	}
	if err := from.GiveContactItsKey(ContactRecord{AID: "EBoth", Alias: "old", RelationshipAID: "E2", KeyScheme: 1, KeyBytes: drawn(7)}); err != nil {
		t.Fatal(err)
	}
	if _, err := from.AllocateNextRelationshipIndex("delegated-identity"); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)

	_, into := openStore(t)
	if err := into.RecordDraw(1, drawn(8)); err != nil {
		t.Fatal(err)
	}
	if err := into.GiveContactItsKey(ContactRecord{AID: "EBoth", Alias: "new", RelationshipAID: "E3", KeyScheme: 1, KeyBytes: drawn(8)}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := into.AllocateNextRelationshipIndex("delegated-identity"); err != nil {
			t.Fatal(err)
		}
	}
	if err := into.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	there, _ := into.GetContact("EOnlyThere")
	if there == nil || there.KeyScheme != 1 || !bytes.Equal(there.KeyBytes, drawn(6)) || there.RelationshipAID != "E1" {
		t.Fatalf("a restored contact lost its key: %+v", there)
	}
	both, _ := into.GetContact("EBoth")
	if both == nil || both.RelationshipAID != "E3" || !bytes.Equal(both.KeyBytes, drawn(8)) {
		t.Fatalf("the local contact's own identifier was replaced by the backup's: %+v", both)
	}
	for _, b := range []byte{6, 7, 8} {
		if ok, _ := into.DrawWasRecorded(drawn(b)); !ok {
			t.Errorf("draw %d is not recorded after the restore", b)
		}
	}
	idx, err := into.AllocateNextRelationshipIndex("delegated-identity")
	if err != nil {
		t.Fatal(err)
	}
	if base, _ := PoolBase("delegated-identity"); idx != base+3 {
		t.Fatalf("the restore set the counter back: next is %d, want %d", idx, base+3)
	}
}

// An owner identity made from drawn bytes comes back from a backup with them,
// and one kept here with other bytes refuses the restore.
func TestARestoredOwnerIdentityKeepsItsBytes(t *testing.T) {
	_, from := openStore(t)
	if err := from.RecordDraw(8, drawn(10)); err != nil {
		t.Fatal(err)
	}
	if err := from.RememberDrawnMachineOwnerIdentity("EOwner", drawn(10), "organisation"); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)

	_, into := openStore(t)
	if err := into.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	got, found, err := into.MachineOwnerIdentity("EOwner")
	if err != nil || !found {
		t.Fatal(found, err)
	}
	if got.KeyScheme != 1 || !bytes.Equal(got.KeyBytes, drawn(10)) || got.Kind != "organisation" {
		t.Fatalf("the owner identity came back without its bytes: %+v", got)
	}

	_, other := openStore(t)
	if err := other.RecordDraw(8, drawn(11)); err != nil {
		t.Fatal(err)
	}
	if err := other.RememberDrawnMachineOwnerIdentity("EOwner", drawn(11), "organisation"); err != nil {
		t.Fatal(err)
	}
	if err := other.ImportSnapshot(snap); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("an owner identity kept with other bytes was merged (%v)", err)
	}
}

// A contact read back and saved again, as a caller that changes its status
// does, keeps its key; a save that names bytes the row does not hold is refused.
func TestAContactReadAndSavedAgainKeepsItsKey(t *testing.T) {
	_, s := openStore(t)
	mine := drawn(0x31)
	if err := s.RecordDraw(1, mine); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveContactItsKey(ContactRecord{AID: "Ecarol", Alias: "Carol", Status: "accepted", RelationshipAID: "Emine", KeyScheme: 1, KeyBytes: mine}); err != nil {
		t.Fatal(err)
	}
	c, err := s.GetContact("Ecarol")
	if err != nil || c == nil || !bytes.Equal(c.KeyBytes, mine) {
		t.Fatalf("%+v %v", c, err)
	}
	c.Status = "witnessing"
	if err := s.SaveContact(*c); err != nil {
		t.Fatalf("a contact read back could not be saved again: %v", err)
	}
	if again, _ := s.GetContact("Ecarol"); again.Status != "witnessing" || !bytes.Equal(again.KeyBytes, mine) || again.RelationshipAID != "Emine" {
		t.Fatalf("saved again as %+v", again)
	}
	c.KeyBytes = drawn(0x32)
	if err := s.SaveContact(*c); err == nil {
		t.Fatal("a save naming other bytes was accepted")
	}
}
