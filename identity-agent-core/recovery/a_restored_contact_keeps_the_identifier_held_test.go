package recovery

import (
	"bytes"
	"testing"

	"identity-agent-core/store"
)

// A device that already holds this identity, and a contact under an
// identifier of ours made since the backup, keeps that identifier when the
// backup's contacts section names another, and the restore goes on.
func TestARestoredContactKeepsTheIdentifierTheDeviceHolds(t *testing.T) {
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	held, offered := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if err := st.RecordDraw(1, held); err != nil {
		t.Fatal(err)
	}
	if err := st.GiveContactItsKey(store.ContactRecord{AID: "EPeer", RelationshipAID: "EHeld", KeyScheme: 1, KeyBytes: held}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st}
	if err := s.restoreAContact(store.ContactRecord{AID: "EPeer", Alias: "from the backup",
		RelationshipAID: "EOffered", KeyScheme: 1, KeyBytes: offered}); err != nil {
		t.Fatalf("the restore stopped at a contact the device holds: %v", err)
	}
	got, err := st.GetContact("EPeer")
	if err != nil || got == nil || got.RelationshipAID != "EHeld" || !bytes.Equal(got.KeyBytes, held) || got.Alias != "from the backup" {
		t.Fatalf("the contact is %+v (%v)", got, err)
	}
}
