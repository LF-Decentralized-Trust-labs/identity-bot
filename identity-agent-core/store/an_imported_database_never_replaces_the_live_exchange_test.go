package store

import (
	"testing"
)

// A restore imports a database whose machine held a live exchange; this
// machine holds its own. Its own stays live and the imported one is not
// copied; an exchange the other machine ended is. A put-back, which is this
// machine's own database as it was, keeps every row, the live one included.
func TestAnImportedDatabaseNeverReplacesTheLiveExchange(t *testing.T) {
	other := newExchangeStore(t)
	for _, e := range []FoundingExchange{
		{ID: "theirs-ended", Kind: ExchangeKindBackupCheck, MachineAID: "Eidentity"},
		{ID: "theirs-live", Kind: ExchangeKindRestoreIdentity, MachineAID: "Eidentity"},
	} {
		if err := other.OfferRestoreExchange(e); err != nil {
			t.Fatal(err)
		}
		if e.ID == "theirs-ended" {
			if err := other.EndRestoreExchange(e.ID, []string{ExchangeOffered}, "passed", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	snapshot := snapshotOf(t, other)

	ours := newExchangeStore(t)
	if err := ours.OfferRestoreExchange(FoundingExchange{ID: "ours", Kind: ExchangeKindRestoreIdentity, MachineAID: "Eidentity"}); err != nil {
		t.Fatal(err)
	}
	if err := ours.ImportSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	live, err := ours.LiveExchange()
	if err != nil || live.ID != "ours" {
		t.Fatalf("the live exchange after the import is %+v (%v), want this machine's own", live, err)
	}
	if _, err := ours.FoundingExchange("theirs-live"); err == nil {
		t.Fatal("the other machine's live exchange was copied")
	}
	if ended, err := ours.FoundingExchange("theirs-ended"); err != nil || ended.State != "passed" {
		t.Fatalf("the other machine's ended exchange: %+v (%v)", ended, err)
	}

	before := snapshotOf(t, ours)
	if err := ours.EndRestoreExchange("ours", []string{ExchangeOffered}, "refused", "declined"); err != nil {
		t.Fatal(err)
	}
	if err := ours.PutBack(before); err != nil {
		t.Fatal(err)
	}
	if live, err := ours.LiveExchange(); err != nil || live.ID != "ours" {
		t.Fatalf("a put-back did not keep this machine's live exchange: %+v (%v)", live, err)
	}
}
