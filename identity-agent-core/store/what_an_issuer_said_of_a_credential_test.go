package store

import (
	"reflect"
	"testing"
)

// answerKeeper is what these tests use of either store.
type answerKeeper interface {
	credentialKeeper
	KeepIssuerAnswer(IssuerAnswer) error
	IssuerAnswers() (map[string]IssuerAnswer, error)
	ResetAll() error
}

func anAnswerOn(rec CredentialRecord, says, at string) IssuerAnswer {
	return IssuerAnswer{CredentialSAID: rec.SAID, Answer: says, AnsweredAt: at, AskedAt: at,
		Unanswered: 2, Reason: "away", MissingSince: "2026-01-01T00:00:00Z"}
}

func wantAnswers(t *testing.T, s answerKeeper, when string, want ...IssuerAnswer) {
	t.Helper()
	got, err := s.IssuerAnswers()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]IssuerAnswer{}
	for _, a := range want {
		all[a.CredentialSAID] = a
	}
	if !reflect.DeepEqual(got, all) {
		t.Fatalf("%s: kept %+v, want %+v", when, got, all)
	}
}

func TestAnIssuersAnswerIsKeptWithItsCredentialAndGoesWithIt(t *testing.T) {
	inBothStores(t, func(t *testing.T, c credentialKeeper) {
		s := c.(answerKeeper)
		rec := aCredentialRecord(t, "Eissuer", "asked about", CredentialPendingInbound)
		first := anAnswerOn(rec, IssuerAnswerIssued, "2026-01-02T00:00:00Z")
		later := anAnswerOn(rec, IssuerAnswerWithdrawn, "2026-01-03T00:00:00Z")
		keep := func(a IssuerAnswer) {
			t.Helper()
			if err := s.KeepIssuerAnswer(a); err != nil {
				t.Fatal(err)
			}
		}
		take := func() {
			t.Helper()
			if _, err := s.ReceiveCredential(rec); err != nil {
				t.Fatal(err)
			}
		}
		keep(first)
		wantAnswers(t, s, "for a credential not held")
		take()
		keep(first)
		wantAnswers(t, s, "for one held", first)
		keep(later)
		wantAnswers(t, s, "asked again", later)
		if err := s.DeleteCredential(rec.SAID); err != nil {
			t.Fatal(err)
		}
		wantAnswers(t, s, "after its credential was removed")
		take()
		keep(first)
		if err := s.ResetAll(); err != nil {
			t.Fatal(err)
		}
		wantAnswers(t, s, "after a reset")
	})
}

// A backup says what was known when it was made. It adds that for a credential
// nothing is known of here, and never undoes what was learned since.
func TestARestoreDoesNotUndoWhatAnIssuerSaidSince(t *testing.T) {
	_, from := openStore(t)
	_, into := openStore(t)
	withdrawnSince := aCredentialRecord(t, "Eissuer", "withdrawn since", CredentialReceived)
	onlyInBackup := aCredentialRecord(t, "Eissuer", "only in the backup", CredentialReceived)
	keep := func(s *SQLiteStore, rec CredentialRecord, a IssuerAnswer) {
		t.Helper()
		if _, err := s.ReceiveCredential(rec); err != nil {
			t.Fatal(err)
		}
		if err := s.KeepIssuerAnswer(a); err != nil {
			t.Fatal(err)
		}
	}
	old := anAnswerOn(onlyInBackup, IssuerAnswerWithdrawn, "2026-01-02T00:00:00Z")
	now := anAnswerOn(withdrawnSince, IssuerAnswerWithdrawn, "2026-01-05T00:00:00Z")
	keep(from, withdrawnSince, anAnswerOn(withdrawnSince, IssuerAnswerIssued, "2026-01-02T00:00:00Z"))
	keep(from, onlyInBackup, old)
	keep(into, withdrawnSince, now)
	if err := into.ImportSnapshot(snapshotOf(t, from)); err != nil {
		t.Fatal(err)
	}
	wantAnswers(t, into, "after the restore", now, old)
}
