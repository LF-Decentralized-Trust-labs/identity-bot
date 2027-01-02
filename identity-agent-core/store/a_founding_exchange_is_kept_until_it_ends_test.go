package store

import (
	"bytes"
	"errors"
	"identity-agent-core/foundingproof"
	"os"
	"path/filepath"
	"testing"
)

func newExchangeStore(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A secret with a shape nothing else in the store has, so finding its bytes
// in the store's files can only mean it was not erased.
var (
	testSalt     = bytes.Repeat([]byte("SALTSALT"), 4)
	testPrepared = []byte(`{"v":"KERI10JSON0000ff_","t":"icp","PREPAREDPREPAREDPREPARED"}`)
)

func offerAndPrepare(t *testing.T, s *SQLiteStore, id string) {
	t.Helper()
	if _, created, err := s.OfferFoundingExchange(FoundingExchange{ID: id, DerivationIndex: 3000001,
		Salt: testSalt, Challenge: "ch", Offer: `{"o":1}`}); err != nil || !created {
		t.Fatalf("offer: %v %v", created, err)
	}
	if err := s.PrepareFoundingExchange(FoundingExchange{ID: id, Expected: `{"e":1}`,
		Request: []byte(`{"r":"REQUESTREQUEST"}`), SignedText: "text", ClaimerSignature: "sig",
		PreparedEvent: testPrepared, PreparedSignature: "psig", MachineAID: "EM",
		PreparedAt: "2026-11-30T00:00:00Z", ExpiresAt: "2026-12-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
}

// filesHold reports whether any of the store's own files holds secret.
func filesHold(t *testing.T, s *SQLiteStore, secret []byte) string {
	t.Helper()
	for _, name := range []string{"identity.db", "identity.db-wal", "identity.db-journal"} {
		raw, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		if bytes.Contains(raw, secret) {
			return name
		}
	}
	return ""
}

// A machine holds one exchange at a time, and the offer asked for again is
// the same offer.
func TestAMachineHoldsOneExchangeAtATime(t *testing.T) {
	s := newExchangeStore(t)
	first, created, err := s.OfferFoundingExchange(FoundingExchange{ID: "X1", DerivationIndex: 3000001, Salt: testSalt})
	if err != nil || !created {
		t.Fatal(err)
	}
	again, created, err := s.OfferFoundingExchange(FoundingExchange{ID: "X2", DerivationIndex: 3000002, Salt: testSalt})
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("a second offer while one is live made %v (%v)", again, err)
	}
	live, err := s.LiveFoundingExchange()
	if err != nil || live.ID != "X1" || live.State != ExchangeOffered {
		t.Fatalf("the live exchange is %v (%v)", live, err)
	}
	if _, err := s.EndFoundingExchange("X1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LiveFoundingExchange(); !errors.Is(err, ErrNoSuchExchange) {
		t.Fatalf("an ended exchange is still live: %v", err)
	}
	if _, created, err := s.OfferFoundingExchange(FoundingExchange{ID: "X3", DerivationIndex: 3000003, Salt: testSalt}); err != nil || !created {
		t.Fatalf("no new offer after the first ended: %v", err)
	}
}

// Only an offered exchange is prepared, once.
func TestAnExchangeIsPreparedOnlyFromItsOffer(t *testing.T) {
	s := newExchangeStore(t)
	offerAndPrepare(t, s, "X1")
	if err := s.PrepareFoundingExchange(FoundingExchange{ID: "X1", PreparedEvent: []byte("other")}); !errors.Is(err, ErrExchangeMoved) {
		t.Fatalf("a prepared exchange was prepared again: %v", err)
	}
	if err := s.PrepareFoundingExchange(FoundingExchange{ID: "NOPE"}); !errors.Is(err, ErrExchangeMoved) {
		t.Fatalf("an unknown exchange was prepared: %v", err)
	}
	e, err := s.FoundingExchange("X1")
	if err != nil || !bytes.Equal(e.PreparedEvent, testPrepared) || !bytes.Equal(e.Salt, testSalt) {
		t.Fatalf("the prepared exchange is not kept whole: %v", err)
	}
}

// An exchange that ends keeps only its identifier, its state and its
// derivation index, and the store's own files keep no copy of its salt or its
// prepared event (ADR-087 Amendment 1 item 4).
func TestAnEndedExchangeLeavesNoCopyOfItsSaltOrItsEvent(t *testing.T) {
	s := newExchangeStore(t)
	offerAndPrepare(t, s, "X1")
	if where := filesHold(t, s, testSalt); where == "" {
		t.Fatal("the test cannot see the salt in the store before it is erased, so it proves nothing")
	}
	ended, err := s.EndFoundingExchange("X1")
	if err != nil {
		t.Fatal(err)
	}
	if ended.State != ExchangeExpired || ended.DerivationIndex != 3000001 || len(ended.Salt) != 0 ||
		len(ended.PreparedEvent) != 0 || len(ended.Request) != 0 || ended.Challenge != "" || ended.SignedText != "" {
		t.Fatalf("an ended exchange kept more than it may: %+v", ended)
	}
	for _, secret := range [][]byte{testSalt, testPrepared, []byte("REQUESTREQUEST")} {
		if where := filesHold(t, s, secret); where != "" {
			t.Fatalf("%s still holds %q after the exchange ended", where, secret)
		}
	}
	// Ending it again answers as expired and changes nothing.
	again, err := s.EndFoundingExchange("X1")
	if err != nil || again.State != ExchangeExpired {
		t.Fatalf("an expired exchange ended again is %v (%v)", again, err)
	}
}

// A commit keeps the founding, the identity with its salt, and the owner log
// in one step; finishing it keeps only the identifier and the state; and an
// exchange that committed is never ended as expired.
func TestACommittedExchangeKeepsOnlyItsIdentifierAndState(t *testing.T) {
	s := newExchangeStore(t)
	offerAndPrepare(t, s, "X1")
	ev := EventRecord{AID: "EM", SequenceNumber: 0, EventType: "icp", EventJSON: "{}", PublicKey: "DK",
		RawBytesB64: "cmF3", CesrSignature: "AAsig", Timestamp: "2026-11-30T00:00:00Z"}
	id := IdentityState{AID: "EM", PublicKey: "DK", EventCount: 1, DerivationIndex: 3000001, FoundingSalt: testSalt}
	proof := foundingproof.OfAFixture(id.AID, id.PublicKey, "", id.DerivationIndex, 0, id.FoundingSalt, false)
	// Without proof that this machine's seed makes the founding's key, the
	// commit keeps nothing.
	if err := s.CommitFoundingExchange("X1", ev, id, `[{"owner":"log"}]`, foundingproof.Proof{}); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a founding was committed with no proof: %v", err)
	}
	if got, _ := s.GetIdentity(); got != nil {
		t.Fatal("a commit refused for want of proof recorded an identity")
	}
	if live, err := s.LiveFoundingExchange(); err != nil || live.State != ExchangePrepared {
		t.Fatalf("a commit refused for want of proof moved the exchange: %v %v", live, err)
	}
	if err := s.CommitFoundingExchange("X1", ev, id, `[{"owner":"log"}]`, proof); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitFoundingExchange("X1", ev, id, "", proof); !errors.Is(err, ErrExchangeMoved) {
		t.Fatalf("an exchange was committed twice: %v", err)
	}
	if ended, err := s.EndFoundingExchange("X1"); err != nil || ended.State != ExchangeCommitting {
		t.Fatalf("a committing exchange was ended: %v %v", ended, err)
	}
	got, _ := s.GetIdentity()
	if got == nil || got.AID != "EM" || !bytes.Equal(got.FoundingSalt, testSalt) {
		t.Fatal("the commit did not keep the identity with its salt")
	}
	if err := s.FinishFoundingExchange("X1"); err != nil {
		t.Fatal(err)
	}
	e, err := s.FoundingExchange("X1")
	if err != nil || e.State != ExchangeCommitted || len(e.Salt) != 0 || len(e.PreparedEvent) != 0 || e.OwnerKEL != "" {
		t.Fatalf("a committed exchange kept more than it may: %+v %v", e, err)
	}
	if ended, err := s.EndFoundingExchange("X1"); err != nil || ended.State != ExchangeCommitted {
		t.Fatalf("a committed exchange was ended: %v %v", ended, err)
	}
	if _, err := s.LiveFoundingExchange(); !errors.Is(err, ErrNoSuchExchange) {
		t.Fatal("a committed exchange is still live")
	}
}

func TestAFoundingAttemptIsKeptWhole(t *testing.T) {
	s := newExchangeStore(t)
	a := FoundingAttempt{ID: "A1", MachineURL: "http://m", ClaimerAID: "EC", OwnerAID: "EO", Kind: "individual",
		State: AttemptStarted}
	if err := s.SaveFoundingAttempt(a); err != nil {
		t.Fatal(err)
	}
	a.State, a.CheckedEvent, a.ExchangeID = AttemptChecked, []byte("bytes"), "X1"
	if err := s.SaveFoundingAttempt(a); err != nil {
		t.Fatal(err)
	}
	got, err := s.FoundingAttempt("A1")
	if err != nil || got.State != AttemptChecked || string(got.CheckedEvent) != "bytes" || got.CreatedAt == "" {
		t.Fatalf("the attempt was not kept: %+v %v", got, err)
	}
	all, err := s.FoundingAttempts()
	if err != nil || len(all) != 1 {
		t.Fatalf("listed %d attempts: %v", len(all), err)
	}
	if _, err := s.FoundingAttempt("A2"); !errors.Is(err, ErrNoSuchAttempt) {
		t.Fatal("an unknown attempt was found")
	}
}

// A machine that holds an identity keeps no restore exchange.
func TestNoRestoreIsOfferedWhereAnIdentityIsHeld(t *testing.T) {
	for _, kind := range []string{ExchangeKindRestoreIdentity, ExchangeKindBackupCheck} {
		s := newExchangeStore(t)
		if err := RecordAFixtureIdentity(s, IdentityState{AID: "Eidentity"}); err != nil {
			t.Fatal(err)
		}
		if err := s.OfferRestoreExchange(FoundingExchange{ID: "x", Kind: kind, MachineAID: "Eidentity"}); !errors.Is(err, ErrHoldsAnIdentity) {
			t.Errorf("%s: %v, want %v", kind, err, ErrHoldsAnIdentity)
		}
		if live, err := s.LiveExchange(); err == nil {
			t.Errorf("%s: the exchange %+v is held", kind, live)
		}
	}
}
