package store

import (
	"errors"
	"testing"
)

// Every exchange is a founding unless it says otherwise, and keeps its kind
// when it ends.
func TestAFoundingExchangeIsOfTheFoundingKind(t *testing.T) {
	s := newExchangeStore(t)
	offerAndPrepare(t, s, "x1")
	e, err := s.LiveExchange()
	if err != nil || e.Kind != ExchangeKindFounding {
		t.Fatalf("the live exchange is %+v (%v), want a founding", e, err)
	}
	if _, err := s.EndFoundingExchange("x1"); err != nil {
		t.Fatal(err)
	}
	ended, err := s.FoundingExchange("x1")
	if err != nil || ended.Kind != ExchangeKindFounding || ended.State != ExchangeExpired {
		t.Fatalf("the ended exchange is %+v (%v)", ended, err)
	}
}

// While an exchange of another kind is under way, no founding is offered and
// none is the live founding: one exchange at a time, of either kind.
func TestNoFoundingIsOfferedWhileAnotherKindIsUnderWay(t *testing.T) {
	s := newExchangeStore(t)
	if _, err := s.db.Exec(`INSERT INTO founding_exchanges (exchange_id, state, live, derivation_index, kind)
		VALUES ('r1', 'offered', 1, 0, ?)`, ExchangeKindBackupCheck); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LiveFoundingExchange(); !errors.Is(err, ErrNoSuchExchange) {
		t.Fatalf("a check run is the live founding: %v", err)
	}
	if e, err := s.LiveExchange(); err != nil || e.Kind != ExchangeKindBackupCheck {
		t.Fatalf("the live exchange is %+v (%v)", e, err)
	}
	if _, _, err := s.OfferFoundingExchange(FoundingExchange{ID: "f1", DerivationIndex: 3000001, Salt: testSalt}); !errors.Is(err, ErrAnotherKindOfExchange) {
		t.Fatalf("a founding was offered during a check run: %v", err)
	}
}
