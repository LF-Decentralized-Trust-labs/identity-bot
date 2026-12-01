package store

import (
	"database/sql"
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

// A store that holds a live founding when it is upgraded through migration
// 65 and those after it keeps it live, as a founding, with no refusal.
func TestALiveFoundingSurvivesTheUpgradeThatGivesExchangesAKind(t *testing.T) {
	db := freshDatabase(t)
	if err := applyMigrationsUpTo(db, 64); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO founding_exchanges (exchange_id, state, live, derivation_index, salt)
		VALUES ('f1', ?, 1, 3000001, ?)`, ExchangePrepared, testSalt); err != nil {
		t.Fatal(err)
	}
	if err := ApplyIdentityMigrations(db); err != nil {
		t.Fatal(err)
	}
	var kind, refusal, state string
	var live sql.NullInt64
	if err := db.QueryRow(`SELECT kind, refusal, state, live FROM founding_exchanges WHERE exchange_id = 'f1'`).Scan(&kind, &refusal, &state, &live); err != nil {
		t.Fatal(err)
	}
	if kind != ExchangeKindFounding || refusal != "" || state != ExchangePrepared || !live.Valid || live.Int64 != 1 {
		t.Fatalf("after the upgrade the founding is kind %q, refusal %q, state %q, live %v", kind, refusal, state, live)
	}
	e, err := foundingExchange(db, `live = 1 AND kind = ?`, ExchangeKindFounding)
	if err != nil || e.ID != "f1" || len(e.Salt) == 0 {
		t.Fatalf("the live founding is not found as one after the upgrade: %+v %v", e, err)
	}
}
