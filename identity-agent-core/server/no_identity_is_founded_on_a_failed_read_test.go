package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/keriengine"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// cannotRead takes a table away, so that every read of it fails.
func cannotRead(t *testing.T, s *CoreServer, table string) {
	t.Helper()
	if _, err := s.DataStore.(*store.SQLiteStore).DB().Exec(`ALTER TABLE ` + table + ` RENAME TO away`); err != nil {
		t.Fatal(err)
	}
}

// Witnesses are named when an identity is founded. Where they can't be read nobody
// knows whether there are any, so none is founded and none are proposed.
func TestNoIdentityIsFoundedWhereItsWitnessesCannotBeRead(t *testing.T) {
	aMachineThatMayFound(t)
	s := witnessWithSeed(t, 1)
	s.kind = devicekind.PersonsDevice
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	sq := s.DataStore.(*store.SQLiteStore)
	s.WitnessService = witness.NewService(witness.NewSQLiteStore(sq.DB()), sq, s.KeriDriver, witness.BackendDesktop)
	b, _ := json.Marshal(ourFounding(t, s))
	cannotRead(t, s, "contacts")

	got := httptest.NewRecorder()
	s.handleWitnessesForAFounding(got, ownerRequest(http.MethodGet, "/api/events/witnesses-for-a-founding", nil, s))
	if got.Code != http.StatusInternalServerError {
		t.Errorf("the witnesses for a founding: %d %s", got.Code, got.Body)
	}
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local("POST", "/api/inception", string(b)))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("the founding: %d %s", rec.Code, rec.Body)
	}
	if id, err := s.DataStore.GetIdentity(); err != nil || id != nil {
		t.Errorf("an identity was founded: %+v (%v)", id, err)
	}
}

// A new root names the owner of the one it replaces. An owner that can't be read is not
// taken for none.
func TestAnOwnerThatCannotBeReadIsNotNone(t *testing.T) {
	s := recordWorld(t)
	if _, err := s.ownerOfTheIdentityKept(); err != nil {
		t.Fatal(err)
	}
	cannotRead(t, s, "kel")
	if owner, err := s.ownerOfTheIdentityKept(); err == nil {
		t.Errorf("the owner is %q, with no error", owner)
	}
}

// What waits for the owner is all of it or an error, never a list without what could
// not be read.
func TestAlertsThatCannotBeReadAreAnError(t *testing.T) {
	for _, table := range []string{"contacts", "pending_requests", "credentials", "notifications"} {
		s := recordWorld(t)
		alerts := func() int {
			rec := httptest.NewRecorder()
			s.handleGetAlerts(rec, local("GET", "/api/alerts", ""))
			return rec.Code
		}
		if got := alerts(); got != http.StatusOK {
			t.Fatalf("answered %d", got)
		}
		cannotRead(t, s, table)
		if got := alerts(); got != http.StatusInternalServerError {
			t.Errorf("without %s: answered %d", table, got)
		}
	}
}

// A grant that names nobody who authorised it is not honoured while it can't be read
// whether it was issued too late to name nobody.
func TestAGrantThatNamesNobodyIsNotHonouredOnAFailedRead(t *testing.T) {
	s := recordWorld(t)
	old := &store.CredentialRecord{SAID: "EOld", SchemaSAID: schemas.AIAgentGrantV1.Schema.SAID}
	if s.issuedUnderFirstVersionTooLate(old) {
		t.Fatal("an early grant is not honoured")
	}
	cannotRead(t, s, "credentials")
	if !s.issuedUnderFirstVersionTooLate(old) {
		t.Error("honoured, though nothing could be read")
	}
}
