package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/activitylog"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// whyNotKnown are the Activity rows that say a credential's status is not known.
func whyNotKnown(t *testing.T, s *CoreServer, said string) []activitylog.InvocationEvent {
	t.Helper()
	rows, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{
		CapabilityID: credentialStatusNotKnown, CorrelationID: said})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// markedAsReceived is an Identity Agent that issued one credential of each
// schema, whose records have the status of a received credential. The key log
// holds each issuing and names no registry.
func markedAsReceived(t *testing.T, status string, schemaSAIDs ...string) (*CoreServer, []store.CredentialRecord) {
	t.Helper()
	s := agentWithDerivedIdentity(t)
	al, err := activitylog.Open(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	s.ActivityLog = al
	own := s.thisIdentityAgentsIdentifier()
	var seals []string
	var recs []store.CredentialRecord
	for _, schema := range schemaSAIDs {
		raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: schema, Issuer: own, Recipient: "Eholder",
			Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","host":"host-1","label":"the laptop","employee_name":"Ben Ito"}`)})
		if err != nil {
			t.Fatal(err)
		}
		cred, err := keri.VerifyCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, `{"i":"`+cred.SAID+`","s":"0","d":"`+cred.SAID+`"}`)
		if _, err := recordDB(t, s).Exec(`INSERT INTO credentials (said, issuer_aid, holder_aid, schema_said, acdc_json, ixn_said, issued_at, status, registry_said, iss_said)
			VALUES (?, ?, 'Eholder', ?, ?, 'Eixn', '2026-01-01T00:00:00Z', ?, 'Eregistry', 'Eiss')`,
			cred.SAID, own, schema, base64.StdEncoding.EncodeToString(raw), status); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, held(t, s, cred.SAID))
	}
	if _, err := recordDB(t, s).Exec(`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp)
		VALUES (?, 1, 'ixn', ?, '', '', '')`, own, `{"a":[`+strings.Join(seals, ",")+`]}`); err != nil {
		t.Fatal(err)
	}
	return s, recs
}

var everyKindIssued = []string{schemas.AIAgentGrant.Schema.SAID, schemas.AppGrant.Schema.SAID, schemas.AppBody.Schema.SAID,
	schemas.ControllerGrant.Schema.SAID, schemas.EmployeeAuthorization.SAID, schemas.Guardianship.SAID}

// No grant, machine or utility app rests on a credential issued here whose record
// has the status of a received one, and none does once it is recorded as revoked.
// This asks the records kept here; it asks no sign-in
// (TestAMarkedGrantInARegistryIsShownAsRevokedOnceSettled asks its registry).
func TestNoGrantRestsOnACredentialMarkedAsReceived(t *testing.T) {
	for _, status := range []string{"issued", store.CredentialPendingInbound, store.CredentialReceived, store.CredentialUnchecked} {
		// Each is truly issued, so its status alone is what keeps it from counting.
		s := newControllerWorld(t).s
		withItsActivity(t, s)
		var recs []store.CredentialRecord
		for _, schema := range everyKindIssued {
			said := inTheRegistry(t, s, schema, "Eholder", map[string]any{"host": "host-1", "label": "the laptop"})
			if _, err := recordDB(t, s).Exec(`UPDATE credentials SET status = ? WHERE said = ?`, status, said); err != nil {
				t.Fatal(err)
			}
			recs = append(recs, held(t, s, said))
		}
		inForce := func() map[string]bool {
			out := map[string]bool{}
			for _, c := range recs {
				is := schemas.Get(c.SchemaSAID)
				name := c.SchemaSAID
				if is != nil {
					name = is.Name
				}
				out["held: "+name] = s.HoldsValidCredential("Eholder", c.SchemaSAID, c.IssuerAID)
				out["admits a machine: "+name] = s.grantIsNotWithdrawn(c.SAID) == nil
				out["stands: "+name] = s.grantStillStands(c.SAID) == nil
			}
			out["a grant"] = s.findCapabilityGrant("Eholder") != nil
			out["an app's body"] = func() bool { c, _ := s.appBodyOf("host-1"); return c != nil }()
			return out
		}
		before := inForce()
		if status == "issued" { // what the checks answer where one is
			if !before["a grant"] || !before["an app's body"] || !before["held: "+schemas.Guardianship.Name] {
				t.Fatalf("one in force does not count: %v", before)
			}
			continue
		}
		for what, is := range before {
			if is {
				t.Errorf("%s: %s", status, what)
			}
		}
		s.settleTheCredentials()
		for _, c := range recs {
			if now := held(t, s, c.SAID); now.Status != "revoked" {
				t.Fatalf("%s: it is %q", status, now.Status)
			}
		}
		if after := inForce(); !reflect.DeepEqual(after, before) {
			t.Errorf("%s: before %v\nafter %v", status, before, after)
		}
	}
}

// A computer's grant in a registry whose log is kept: the computer is let in
// neither before nor after its record is settled, and whoever has the grant
// checked here is told that it is revoked once it is settled. The owner reads
// which computer it is, however its contents are kept.
func TestAMarkedGrantInARegistryIsShownAsRevokedOnceSettled(t *testing.T) {
	for _, laidOut := range []bool{false, true} {
		w := newControllerWorld(t)
		row, _, _ := w.s.controllers().Get(w.ctlAID)
		c := held(t, w.s, row.CredentialSAID)
		raw, err := base64.StdEncoding.DecodeString(c.AcdcJson)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := keri.VerifyCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		is := func(when, revocation string, code int) {
			t.Helper()
			resetSeenSignatures(t)
			rec := httptest.NewRecorder()
			w.s.buildRouter().ServeHTTP(rec, asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), w.ctlAID, http.MethodGet, "/api/credentials", "", w.ctlSeed, "", time.Time{}))
			if got := w.s.localRevocationState(cred).status; got != revocation || rec.Code != code {
				t.Errorf("%s (laid out %v): it is %q, and its computer is answered %d", when, laidOut, got, rec.Code)
			}
		}
		is("granted", revocationNotRevoked, http.StatusOK)
		writtenOver(t, w.s, c.SAID)
		if laidOut {
			if _, err := recordDB(t, w.s).Exec(`UPDATE credentials SET acdc_json = ? WHERE said = ?`, string(raw), c.SAID); err != nil {
				t.Fatal(err)
			}
		}
		is("marked", revocationNotRevoked, http.StatusForbidden)
		w.s.settleTheCredentials()
		is("settled", revocationRevoked, http.StatusForbidden)
		w.s.recordRemovalsNotInTheLog()
		is("written in the log", revocationRevoked, http.StatusForbidden)
		if rows := whyNotKnown(t, w.s, c.SAID); len(rows) != 1 || row.Label == "" || !strings.Contains(rows[0].Reason, row.Label) {
			t.Errorf("laid out %v: the rows do not name %q: %+v", laidOut, row.Label, rows)
		}
	}
}

// Recording that a status is not known changes that record, and writes one row
// its owner can read. It adds nothing to a log, asks nothing of a device or a
// witness, and tells no add-on and no screen that something was withdrawn.
func TestAnUnknownStatusChangesTheRecordAlone(t *testing.T) {
	s, recs := markedAsReceived(t, store.CredentialReceived, everyKindIssued...)
	onlyAddons(t, Addon{Name: "listens", CredentialWithdrawn: func(_ *CoreServer, why string) { t.Errorf("an add-on was told: %s", why) }})
	s.EventHub = NewEventHub() // not running, so what it is told stays countable
	own := s.thisIdentityAgentsIdentifier()
	events, err := s.DataStore.GetEvents(own)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		s.settleTheCredentials()
	}
	if left, err := s.removalsNotInTheLog(own); err != nil || len(left) != 0 {
		t.Errorf("a removal would be written for %+v (%v)", left, err)
	}
	s.recordRemovalsNotInTheLog()
	if left, unrecorded := s.withdrawals(); len(left)+len(unrecorded) != 0 {
		t.Errorf("a withdrawal would be asked for: %+v %+v", left, unrecorded)
	}
	if now, _ := s.DataStore.GetEvents(own); !reflect.DeepEqual(now, events) {
		t.Errorf("the key log has %d events, and had %d", len(now), len(events))
	}
	if told := len(s.EventHub.broadcast); told != 0 {
		t.Errorf("%d screens were told", told)
	}
	if rows := s.waitingRows(); len(rows) != 0 {
		t.Errorf("%d things wait for a device", len(rows))
	}
	for _, was := range recs {
		want := was
		want.Status, want.RegistrySAID, want.IssSAID = "revoked", "", ""
		if now := held(t, s, was.SAID); now != want {
			t.Errorf("want %+v\ngot  %+v", want, now)
		}
		rows := whyNotKnown(t, s, was.SAID)
		if len(rows) != 1 {
			t.Fatalf("%d rows for one credential", len(rows))
		}
		words := []string{schemas.Get(was.SchemaSAID).Name, "could not be known", "is not in force here", "issue it again", "2026-01-01", "Ben Ito"}
		if was.SchemaSAID == schemas.ControllerGrant.Schema.SAID {
			words = []string{"a computer", "could not be known", "is not let in", "authorize it again", "2026-01-01", "the laptop"}
		}
		for _, says := range words {
			if !strings.Contains(rows[0].Reason, says) {
				t.Errorf("the row does not say %q: %s", says, rows[0].Reason)
			}
		}
	}
}

// Where the row cannot be written the record stays as it is, and a stop between
// the two leaves one row, not two.
func TestAnUnknownStatusIsRecordedOnlyOnceItIsSaid(t *testing.T) {
	s, recs := markedAsReceived(t, store.CredentialPendingInbound, schemas.EmployeeAuthorization.SAID)
	al := s.ActivityLog
	s.ActivityLog = nil
	s.settleTheCredentials()
	if now := held(t, s, recs[0].SAID); now != recs[0] {
		t.Errorf("with no Activity it became %+v", now)
	}
	s.ActivityLog = al
	if !s.itsOwnerCanReadWhy(credentialStatusNotKnown, recs[0], whyItIsNotInForce(recs[0])) { // and stopped here
		t.Fatal("the row was not written")
	}
	s.settleTheCredentials()
	if now, rows := held(t, s, recs[0].SAID), whyNotKnown(t, s, recs[0].SAID); now.Status != "revoked" || len(rows) != 1 {
		t.Errorf("it is %q, with %d rows", now.Status, len(rows))
	}
}

// refusesToEnd is a store that cannot record that a status is not known.
type refusesToEnd struct{ store.Store }

func (refusesToEnd) EndCredentialsNotKnown([]string) error {
	return errors.New("the disk is full")
}

// Where the records cannot be written after the rows, all of them stay as they
// are, and the next start ends them without a second row.
func TestUnknownStatusesAreEndedByTheNextStart(t *testing.T) {
	s, recs := markedAsReceived(t, store.CredentialReceived, everyKindIssued...)
	db := s.DataStore
	replaceStore(t, s, refusesToEnd{db})
	for range 2 {
		s.settleTheCredentials()
	}
	replaceStore(t, s, db)
	for _, was := range recs {
		if now, rows := held(t, s, was.SAID), whyNotKnown(t, s, was.SAID); now != was || len(rows) != 1 {
			t.Errorf("with %d rows it became %+v", len(rows), now)
		}
	}
	s.settleTheCredentials()
	for _, was := range recs {
		if now, rows := held(t, s, was.SAID), whyNotKnown(t, s, was.SAID); now.Status != "revoked" || len(rows) != 1 {
			t.Errorf("it is %q, with %d rows", now.Status, len(rows))
		}
	}
}

// A restore that has gone live does the same, without another start.
func TestAnUnknownStatusIsSaidOnceARestoreIsLive(t *testing.T) {
	s, recs := markedAsReceived(t, store.CredentialReceived, schemas.Guardianship.SAID)
	s.recoveryService().TheRestoreIsLive("a session")
	if now, rows := held(t, s, recs[0].SAID), whyNotKnown(t, s, recs[0].SAID); now.Status != "revoked" || len(rows) != 1 {
		t.Errorf("it is %q, with %d rows", now.Status, len(rows))
	}
}

// writtenOver gives a credential issued here the status of a received one, and
// takes its registry out of its record.
func writtenOver(t *testing.T, s *CoreServer, said string) {
	t.Helper()
	if _, err := recordDB(t, s).Exec(`UPDATE credentials SET status = 'pending_inbound', registry_said = '', iss_said = '' WHERE said = ?`, said); err != nil {
		t.Fatal(err)
	}
}

func withItsActivity(t *testing.T, s *CoreServer) {
	t.Helper()
	al, err := activitylog.Open(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	s.ActivityLog = al
}

// A machine's grant whose withdrawal no log holds is settled as withdrawn, though
// the list of machines names it: a record alone does not show that a credential
// stands. Its revocation is written, and the machine can be granted again.
func TestAMachinesGrantIsGrantedAgainAfterwards(t *testing.T) {
	w, _, g := aMachineGranted(t)
	withItsActivity(t, w.s)
	row, _, err := w.s.controllers().Get(g.ControllerAID)
	if err != nil {
		t.Fatal(err)
	}
	before := held(t, w.s, row.CredentialSAID)
	writtenOver(t, w.s, before.SAID)
	w.s.settleTheCredentials()
	want := before
	want.Status = "revoked"
	if now := held(t, w.s, before.SAID); now != want || w.s.grantStillStands(before.SAID) == nil || len(whyNotKnown(t, w.s, before.SAID)) != 1 {
		t.Errorf("want %+v\ngot  %+v", want, now)
	}
	w.s.recordRemovalsNotInTheLog()
	grantsTheMachine(t, w.s, g)
	again, listed, err := w.s.controllers().Get(g.ControllerAID)
	if err != nil || !listed || again.CredentialSAID == before.SAID || w.s.grantStillStands(again.CredentialSAID) != nil {
		t.Errorf("granted again it is %+v (%v)", again, err)
	}
	w.s.settleTheCredentials()
	w.s.recordRemovalsNotInTheLog()
	if sealed, registry := writtenAsRevoked(t, w.s, held(t, w.s, before.SAID)); sealed != 1 || registry != 1 {
		t.Errorf("the earlier one's revocation is sealed %d times, and %d times in its registry", sealed, registry)
	}
}

// Only a record that has both an anchor and the status of a received credential
// is settled: a machine whose grant's record has not is let in as before, with the
// key here and on another device.
func TestAMachinesGrantOnRecordAsIssuedStaysInForce(t *testing.T) {
	stays := func(t *testing.T, s *CoreServer, aid string) {
		t.Helper()
		withItsActivity(t, s)
		row, _, err := s.controllers().Get(aid)
		if err != nil {
			t.Fatal(err)
		}
		before := held(t, s, row.CredentialSAID)
		if err := s.grantStillStands(before.SAID); err != nil {
			t.Fatal(err)
		}
		s.settleTheCredentials()
		if now := held(t, s, before.SAID); now != before || s.grantStillStands(before.SAID) != nil || len(whyNotKnown(t, s, before.SAID)) != 0 {
			t.Errorf("want %+v\ngot  %+v", before, now)
		}
	}
	w, _, g := aMachineGranted(t)
	stays(t, w.s, g.ControllerAID)
	c := newTwoCores(t)
	g = grantFor(6, GradeEnrolled)
	c.requester.pairMachine(t, g)
	c.signAll(t)
	stays(t, c.requester.s, g.ControllerAID)
}

// With the grant of every machine settled as withdrawn, the owner still gets in at
// their own device and grants a machine again, which is then let in. The key is
// here, and on another device.
func TestTheOwnerGrantsAMachineAgainWhereNoneIsLetIn(t *testing.T) {
	const asks = "/api/credentials"
	again := func(t *testing.T, w *controllerWorld, s *CoreServer, owner func(method, path, body string) *http.Request, signed func()) {
		t.Helper()
		withItsActivity(t, s)
		target, err := s.whoThisIdentityAgentIs()
		if err != nil {
			t.Fatal(err)
		}
		served := func(r *http.Request) int {
			rec := httptest.NewRecorder()
			s.buildRouter().ServeHTTP(rec, r)
			return rec.Code
		}
		theMachine := func() int {
			resetSeenSignatures(t)
			return served(asThatMachineTo(t, target, w.ctlAID, http.MethodGet, asks, "", w.ctlSeed, "", time.Time{}))
		}
		if code := theMachine(); code != http.StatusOK {
			t.Fatalf("the machine is not let in at first: %d", code)
		}
		all, err := s.controllers().All()
		if err != nil || len(all) == 0 {
			t.Fatalf("no machine is granted (%v)", err)
		}
		for _, g := range all {
			writtenOver(t, s, g.CredentialSAID)
		}
		s.settleTheCredentials()
		for _, g := range all {
			if now := held(t, s, g.CredentialSAID); now.Status != "revoked" {
				t.Fatalf("the grant of %s is %q", g.ControllerAID, now.Status)
			}
		}
		if code := theMachine(); code < http.StatusBadRequest {
			t.Fatalf("the machine is let in without a grant: %d", code)
		}
		if code := served(owner(http.MethodGet, "/api/controllers", "")); code != http.StatusOK {
			t.Fatalf("the owner's list of machines: %d", code)
		}
		g, _, _ := s.controllers().Get(w.ctlAID)
		body, _ := json.Marshal(map[string]string{"controller_aid": g.ControllerAID, "public_key": g.PublicKey, "label": g.Label, "grade": string(g.Grade),
			"approval_note": "locked", "agent_aid": s.thisIdentityAgentsIdentifier()})
		if code := served(owner(http.MethodPost, "/api/controllers", string(body))); code >= http.StatusBadRequest {
			t.Fatalf("the owner granting it again: %d", code)
		}
		signed()
		if code := theMachine(); code != http.StatusOK {
			t.Errorf("granted again, the machine is not let in: %d", code)
		}
	}
	withTheKeyHereAndElsewhere(t, again)
}

// withTheKeyHereAndElsewhere runs do for an Identity Agent that holds its
// identity's key, and for one whose key is on another device. w names a machine
// it granted, owner makes a request of its owner's, and signed has the device
// sign what waits for it.
func withTheKeyHereAndElsewhere(t *testing.T, do func(t *testing.T, w *controllerWorld, s *CoreServer,
	owner func(method, path, body string) *http.Request, signed func())) {
	t.Run("the key is here", func(t *testing.T) {
		w := newControllerWorld(t)
		do(t, w, w.s, func(method, path, body string) *http.Request { return local(method, path, body) }, func() {})
	})
	t.Run("the key is on another device", func(t *testing.T) {
		c := newTwoCores(t)
		s := c.requester.s
		w := &controllerWorld{s: s}
		g := grantFor(6, GradeEnrolled)
		w.ctlAID = g.ControllerAID
		w.ctlSeed = make([]byte, 32) // the one grantFor derives its key from
		for i := range w.ctlSeed {
			w.ctlSeed[i] = 6 + byte(i)
		}
		c.requester.pairMachine(t, g)
		c.signAll(t)
		do(t, w, s, func(method, path, body string) *http.Request {
			return signedFor(t, s.thisIdentityAgentsIdentifier(), method, path, body, testOwnerSeed(), time.Now())
		}, func() { c.signAll(t) })
	})
}

// A grant its owner withdrew as a credential leaves its machine on the list, and
// stays withdrawn when the records are settled.
func TestAGrantItsOwnerWithdrewDoesNotComeBack(t *testing.T) {
	t.Run("the key is here, and only the record said so", func(t *testing.T) {
		w, _, g := aMachineGranted(t)
		withItsActivity(t, w.s)
		row, _, _ := w.s.controllers().Get(g.ControllerAID)
		said := row.CredentialSAID
		writtenOver(t, w.s, said)
		withItsRecordAs(t, w.s, said, "revoked") // with no registry on record, no log was written
		writtenOver(t, w.s, said)
		w.s.settleTheCredentials()
		if now := held(t, w.s, said); now.Status != "revoked" || w.s.grantStillStands(said) == nil {
			t.Errorf("it is %+v", now)
		}
		w.s.recordRemovalsNotInTheLog()
		if sealed, registry := writtenAsRevoked(t, w.s, held(t, w.s, said)); sealed != 1 || registry != 1 {
			t.Errorf("its revocation is sealed %d times, and %d times in its registry", sealed, registry)
		}
	})
	for _, over := range []func(*testing.T, *CoreServer, string){writtenOver,
		func(t *testing.T, s *CoreServer, said string) { withItsRecordAs(t, s, said, store.CredentialReceived) }} {
		t.Run("the key is on another device, and its request waited", func(t *testing.T) {
			c := newTwoCores(t)
			s := c.requester.s
			withItsActivity(t, s)
			g := grantFor(6, GradeEnrolled)
			c.requester.pairMachine(t, g)
			c.signAll(t)
			row, _, _ := s.controllers().Get(g.ControllerAID)
			said := row.CredentialSAID
			c.requester.pairMachine(t, grantFor(7, GradeEnrolled)) // so the withdrawal waits behind it
			rec := httptest.NewRecorder()
			s.router.ServeHTTP(rec, signedFor(t, s.thisIdentityAgentsIdentifier(), http.MethodPost, "/api/credentials/"+said+"/revoke", "", testOwnerSeed(), time.Now()))
			if rec.Code != http.StatusOK || held(t, s, said).Status != credentialStatusWithdrawing {
				t.Fatalf("withdrawing it: %d %s", rec.Code, rec.Body)
			}
			if _, listed, _ := s.controllers().Get(g.ControllerAID); !listed {
				t.Fatal("its machine is not on the list, so this test shows nothing")
			}
			over(t, s, said)
			c.signAll(t)
			s.settleTheCredentials()
			if now := held(t, s, said); now.Status != "revoked" || s.grantStillStands(said) == nil || len(whyNotKnown(t, s, said)) != 1 {
				t.Errorf("it is %+v", now)
			}
			s.askAgainForWithdrawals()
			c.signAll(t)
			if sealed, registry := writtenAsRevoked(t, s, held(t, s, said)); sealed != 1 || registry != 1 {
				t.Errorf("its revocation is sealed %d times, and %d times in its registry", sealed, registry)
			}
		})
	}
}

// A grant its owner withdrew while its record named no registry is withdrawn in
// the logs too, once, and a record from an older backup does not bring it back.
func TestAGrantWithdrawnInItsRecordAloneIsWithdrawnInTheLogs(t *testing.T) {
	withTheKeyHereAndElsewhere(t, func(t *testing.T, w *controllerWorld, s *CoreServer,
		_ func(method, path, body string) *http.Request, signed func()) {
		withItsActivity(t, s)
		row, _, _ := s.controllers().Get(w.ctlAID)
		said := row.CredentialSAID
		older := held(t, s, said)
		if older.Status != "issued" || older.RegistrySAID == "" {
			t.Fatalf("it was granted as %+v", older)
		}
		writtenOver(t, s, said)
		withItsRecordAs(t, s, said, "revoked")
		starts := func() (events int) {
			s.settleTheCredentials()
			s.recordRemovalsNotInTheLog()
			s.askAgainForWithdrawals()
			signed()
			kel, err := s.DataStore.GetEvents(older.IssuerAID)
			if err != nil {
				t.Fatal(err)
			}
			return len(kel)
		}
		first := starts()
		want := older
		want.Status = "revoked"
		for i := range 3 {
			if now := held(t, s, said); now != want {
				t.Errorf("start %d: want %+v\ngot  %+v", i+1, want, now)
			}
			if sealed, registry := writtenAsRevoked(t, s, older); sealed != 1 || registry != 1 {
				t.Errorf("start %d: its revocation is sealed %d times, and %d times in its registry", i+1, sealed, registry)
			}
			if now := starts(); now != first {
				t.Errorf("start %d wrote %d events more", i+2, now-first)
			}
		}
		if rows := whyNotKnown(t, s, said); len(rows) != 0 {
			t.Errorf("its owner withdrew it, and Activity says that is not known: %+v", rows)
		}
		if _, err := recordDB(t, s).Exec(`DELETE FROM credentials WHERE said = ?`, said); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DataStore.RestoreCredential(older); err != nil {
			t.Fatal(err)
		}
		if now := held(t, s, said); now.Status != "revoked" {
			t.Errorf("from an older backup it is %q", now.Status)
		}
		resetSeenSignatures(t)
		rec := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(rec, asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, http.MethodGet, "/api/credentials", "", w.ctlSeed, "", time.Time{}))
		if rec.Code != http.StatusForbidden {
			t.Errorf("its machine is answered %d %s", rec.Code, rec.Body)
		}
	})
}

// A machine removed while its revocation could not be written stays removed, and
// its revocation reaches the key log.
func TestARemovedMachinesGrantIsNotIssuedAgain(t *testing.T) {
	w, disk, g := aMachineGranted(t)
	withItsActivity(t, w.s)
	disk.refusing.Store(true)
	r := removesTheMachine(t, w.s, g.ControllerAID)
	writtenOver(t, w.s, r.Credential)
	w.s.settleTheCredentials()
	if now := held(t, w.s, r.Credential); now.Status != "revoked" || w.s.grantStillStands(r.Credential) == nil {
		t.Errorf("it is %+v", now)
	}
	if listed := listedRemovals(t, w.s); len(listed) != 1 || listed[0].State != removalNotInTheLog {
		t.Errorf("the owner's list of removals: %+v", listed)
	}
	disk.refusing.Store(false)
	w.s.recordRemovalsNotInTheLog()
	if now := held(t, w.s, r.Credential); now.Status != "revoked" || !w.s.whatTheLogSaysOf(now)[r.Credential].revoked {
		t.Errorf("the key log does not hold its revocation: %+v", now)
	}
}

// writtenAsRevoked counts the revocations of a credential: the events of the key
// log that seal one, and the revocations in its registry's log.
func writtenAsRevoked(t *testing.T, s *CoreServer, c store.CredentialRecord) (sealed, inItsRegistry int) {
	t.Helper()
	events, err := s.DataStore.GetEvents(c.IssuerAID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		var body struct {
			A []json.RawMessage `json:"a"`
		}
		if err := json.Unmarshal([]byte(ev.EventJSON), &body); err != nil {
			t.Fatal(err)
		}
		for _, said := range store.LaterEventsAnchored(body.A) {
			if said == c.SAID {
				sealed++
			}
		}
	}
	tel, err := s.DataStore.GetCredentialTEL(c.RegistrySAID, c.SAID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range tel {
		if ev.Kind == "rev" {
			inItsRegistry++
		}
	}
	return sealed, inItsRegistry
}

// Its revocation is written once, wherever a start stops on the way: after the
// row in Activity, after the record, and after the log. The same holds where the
// record is given the status of a received one again.
func TestARevocationIsWrittenOnceWhereverAStartStops(t *testing.T) {
	w, disk, g := aMachineGranted(t)
	withItsActivity(t, w.s)
	disk.refusing.Store(true)
	said := removesTheMachine(t, w.s, g.ControllerAID).Credential
	disk.refusing.Store(false)
	writtenOver(t, w.s, said)
	is := func(stopped, status string, sealed int) {
		t.Helper()
		c := held(t, w.s, said)
		c.RegistrySAID = w.itsRegistry(t, said)
		log, registry := writtenAsRevoked(t, w.s, c)
		if rows := whyNotKnown(t, w.s, said); c.Status != status || log != sealed || registry != sealed || len(rows) != 1 {
			t.Errorf("stopped after %s: it is %q, sealed %d times, %d in its registry, with %d rows", stopped, c.Status, log, registry, len(rows))
		}
	}
	if c := held(t, w.s, said); !w.s.itsOwnerCanReadWhy(credentialStatusNotKnown, c, whyItIsNotInForce(c)) {
		t.Fatal("the row was not written")
	}
	is("the row", store.CredentialPendingInbound, 0)
	w.s.settleTheCredentials()
	is("the record", "revoked", 0)
	for range 2 {
		w.s.settleTheCredentials()
		w.s.recordRemovalsNotInTheLog()
		is("the log", "revoked", 1)
	}
	writtenOver(t, w.s, said)
	for range 2 {
		w.s.settleTheCredentials()
		w.s.recordRemovalsNotInTheLog()
		is("another writing over", "revoked", 1)
	}
}

// itsRegistry is the registry a credential's log is kept under.
func (w *threeWitnessesOfALog) itsRegistry(t *testing.T, said string) (registry string) {
	t.Helper()
	if err := recordDB(t, w.s).QueryRow(`SELECT DISTINCT registry_said FROM credential_tel_events WHERE acdc_said = ?`, said).Scan(&registry); err != nil {
		t.Fatal(err)
	}
	return registry
}

// A withdrawal that waited behind another request, and was dropped with it, is
// asked of the device again.
func TestAWithdrawalThatWaitedIsAskedForAgain(t *testing.T) {
	c := newTwoCores(t)
	s := c.requester.s
	withItsActivity(t, s)
	g := grantFor(6, GradeEnrolled)
	c.requester.pairMachine(t, g)
	c.signAll(t)
	row, _, _ := s.controllers().Get(g.ControllerAID)
	said := row.CredentialSAID
	c.requester.pairMachine(t, grantFor(7, GradeEnrolled))
	if err := s.revokeController(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	writtenOver(t, s, said)
	c.signAll(t)
	s.settleTheCredentials()
	if now := held(t, s, said); now.Status != "revoked" || s.grantStillStands(said) == nil {
		t.Errorf("it is %+v", now)
	}
	s.askAgainForWithdrawals()
	if got := s.withdrawalState(said); got != "waiting" {
		t.Errorf("its withdrawal is %q", got)
	}
	c.signAll(t)
	if now := held(t, s, said); now.Status != "revoked" || !s.whatTheLogSaysOf(now)[said].revoked {
		t.Errorf("signed, the key log does not hold its revocation: %+v", now)
	}
	// And it is not asked for, or written, a second time.
	for range 2 {
		s.settleTheCredentials()
		s.askAgainForWithdrawals()
		c.signAll(t)
	}
	if sealed, registry := writtenAsRevoked(t, s, held(t, s, said)); sealed != 1 || registry != 1 {
		t.Errorf("its revocation is sealed %d times, and %d times in its registry", sealed, registry)
	}
}

// How many records were given what status is logged, once, and where there is
// nothing to settle nothing is.
func TestAStartLogsHowManyRecordsItSettled(t *testing.T) {
	s, _ := markedAsReceived(t, store.CredentialReceived, everyKindIssued...)
	var said strings.Builder
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	s.settleTheCredentials()
	first := said.String()
	said.Reset()
	s.settleTheCredentials()
	if !strings.Contains(first, "0 withdrawing") || !strings.Contains(first, "6 not known, recorded as revoked") || strings.Contains(said.String(), "settled") {
		t.Errorf("first %q, then %q", first, said.String())
	}
}
