package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/schemas"
)

// A machine whose Controller Grant no longer stands is refused at the gate, on
// every route, and not only where a credential is issued. Only what this
// Identity Agent's own store shows refuses: a grant that waits is still
// waiting, and one issued before its log was kept may still read.

// theSeedOfGrantFor is the key grantFor(n) names.
func theSeedOfGrantFor(n byte) []byte {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = n + byte(i)
	}
	return seed
}

// throughTheGate is a GET the machine signs, served by the whole router as it
// is in production.
func throughTheGate(t *testing.T, s *CoreServer, aid string, seed []byte, path string) *httptest.ResponseRecorder {
	t.Helper()
	resetSeenSignatures(t)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), aid, "GET", path, "", seed, "", time.Time{}))
	return rec
}

// admitted says the machine reached the route and what it was told of its
// grant there.
func admitted(t *testing.T, s *CoreServer, aid string, seed []byte) (bool, whoThisAgentIs, string) {
	t.Helper()
	rec := throughTheGate(t, s, aid, seed, "/api/controller/agent")
	var out whoThisAgentIs
	if rec.Code != http.StatusOK {
		return false, out, rec.Body.String()
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("what the machine was told: %v %s", err, rec.Body.String())
	}
	return true, out, rec.Body.String()
}

func refusedSaying(t *testing.T, s *CoreServer, aid string, seed []byte, why string) {
	t.Helper()
	in, _, body := admitted(t, s, aid, seed)
	if in {
		t.Fatalf("admitted; want it refused because %q", why)
	}
	if !strings.Contains(body, why) {
		t.Fatalf("refused, but not because %q: %s", why, body)
	}
}

// Withdrawn by its record, or by the revocation kept in its log while its
// record still says issued: refused on a route that issues nothing.
func TestAMachineWhoseGrantIsWithdrawnIsRefusedAtTheGate(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	if in, out, body := admitted(t, s, w.ctlAID, w.ctlSeed); !in || !out.YourGrantStands {
		t.Fatalf("a machine whose grant stands is not admitted as standing: %s", body)
	}
	g, _, _ := s.controllers().Get(w.ctlAID)
	if err := s.withdrawControllerGrant(g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "withdrawn")
	// Somebody who cannot sign as the machine is refused for that, before
	// the grant is looked at, and learns nothing of why the grant fails.
	if in, _, body := admitted(t, s, w.ctlAID, theSeedOfGrantFor(42)); in ||
		strings.Contains(body, "withdrawn") || !strings.Contains(body, "not signed by the machine") {
		t.Fatalf("an unproven caller was told: %s", body)
	}
	// Its record put back to issued: the kept log still ends revoked.
	if err := s.DataStore.UpdateCredentialStatus(g.CredentialSAID, "issued"); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "withdrawn in the registry")
	// Set aside with key log events that were never signed: refused, and
	// told that, not that it was withdrawn.
	if err := s.DataStore.UpdateCredentialStatus(g.CredentialSAID, credentialStatusDiscarded); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "set aside")
	// Its credential gone from the record.
	recordDB(t, s).Exec(`DELETE FROM credentials WHERE said = ?`, g.CredentialSAID)
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "not on record")
}

// A row that no longer says what its grant does is not acted on, at the gate
// or where a credential would be issued on its word.
func TestAGrantIsNotMadeOnAChangedMachinesWord(t *testing.T) {
	for name, change := range map[string]func(*ControllerGrant){
		"its grade":  func(g *ControllerGrant) { g.Grade = GradeScoped; g.ExpiresAt = time.Now().Add(time.Hour).UTC() },
		"its label":  func(g *ControllerGrant) { g.Label = "somebody else's laptop" },
		"its signer": func(g *ControllerGrant) { g.Signer = "EANOTHERSIGNER" },
	} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			s := w.s
			g, _, _ := s.controllers().Get(w.ctlAID)
			change(&g)
			if err := s.controllers().Put(g); err != nil {
				t.Fatal(err)
			}
			refusedSaying(t, s, w.ctlAID, w.ctlSeed, "no longer says")
			resetSeenSignatures(t)
			r := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "POST", "/api/credentials/issue", "{}", w.ctlSeed, "", time.Time{})
			if _, _, err := s.authorityOf(withController(r, g)); err == nil {
				t.Fatal("a changed row authorises a credential")
			}
		})
	}
}

// Granting is the owner's: a machine whose grant stands cannot grant another
// through the gate, and so never reaches the handler that would.
func TestAMachineCannotGrantAnotherThroughTheGate(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	other := grantFor(9, GradeEnrolled)
	body := `{"controller_aid":"` + other.ControllerAID + `","public_key":"` + other.PublicKey + `","label":"x","grade":"enrolled"}`
	resetSeenSignatures(t)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.router.ServeHTTP(rec, asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "POST", "/api/controllers", body, w.ctlSeed, "", time.Time{}))
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("a machine asking to grant another was not answered")
	}
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "owner") {
		t.Fatalf("a machine asked to grant another: %d %s", rec.Code, rec.Body.String())
	}
	if _, had, _ := s.controllers().Get(other.ControllerAID); had {
		t.Fatal("a machine granted another")
	}
}

// A grant waiting for the device that holds the key is admitted while it waits,
// and refused once that device refuses it or it expires there.
func TestAMachineWhoseWaitingGrantIsRefusedOrExpiresIsRefused(t *testing.T) {
	e := keyElsewhere(t)
	refused, expired := grantFor(5, GradeEnrolled), grantFor(6, GradeEnrolled)
	if rec := e.pairMachine(t, refused); rec.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rec.Code, rec.Body.String())
	}
	if in, _, body := admitted(t, e.s, refused.ControllerAID, theSeedOfGrantFor(5)); !in {
		t.Fatalf("a machine whose grant waits is refused: %s", body)
	}
	r := waiting(t, e.s)[0]
	rec := httptest.NewRecorder()
	e.s.handleRefuseSigningRequest(rec, withID(ownerRequest("POST", "/api/signing-requests/"+r.ID+"/refuse", strings.NewReader(`{}`), e.s), r.ID))
	refusedSaying(t, e.s, refused.ControllerAID, theSeedOfGrantFor(5), "refused on the device")

	if rec := e.pairMachine(t, expired); rec.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rec.Code, rec.Body.String())
	}
	x := waiting(t, e.s)[0]
	recordDB(t, e.s).Exec(`UPDATE signing_requests SET expires_at = ? WHERE id = ?`, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), x.ID)
	refusedSaying(t, e.s, expired.ControllerAID, theSeedOfGrantFor(6), "expired")
}

// A machine once granted whose row no longer names its grant is not taken for
// one paired before machines had grants, whether or not the row says a grant
// waits.
func TestAMachineOnceGrantedIsNotAdmittedWithoutItsGrant(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	g, _, _ := s.controllers().Get(w.ctlAID)
	g.CredentialSAID = ""
	if err := s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "no longer names its grant")
	g.CredentialPending = true
	if err := s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "no longer names its grant")
}

// A grant under the earlier schema version, still honoured, is remembered as
// a grant: its machine, blanked, is refused all the same.
func TestAnOlderSchemaGrantIsNotForgotten(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	g, _, _ := s.controllers().Get(w.ctlAID)
	if _, err := recordDB(t, s).Exec(`UPDATE credentials SET schema_said = ? WHERE said = ?`,
		schemas.ControllerGrantV11.Schema.SAID, g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	g.CredentialSAID = ""
	if err := s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "no longer names its grant")
}

// Where whether a machine was ever granted cannot be read, it is not admitted
// as one that never was.
func TestAMachineIsRefusedWhenItsGrantsCannotBeRead(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	g, _, _ := s.controllers().Get(w.ctlAID)
	g.CredentialSAID = ""
	if err := s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	if _, err := recordDB(t, s).Exec(`ALTER TABLE credentials RENAME TO credentials_away`); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, s, w.ctlAID, w.ctlSeed, "could not be read")
}

// A grant issued before transaction logs were kept cannot be shown to stand,
// and nothing shows it does not: the machine may still read, is told its grant
// does not stand, and authorises nothing.
func TestAMachineWhoseGrantPredatesItsLogStillReads(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	g, _, _ := s.controllers().Get(w.ctlAID)
	if _, err := recordDB(t, s).Exec(`DELETE FROM credential_tel_events WHERE acdc_said = ?`, g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	in, out, body := admitted(t, s, w.ctlAID, w.ctlSeed)
	if !in {
		t.Fatalf("a machine whose grant predates its log may not read: %s", body)
	}
	if out.YourGrantStands || out.WhyYourGrantDoesNotStand == "" {
		t.Fatalf("it is told its grant stands: %s", body)
	}
	resetSeenSignatures(t)
	r := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "POST", "/api/credentials/issue", "{}", w.ctlSeed, "", time.Time{})
	if _, _, err := s.authorityOf(withController(r, g)); err == nil {
		t.Fatal("a grant that cannot be shown to stand authorises a credential")
	}
}

// A grant kept behind another interaction waiting for the device has no request
// of its own yet, and is waiting all the same.
func TestAGrantKeptBehindStillWaits(t *testing.T) {
	e := keyElsewhere(t)
	first, second := grantFor(5, GradeEnrolled), grantFor(6, GradeEnrolled)
	for _, g := range []ControllerGrant{first, second} {
		if rec := e.pairMachine(t, g); rec.Code != http.StatusOK {
			t.Fatalf("pairing: %d %s", rec.Code, rec.Body.String())
		}
	}
	if len(waiting(t, e.s)) != 1 {
		t.Fatalf("the second grant is asked for beside the first: %+v", waiting(t, e.s))
	}
	if got := e.s.waitingStateOf(second.ControllerAID); got != SigningStatusPending {
		t.Fatalf("a grant kept behind another reads as %q, not waiting", got)
	}
	if in, _, body := admitted(t, e.s, second.ControllerAID, theSeedOfGrantFor(6)); !in {
		t.Fatalf("a machine whose grant waits behind another is refused: %s", body)
	}
}

// Who a machine speaks as is read from its record as it is when it is asked,
// never from the grant read when the request came in: a record removed, or a
// borrowed grant ended, in between, speaks for nobody.
func TestNobodySpeaksThroughAGrantGoneSinceTheGate(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	ask := func(g ControllerGrant) error {
		t.Helper()
		resetSeenSignatures(t)
		r := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/people/me/conversations", "", w.ctlSeed, "", time.Time{})
		_, _, err := s.thePersonAsking(withController(r, g))
		return err
	}
	g, _, _ := s.controllers().Get(w.ctlAID)
	if err := ask(g); err != nil {
		t.Fatalf("a machine whose grant stands cannot speak as its signer: %v", err)
	}
	g, _, _ = s.controllers().Get(w.ctlAID)
	if err := s.controllers().Revoke(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	if err := ask(g); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("a machine removed since the gate still speaks: %v", err)
	}
	ended := g
	ended.ExpiresAt = time.Now().Add(-time.Minute).UTC()
	if err := s.controllers().Put(ended); err != nil {
		t.Fatal(err)
	}
	if _, err := s.theStandingGrantOf(w.ctlAID, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("a grant ended since the gate still stands: %v", err)
	}
}

// A machine granted again while the key is elsewhere waits behind the
// withdrawal of the grant it replaces, and is not refused meanwhile.
func TestARegrantWaitsBehindItsWithdrawal(t *testing.T) {
	w := newControllerWorld(t)
	resetSeenSignatures(t)
	w.s.localOwnerSecret = testOwnerSecret
	e := moveTheKeyElsewhere(t, w.s)
	g, _, _ := e.s.controllers().Get(w.ctlAID)
	g.Label = "the laptop, renamed"
	if rec := e.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("granting again: %d %s", rec.Code, rec.Body.String())
	}
	now, _, _ := e.s.controllers().Get(w.ctlAID)
	if now.CredentialSAID != "" || !now.CredentialPending {
		t.Fatalf("the grant made again does not wait: %+v", now)
	}
	if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in {
		t.Fatalf("a machine granted again while the key is elsewhere is refused: %s", body)
	}
}

// onAnOwnerOnlyRoute is a POST to an owner-only route that the machine signs,
// declaring its body's digest unless told not to, served by the whole router.
// It reports what was answered and how much of the body was read.
func onAnOwnerOnlyRoute(t *testing.T, s *CoreServer, aid string, seed []byte, declared bool) (*httptest.ResponseRecorder, int64) {
	t.Helper()
	const route, body = "/api/lock/unlock", `{"secret":"x"}`
	if _, ownerOnly := isOwnerOnly("POST", route); !ownerOnly {
		t.Fatalf("POST %s is no longer owner-only; pick another owner-only route", route)
	}
	resetSeenSignatures(t)
	req := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), aid, "POST", route, body, seed, "", time.Time{})
	counted := &countingBody{total: int64(len(body))}
	req.Body = counted
	if declared {
		req.Header.Set(headerBodyDigest, digestOf(body))
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec, counted.served
}

// A machine whose grant was withdrawn is told so on an owner-only route, as
// on every other, and never that it may act for the owner. A machine whose
// grant stands is told the route is the owner's alone.
func TestAMachineWhoseGrantIsWithdrawnIsNotToldItMayActOnAnOwnerOnlyRoute(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s

	rec, read := onAnOwnerOnlyRoute(t, s, w.ctlAID, w.ctlSeed, true)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), reasonOwnerOnly) ||
		!strings.Contains(rec.Body.String(), "may act for you, but") || read != 0 {
		t.Fatalf("a machine whose grant stands, on an owner-only route: %d %s, %d bytes read", rec.Code, rec.Body.String(), read)
	}

	g, _, _ := s.controllers().Get(w.ctlAID)
	if err := s.withdrawControllerGrant(g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	rec, read = onAnOwnerOnlyRoute(t, s, w.ctlAID, w.ctlSeed, true)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "may act for you") ||
		!strings.Contains(rec.Body.String(), "no longer authorised") || !strings.Contains(rec.Body.String(), "withdrawn") {
		t.Fatalf("a machine whose grant was withdrawn, on an owner-only route, was told: %d %s", rec.Code, rec.Body.String())
	}
	if read != 0 {
		t.Fatalf("%d bytes of a refused request were read", read)
	}

	// Without the declared digest the signature cannot be checked unread, so
	// it is refused for the route at once, and still not told it may act.
	rec, read = onAnOwnerOnlyRoute(t, s, w.ctlAID, w.ctlSeed, false)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "may act for you") ||
		!strings.Contains(rec.Body.String(), reasonOwnerOnly) || read != 0 {
		t.Fatalf("a withdrawn machine with no declared digest: %d %s, %d bytes read", rec.Code, rec.Body.String(), read)
	}

	// Somebody who cannot sign as the machine learns neither.
	rec, _ = onAnOwnerOnlyRoute(t, s, w.ctlAID, theSeedOfGrantFor(42), true)
	if body := rec.Body.String(); rec.Code != http.StatusForbidden || strings.Contains(body, "may act for you") ||
		strings.Contains(body, "withdrawn") || !strings.Contains(body, "not signed by the machine") {
		t.Fatalf("an unproven caller on an owner-only route was told: %d %s", rec.Code, body)
	}
}
