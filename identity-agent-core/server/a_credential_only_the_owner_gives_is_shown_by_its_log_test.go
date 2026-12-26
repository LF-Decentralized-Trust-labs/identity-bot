package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/activitylog"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// neverIssued is a record that says issuer issued holder a credential outside a
// registry, whose contents fit its identifier, and that no log holds.
func neverIssued(t *testing.T, issuer, schema, holder string, claims map[string]any) store.CredentialRecord {
	t.Helper()
	with := map[string]any{"dt": "2026-12-20T00:00:00.000000+00:00"}
	for k, v := range claims {
		with[k] = v
	}
	data, _ := json.Marshal(with)
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: schema, Issuer: issuer, Recipient: holder, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return store.CredentialRecord{SAID: cred.SAID, IssuerAID: issuer, HolderAID: holder, SchemaSAID: schema, IxnSAID: "Eixn",
		AcdcJson: base64.StdEncoding.EncodeToString(raw), IssuedAt: "2026-12-20T00:00:00Z", Status: "issued", Format: "acdc"}
}

// issuedByTheOwner issues a credential over the route, as the owner.
func issuedByTheOwner(t *testing.T, s *CoreServer, schema, holder string, claims map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"schema_said": schema, "holder_aid": holder, "claims": claims})
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local(http.MethodPost, "/api/credential/issue", string(b)))
	var made struct {
		SAID string `json:"acdc_said"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &made)
	if rec.Code != http.StatusCreated || made.SAID == "" {
		t.Fatalf("issuing: %d %s", rec.Code, rec.Body)
	}
	return made.SAID
}

// listedAsNotIssued are the identifiers in that part of the owner's list.
func listedAsNotIssued(t *testing.T, s *CoreServer) map[string]bool {
	t.Helper()
	all, err := s.DataStore.GetCredentials()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, g := range s.grantsToLookThrough(all).NotIssued.Grants {
		out[g.SAID] = !g.InForce
	}
	return out
}

func logNotRead(t *testing.T, s *CoreServer, said string) []activitylog.InvocationEvent {
	t.Helper()
	rows, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: credentialLogNotRead, CorrelationID: said})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// damages changes the event of this identity's key log that anchors said.
func damages(t *testing.T, s *CoreServer, said, set string) {
	t.Helper()
	done, err := recordDB(t, s).Exec(`UPDATE kel SET `+set+` WHERE aid = ?1 AND instr(event_json, ?2) > 0`, s.OwnerRootAID(), said)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := done.RowsAffected(); n != 1 {
		t.Fatalf("%d events damaged", n)
	}
}

// Every kind of credential only the owner has issued, and one of a schema not
// carried here, counts where the key log shows it issued, and nowhere else: a
// record alone gives nothing, whoever it says issued it, and the owner reads
// which it is in Activity and in the list.
func TestACredentialOnlyTheOwnerGivesCountsOnlyWhereTheKeyLogShowsIt(t *testing.T) {
	s := newControllerWorld(t).s
	own := s.OwnerRootAID()
	kinds := map[string]map[string]any{aSchemaNobodyHereCarries: {"anything": "x"}}
	for said, sc := range schemas.Catalog {
		if schemas.WhoMayHaveItIssued(said) == schemas.TheOwner {
			kinds[said] = claimsOfASchema(t, sc)
		}
	}
	if len(kinds) < 5 {
		t.Fatalf("%d kinds", len(kinds))
	}
	issued, madeUp := map[string]string{}, map[string]store.CredentialRecord{}
	for schema, claims := range kinds {
		issued[schema] = issuedByTheOwner(t, s, schema, "Eholder", claims)
		for _, issuer := range []string{own, "EsomeOtherIssuer"} {
			c := neverIssued(t, issuer, schema, "Enobody", claims)
			madeUp[asStoredBefore(t, s, c)] = c
		}
	}
	for _, when := range []string{"before a start", "after a start"} {
		for schema, said := range issued {
			if !s.HoldsValidCredential("Eholder", schema, own) {
				t.Errorf("%s, %s that the owner issued does not count", when, schema)
			}
			if listedAsNotIssued(t, s)[said] {
				t.Errorf("%s, %s that the owner issued is listed as not issued", when, schema)
			}
		}
		for said, c := range madeUp {
			if s.HoldsValidCredential("Enobody", c.SchemaSAID, "") || s.HoldsValidCredential("Enobody", c.SchemaSAID, c.IssuerAID) {
				t.Errorf("%s, %s by %s that nobody issued counts", when, c.SchemaSAID, c.IssuerAID)
			}
			if !listedAsNotIssued(t, s)[said] {
				t.Errorf("%s, %s by %s is not in the owner's list", when, c.SchemaSAID, c.IssuerAID)
			}
		}
		s.settleTheCredentials()
	}
	for _, said := range issued {
		if n := len(whyNotKnown(t, s, said)); n != 0 {
			t.Errorf("%d rows about one the owner issued", n)
		}
	}
	for said, c := range madeUp {
		if rows := whyNotKnown(t, s, said); len(rows) != 1 || !strings.Contains(rows[0].Reason, "issue it again") {
			t.Errorf("of %s the owner reads %+v", c.SchemaSAID, rows)
		}
		if now := held(t, s, said).Status; now != "issued" {
			t.Errorf("its record was changed to %q", now)
		}
	}
	// One somebody else issued and this identity received is none of these.
	received := neverIssued(t, "EsomeOtherIssuer", schemas.ProofOfAge.SAID, own, map[string]any{"over_21": true})
	received.Status, received.IxnSAID = store.CredentialReceived, ""
	asStoredBefore(t, s, received)
	s.settleTheCredentials()
	if listedAsNotIssued(t, s)[received.SAID] || len(whyNotKnown(t, s, received.SAID)) != 0 {
		t.Error("a received credential is said not to be issued")
	}
}

// One that somebody else truly issued, and whose log is kept here, is not taken for
// one this identity issued, though its record says so.
func TestOnlyOurOwnLogShowsWhatOnlyTheOwnerGives(t *testing.T) {
	them, s := newControllerWorld(t).s, newControllerWorld(t).s
	said := issuedByTheOwner(t, them, schemas.ProofOfAge.SAID, "Eholder", map[string]any{"over_21": true})
	events, err := them.DataStore.GetEvents(them.OwnerRootAID())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if err := s.DataStore.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	if log, err := s.readIssuersKeyLog(them.OwnerRootAID()); err != nil || log.broken != nil || log.issued[said] != said {
		t.Fatalf("their log is not kept here whole: %+v, %v", log, err)
	}
	asStoredBefore(t, s, held(t, them, said))
	if s.HoldsValidCredential("Eholder", schemas.ProofOfAge.SAID, "") {
		t.Error("it counts")
	}
}

// One issued to a contact is issued by this identity's own identifier with them,
// and counts by that identifier's key log, for as long as they are a contact.
func TestACredentialIssuedToAContactCountsByTheLogOfOurIdentifierWithThem(t *testing.T) {
	s := adoptingOwner(t)
	al, err := activitylog.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	s.ActivityLog = al
	c := meetsAContact(t, s)
	claims := map[string]any{"dependent_name": "Sam", "guardian_type": "minor_child"}
	said := issuedByTheOwner(t, s, schemas.Guardianship.SAID, c.AID, claims)
	if got := held(t, s, said).IssuerAID; got != c.RelationshipAID {
		t.Fatalf("issued by %s", got)
	}
	madeUp := neverIssued(t, c.RelationshipAID, schemas.ProofOfAge.SAID, c.AID, map[string]any{"over_21": true})
	asStoredBefore(t, s, madeUp)
	for range 2 {
		if !s.HoldsValidCredential(c.AID, schemas.Guardianship.SAID, c.RelationshipAID) {
			t.Error("the one that was issued does not count")
		}
		if s.HoldsValidCredential(c.AID, schemas.ProofOfAge.SAID, "") {
			t.Error("the one nobody issued counts")
		}
		s.settleTheCredentials()
	}
	if len(whyNotKnown(t, s, said)) != 0 || len(whyNotKnown(t, s, madeUp.SAID)) != 1 {
		t.Error("the owner is not told of the one nobody issued, and of it alone")
	}
	if code := deletedOverTheRoute(s, c.AID); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if s.HoldsValidCredential(c.AID, schemas.Guardianship.SAID, "") {
		t.Error("it counts once its log is gone with the contact")
	}
}

// Making a guardianship leaves the key log whole: what is issued next is anchored in
// a log that verifies, and counts.
func TestAGuardianshipLeavesNoGapInTheKeyLog(t *testing.T) {
	w := newControllerWorld(t)
	if rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, "/api/guardianship/", map[string]any{"type": "minor_child", "dependent_name": "Pat"}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code, rec.Body)
	}
	if err := w.s.itsKeyLogHolds(w.s.OwnerRootAID()); err != nil {
		t.Error(err)
	}
	said := aGrantFor(t, w.s, "Eone")
	if g := w.s.findCapabilityGrant("Eone"); g == nil || g.SAID != said {
		t.Error("a grant given after a guardianship does not count")
	}
}

// A grant counts only where its issuer's key log verifies as far as the event that
// anchors it, signatures and all.
func TestAGrantAnchoredByAnEventNobodySignedDoesNotCount(t *testing.T) {
	for name, set := range map[string]string{
		"no signature": `cesr_signature = '', signatures = ''`,
		"a wrong one":  `cesr_signature = 'AAnonsense', signatures = '["AAnonsense"]'`,
		"another event's": `cesr_signature = (SELECT cesr_signature FROM kel WHERE aid = ?1 AND seq_num = 0),
			signatures = (SELECT signatures FROM kel WHERE aid = ?1 AND seq_num = 0)`,
	} {
		t.Run(name, func(t *testing.T) {
			s := newControllerWorld(t).s
			before := aGrantFor(t, s, "Eone")
			in := aGrantFor(t, s, "Etwo")
			damages(t, s, in, set)
			s.settleTheCredentials()
			if g := s.findCapabilityGrant("Eone"); g == nil || g.SAID != before {
				t.Error("the grant anchored before it does not count")
			}
			if s.findCapabilityGrant("Etwo") != nil {
				t.Error("it counts")
			}
			if len(logNotRead(t, s, in)) != 1 || len(whyNotKnown(t, s, in)) != 0 {
				t.Error("the owner is not told that its log can't be read, and that alone")
			}
		})
	}
}

func aGrantFor(t *testing.T, s *CoreServer, agent string) string {
	t.Helper()
	said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(agent, err)
	}
	return said
}

// A grant whose withdrawal is still asked of the device that holds the key is not
// in force, though its record was written over with the one from before.
func TestAGrantWhoseWithdrawalIsAskedForDoesNotComeBack(t *testing.T) {
	s := newControllerWorld(t).s
	said, other := aGrantFor(t, s, "Eone"), aGrantFor(t, s, "Etwo")
	if err := s.DataStore.SavePendingIssuance("asked", `{"kind":"grant-revocation","revokes":"`+said+`"}`); err != nil {
		t.Fatal(err)
	}
	s.settleTheCredentials()
	if now := held(t, s, said).Status; now != credentialStatusWithdrawing {
		t.Errorf("its record says %q", now)
	}
	if s.findCapabilityGrant("Eone") != nil {
		t.Error("it is in force")
	}
	if g := s.findCapabilityGrant("Etwo"); g == nil || g.SAID != other {
		t.Error("the other grant is not in force")
	}
}

// aStoreThatCounts counts how often a key log is read.
type aStoreThatCounts struct {
	store.Store
	keyLogs int
}

func (c *aStoreThatCounts) GetEvents(aid string) ([]store.EventRecord, error) {
	c.keyLogs++
	return c.Store.GetEvents(aid)
}

// A list of many grants reads their issuer's key log once, also where nothing
// was found of them before and where that log is damaged.
func TestAListReadsTheKeyLogOnce(t *testing.T) {
	s := newControllerWorld(t).s
	agents := []string{"Eone", "Etwo", "Ethree", "Efour"}
	var saids []string
	for _, a := range agents {
		saids = append(saids, aGrantFor(t, s, a))
	}
	counts := &aStoreThatCounts{Store: s.DataStore}
	replaceStore(t, s, counts)
	reads := func(want int, ask func()) {
		t.Helper()
		s.logsShowed.forget()
		counts.keyLogs = 0
		ask()
		if counts.keyLogs != want {
			t.Errorf("the key log was read %d times, want %d", counts.keyLogs, want)
		}
	}
	list := func(want int) func() {
		return func() {
			each, err := s.grantsHeldByEach(agents, true)
			if err != nil || len(each) != want {
				t.Errorf("%d hold a grant in force, want %d (%v)", len(each), want, err)
			}
		}
	}
	reads(1, list(4))
	reads(1, func() { listedAsNotIssued(t, s) })
	damages(t, s, saids[1], `raw_bytes_b64 = ''`)
	reads(1, list(1))
	reads(1, func() { listedAsNotIssued(t, s) })
}

// While the key log is damaged nothing is issued, since it would not count, and
// whoever asked reads why and what to do.
func TestNothingIsIssuedWhileTheKeyLogDoesNotHoldTogether(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	owner := theOwnerAndAComputer[0]
	aGrantFor(t, s, "Eone")
	in := aGrantFor(t, s, "Etwo")
	damages(t, s, in, `raw_bytes_b64 = ''`)
	kept := func() (int, int) {
		events, _ := s.DataStore.GetEvents(s.OwnerRootAID())
		creds, _ := s.DataStore.GetCredentials()
		return len(events), len(creds)
	}
	events, creds := kept()
	says := func(what, said string) {
		if !strings.Contains(said, "key log is damaged") || !strings.Contains(said, "from a backup made before the damage") {
			t.Errorf("%s: %s", what, said)
		}
	}
	if _, err := s.issueCapabilityGrant(anAIAgent(s, "Ethree", "system.info.read"), coretypes.Authority{}); err == nil {
		t.Error("a grant was issued")
	} else {
		says("a grant", err.Error())
	}
	guardianship := map[string]any{"schema_said": schemas.Guardianship.SAID, "holder_aid": "Eguardian",
		"claims": map[string]any{"dependent_name": "Sam", "guardian_type": "minor_child"}}
	for path, body := range map[string]any{
		"/api/credential/issue":   guardianship,
		"/api/credential/prepare": guardianship,
		"/api/guardianship/":      map[string]any{"type": "minor_child", "dependent_name": "Pat"},
	} {
		rec := owner.ask(t, w, http.MethodPost, path, body)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: %d", path, rec.Code)
		}
		says(path, rec.Body.String())
	}
	if e, c := kept(); e != events || c != creds {
		t.Errorf("%d events and %d credentials, were %d and %d", e, c, events, creds)
	}
	if all, _ := s.DataStore.GetGuardianships(); len(all) != 0 {
		t.Error("a guardianship was made")
	}
}

// A log that is damaged while the Identity Agent runs is said to the owner when a
// request first finds it, once.
func TestTheOwnerIsToldOfADamagedLogWhenItIsFound(t *testing.T) {
	s := newControllerWorld(t).s
	said := aGrantFor(t, s, "Eone")
	s.settleTheCredentials()
	damages(t, s, said, `raw_bytes_b64 = ''`)
	s.logsShowed.forget()
	for range 2 {
		if s.findCapabilityGrant("Eone") != nil {
			t.Fatal("it counts")
		}
		if rows := logNotRead(t, s, said); len(rows) != 1 || !strings.Contains(rows[0].Reason, "from a backup made before the damage") {
			t.Fatalf("the owner reads %+v", rows)
		}
		s.logsShowed.forget()
	}
}

// Where the credential's own log is damaged, granting again is what helps, and is
// what the owner reads.
func TestAGrantWhoseOwnLogIsDamagedIsGrantedAgain(t *testing.T) {
	s := newControllerWorld(t).s
	said := aGrantFor(t, s, "Eone")
	if _, err := recordDB(t, s).Exec(`UPDATE credential_tel_events SET raw_b64 = 'AAAA' WHERE acdc_said = ?`, said); err != nil {
		t.Fatal(err)
	}
	s.settleTheCredentials()
	if rows := logNotRead(t, s, said); len(rows) != 1 || !strings.Contains(rows[0].Reason, "grant it again") || strings.Contains(rows[0].Reason, "backup") {
		t.Errorf("the owner reads %+v", rows)
	}
	again := aGrantFor(t, s, "Eone")
	if g := s.findCapabilityGrant("Eone"); g == nil || g.SAID != again {
		t.Error("granted again, it is not in force")
	}
}

// What the owner is told to do of a damaged key log helps: set up again from a
// backup made before the damage, the grants in that backup count, and one given
// after it is given again.
func TestARestoreFromBeforeTheDamageBringsTheGrantsBack(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	aid := person.OwnerRootAID()
	bobHoldsTheLog := func() {
		t.Helper()
		events, err := person.DataStore.GetEvents(aid)
		if err != nil {
			t.Fatal(err)
		}
		have, _ := bob.svc.Store.GetKelEvents(aid)
		for _, ev := range events[len(have):] {
			raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
			if err := bob.takes(t, aid, raw, ev.ControllerSignatures()[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
	one := aGrantFor(t, person, "Eone")
	bobHoldsTheLog()
	archive := aPersonsArchive(t, person)
	aGrantFor(t, person, "Etwo")
	bobHoldsTheLog()
	damages(t, person, one, `raw_bytes_b64 = ''`)
	person.logsShowed.forget()
	if person.findCapabilityGrant("Eone") != nil || person.findCapabilityGrant("Etwo") != nil {
		t.Fatal("a grant counts by a damaged log")
	}

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the restore: %d %s", w.Code, w.Body)
	}
	if g := restored.findCapabilityGrant("Eone"); g == nil || g.SAID != one {
		t.Errorf("the grant in the backup is not in force: %+v", g)
	}
	two := aGrantFor(t, restored, "Etwo")
	if g := restored.findCapabilityGrant("Etwo"); g == nil || g.SAID != two {
		t.Errorf("granted again, it is not in force: %+v", g)
	}

}
