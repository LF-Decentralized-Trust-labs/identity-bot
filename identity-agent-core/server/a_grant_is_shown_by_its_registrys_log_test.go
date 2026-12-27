package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/agentbody"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// builtOnly is a record of a credential that names this identity and its
// registry, whose contents fit its identifier, and that was never issued.
func builtOnly(t *testing.T, s *CoreServer, schema, holder string, claims map[string]any) store.CredentialRecord {
	t.Helper()
	registry, err := s.ensureRegistry(s.OwnerRootAID())
	if err != nil {
		t.Fatal(err)
	}
	claims["dt"] = "2026-12-20T00:00:00.000000+00:00"
	data, _ := json.Marshal(claims)
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: schema, Issuer: s.OwnerRootAID(), Recipient: holder, Registry: registry, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return store.CredentialRecord{SAID: cred.SAID, IssuerAID: s.OwnerRootAID(), HolderAID: holder, SchemaSAID: schema,
		AcdcJson: base64.StdEncoding.EncodeToString(raw), IssuedAt: "2099-01-01T00:00:00Z", Status: "issued", Format: "acdc", RegistrySAID: registry}
}

// asStoredBefore writes a record as it is, past the rule for the table, as an
// earlier version's store may hold it.
func asStoredBefore(t *testing.T, s *CoreServer, c store.CredentialRecord) string {
	t.Helper()
	if _, err := recordDB(t, s).Exec(`INSERT OR REPLACE INTO credentials (said, issuer_aid, holder_aid, schema_said, acdc_json, ixn_said, issued_at, status, format, registry_said, iss_said)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, c.SAID, c.IssuerAID, c.HolderAID, c.SchemaSAID, c.AcdcJson, c.IxnSAID, c.IssuedAt, c.Status, "acdc", c.RegistrySAID, c.IssSAID); err != nil {
		t.Fatal(err)
	}
	return c.SAID
}

func (w *anAppWorld) answersTheKey(t *testing.T, key ed25519Key) int {
	t.Helper()
	was := w.appKey
	w.appKey = key
	defer func() { w.appKey = was }()
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, w.signedAsTheApp(t, http.MethodGet, "/api/app-reads/agent-1", ""))
	return rec.Code
}

// A body and a grant of an app that name the identity's registry and that its log
// does not hold make no key the app's, and take nothing from the app there is.
func TestABodyAndAGrantThatNoLogShowsAreNotAnApps(t *testing.T) {
	onlyAddons(t, anAddOnWithAnAppRoute())
	other := aPersonsKey(77)
	host, vk, _ := agentbody.Identity(other)
	body := map[string]any{"host": host, "verkey": vk}
	caps := map[string]any{"capabilities": []string{"agent.message.read"}}
	for name, damage := range map[string]func(*store.CredentialRecord){
		"contents that fit the identifier": func(*store.CredentialRecord) {},
		"contents that do not": func(c *store.CredentialRecord) {
			raw, _ := base64.StdEncoding.DecodeString(c.AcdcJson)
			c.AcdcJson = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "2026-12-20", "2026-12-21", 1)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAnAppWorld(t)
			s := w.cw.s
			stored := func(schema string, claims map[string]any) string {
				c := builtOnly(t, s, schema, appAID, claims)
				damage(&c)
				return asStoredBefore(t, s, c)
			}
			b := stored(schemas.AppBody.Schema.SAID, body)
			g := stored(schemas.AppGrant.Schema.SAID, caps)
			for _, when := range []string{"before a start", "after a start"} {
				if code := w.answersTheKey(t, other); code != http.StatusForbidden {
					t.Errorf("%s, the key of a body nobody issued: %d", when, code)
				}
				if code := w.answersTheKey(t, w.appKey); code != http.StatusOK {
					t.Errorf("%s, the app itself: %d", when, code)
				}
				s.settleTheCredentials()
			}
			for said, todo := range map[string]string{b: "approve its machine again", g: "grant it again"} {
				if rows := whyNotKnown(t, s, said); len(rows) != 1 || !strings.Contains(rows[0].Reason, todo) || !strings.Contains(rows[0].Reason, "does not show that it was issued") {
					t.Errorf("the owner reads %+v", rows)
				}
				if now := held(t, s, said).Status; now != "issued" {
					t.Errorf("its record was changed to %q", now)
				}
			}
			for _, said := range []string{w.body, w.grant} {
				if n := len(whyNotKnown(t, s, said)); n != 0 {
					t.Errorf("%d rows about the app's own", n)
				}
			}
			all, err := s.DataStore.GetCredentials()
			if err != nil {
				t.Fatal(err)
			}
			listed := s.grantsToLookThrough(all).NotIssued.Grants
			if len(listed) != 2 || listed[0].InForce || listed[1].InForce {
				t.Errorf("listed as not issued: %+v", listed)
			}
			// Withdrawn, it takes nothing from the app's own grant either.
			if err := s.DataStore.UpdateCredentialStatus(g, "revoked"); err != nil {
				t.Fatal(err)
			}
			if code := w.answersTheKey(t, w.appKey); code != http.StatusOK {
				t.Errorf("the app, once the other grant is revoked: %d", code)
			}
			// The app without its own grant.
			withoutItsRecord(t, s, w.grant)
			withItsRecordAs(t, s, g, "issued")
			if code := w.answersTheKey(t, w.appKey); code != http.StatusForbidden {
				t.Errorf("the app with only a grant nobody issued: %d", code)
			}
		})
	}
}

// A record under the identifier of a grant that was issued counts only as that
// grant: with its contents, holder, schema, issuer and registry.
func TestARecordCountsOnlyAsTheGrantThatWasIssued(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	genuine := held(t, s, said)
	wide := builtOnly(t, s, schemas.AIAgentGrant.Schema.SAID, agent, map[string]any{"name": "x", "capabilities": []string{"agent.create"}})
	for name, change := range map[string]func(*store.CredentialRecord){
		"other contents":   func(c *store.CredentialRecord) { c.AcdcJson = wide.AcdcJson },
		"another holder":   func(c *store.CredentialRecord) { c.HolderAID = "Eanother" },
		"another schema":   func(c *store.CredentialRecord) { c.SchemaSAID = schemas.AIAgentGrantV11.Schema.SAID },
		"another registry": func(c *store.CredentialRecord) { c.RegistrySAID = "Eanother" },
		"another issuer":   func(c *store.CredentialRecord) { c.IssuerAID = "Eanother" },
	} {
		c := genuine
		change(&c)
		asStoredBefore(t, s, c)
		if s.HoldsValidCredential(c.HolderAID, c.SchemaSAID, "") || s.HoldsValidCredential(c.HolderAID, c.SchemaSAID, c.IssuerAID) {
			t.Errorf("%s: it counts", name)
		}
	}
	asStoredBefore(t, s, genuine)
	if g := s.findCapabilityGrant(agent); g == nil || g.SAID != said {
		t.Errorf("the grant as it was issued does not count: %+v", g)
	}
}

// A grant whose withdrawal a log holds does not count, whatever its record says,
// and its record says so after a start.
func TestAGrantWithdrawnInItsLogDoesNotCount(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	if s.findCapabilityGrant(agent) == nil {
		t.Fatal("it does not count")
	}
	rec := held(t, s, said)
	if done, err := s.revokeIssuedCredential(&rec); err != nil || !done {
		t.Fatal(done, err)
	}
	if now := held(t, s, said).Status; now != "issued" {
		t.Fatalf("the record says %q", now)
	}
	if s.findCapabilityGrant(agent) != nil {
		t.Error("it counts, withdrawn in its log")
	}
	s.settleTheCredentials()
	if now := held(t, s, said).Status; now != "revoked" {
		t.Errorf("after a start the record says %q", now)
	}
	if n := len(whyNotKnown(t, s, said)); n != 0 {
		t.Errorf("%d rows about a grant the owner withdrew", n)
	}
}

// aLogThatIsNotRead fails to read the registry's log while broken, and counts
// what is asked of it.
type aLogThatIsNotRead struct {
	store.Store
	broken bool
	reads  int
}

func (l *aLogThatIsNotRead) GetCredentialTEL(registry, said string) ([]store.CredentialTELEvent, error) {
	l.reads++
	if l.broken {
		return nil, errors.New("the log could not be read")
	}
	return l.Store.GetCredentialTEL(registry, said)
}

// A log that cannot be read is not one that shows nothing: the grant does not
// count meanwhile, its owner is told that and nothing else, its record stays, and
// it counts again once the log can be read.
func TestAGrantWhoseLogCannotBeReadWaitsForIt(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	was := held(t, s, said)
	log := &aLogThatIsNotRead{Store: s.DataStore, broken: true}
	replaceStore(t, s, log)
	s.settleTheCredentials()
	if s.findCapabilityGrant(agent) != nil {
		t.Error("it counts while its log cannot be read")
	}
	if reads := log.reads; s.findCapabilityGrant(agent) != nil || log.reads != reads {
		t.Error("the log is read again at once")
	}
	if n := len(whyNotKnown(t, s, said)); n != 0 {
		t.Errorf("the owner is told %d times that it was not issued", n)
	}
	told, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: credentialLogNotRead, CorrelationID: said, Limit: 5})
	if err != nil || len(told) != 1 || !strings.Contains(told[0].Reason, "in force again once that log can be read") {
		t.Errorf("the owner reads %+v, %v", told, err)
	}
	if now := held(t, s, said); now != was {
		t.Errorf("its record changed: %+v", now)
	}
	log.broken = false
	// A minute later.
	s.logsShowed.mu.Lock()
	f := s.logsShowed.found[said]
	f.until = time.Now().Add(-time.Second)
	s.logsShowed.found[said] = f
	s.logsShowed.mu.Unlock()
	if g := s.findCapabilityGrant(agent); g == nil || g.SAID != said {
		t.Errorf("it does not count again: %+v", g)
	}
}

// Once a start has looked, asking what an AI agent or an app may do reads no log.
func TestNoRequestReadsALogAgain(t *testing.T) {
	onlyAddons(t, anAddOnWithAnAppRoute())
	w := newAnAppWorld(t)
	s := w.cw.s
	log := &aLogThatIsNotRead{Store: s.DataStore}
	replaceStore(t, s, log)
	s.settleTheCredentials()
	if log.reads == 0 {
		t.Fatal("a start read no log")
	}
	log.reads = 0
	for range 3 {
		if code := w.answersTheKey(t, w.appKey); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	if log.reads != 0 {
		t.Errorf("three requests read the log %d times", log.reads)
	}
}

// A damaged event of the key log leaves the grants anchored before it as they
// were; one anchored in it or after it is not known to be issued, which is not
// said to be "not issued".
func TestADamagedKeyLogLeavesTheGrantsBeforeIt(t *testing.T) {
	for name, bytes := range map[string]string{
		"its bytes gone":           `''`,
		"the bytes of another one": `(SELECT raw_bytes_b64 FROM kel WHERE aid = ?1 AND seq_num = 0)`,
	} {
		t.Run(name, func(t *testing.T) {
			s := newControllerWorld(t).s
			issue := func(agent string) store.CredentialRecord {
				said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
				if err != nil {
					t.Fatal(err)
				}
				return held(t, s, said)
			}
			before, in, after := issue("Eone"), issue("Etwo"), issue("Ethree")
			done, err := recordDB(t, s).Exec(`UPDATE kel SET raw_bytes_b64 = `+bytes+` WHERE aid = ?1 AND instr(event_json, ?2) > 0`, s.OwnerRootAID(), in.SAID)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := done.RowsAffected(); n != 1 {
				t.Fatalf("%d events damaged", n)
			}
			s.logsShowed.forget()
			for what, c := range map[string]struct {
				rec  store.CredentialRecord
				want shownByTheLogs
			}{"before it": {before, shownIssued}, "in it": {in, shownKeyLogUnread}, "after it": {after, shownKeyLogUnread}} {
				if got := s.whatTheLogsShow(c.rec, nil); got != c.want {
					t.Errorf("anchored %s: %v, want %v", what, got, c.want)
				}
			}
		})
	}
}

// A record brought back by a restore is looked at like any other.
func TestARestoredRecordNoLogShowsDoesNotCount(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	c := builtOnly(t, s, schemas.AIAgentGrant.Schema.SAID, agent, map[string]any{"name": "x", "capabilities": []string{"agent.create"}})
	if _, err := s.DataStore.RestoreCredential(c); err != nil {
		t.Fatal(err)
	}
	if held(t, s, c.SAID).Status != "issued" {
		t.Fatal("it was not brought back")
	}
	if g := s.findCapabilityGrant(agent); g != nil {
		t.Errorf("it counts: %+v", g)
	}
	s.recoveryService().TheRestoreIsLive("")
	if n := len(whyNotKnown(t, s, c.SAID)); n != 1 {
		t.Errorf("%d rows about it once the restore is live", n)
	}
}

// A record nobody issued, dated before every other, shuts out no grant issued
// under the first version of the template.
func TestARecordNobodyIssuedDoesNotDateTheEdges(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	c := builtOnly(t, s, schemas.AIAgentGrant.Schema.SAID, "Eagentaid", map[string]any{"name": "x"})
	c.IssuedAt = "2026-01-01T00:00:00Z"
	asStoredBefore(t, s, c)
	first := store.CredentialRecord{SchemaSAID: schemas.AIAgentGrantV1.Schema.SAID, IssuedAt: "2026-10-21T00:00:00Z"}
	if s.issuedUnderFirstVersionTooLate(&first) {
		t.Error("a grant of the first version is taken as issued too late")
	}
}

// Every kind of grant and body, issued as an organization's are, counts after a
// start.
func TestWhatWasIssuedCountsAfterAStart(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	var saids []string
	for _, schema := range append(slices.Clone(schemas.AIAgentGrantSAIDs), schemas.AppGrant.Schema.SAID,
		schemas.AIAgentBody.Schema.SAID, schemas.AIAgentBodyV1.Schema.SAID, schemas.AppBody.Schema.SAID) {
		saids = append(saids, inTheRegistry(t, s, schema, "Eholder", map[string]any{"name": "x"}))
	}
	s.logsShowed.forget()
	s.settleTheCredentials()
	for _, said := range saids {
		if c := held(t, s, said); !s.isInForce(c) || len(whyNotKnown(t, s, said)) != 0 {
			t.Errorf("a %s does not count", c.CredentialType)
		}
	}
}
