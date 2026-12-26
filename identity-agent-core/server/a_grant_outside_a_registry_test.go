package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/agentbody"
	"identity-agent-core/asset"
	"identity-agent-core/authorisation"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// outsideARegistry issues a credential as this identity with no registry named,
// and keeps its record.
func outsideARegistry(t *testing.T, s *CoreServer, schema, holder string, claims map[string]any) string {
	t.Helper()
	own := s.OwnerRootAID()
	made, err := s.KeriDriver.IssueCredential(own, claims, schema, holder, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveOwnInteraction(own, made.IxnEvent, made.IxnRawBytesB64, made.SequenceNumber, ""); err != nil {
		t.Fatal(err)
	}
	rec := s.issuedCredentialRecord(made.AcdcSaid, own, holder, schema, made.AcdcJsonB64, made.IxnSaid, "")
	rec.IssuedAt = "2099-01-01T00:00:00Z" // newer than any beside it
	if err := s.DataStore.SaveCredential(rec); err != nil {
		t.Fatal(err)
	}
	return made.AcdcSaid
}

// inTheRegistry issues a credential as this identity into its registry, and keeps
// its record, with no check of the claims.
func inTheRegistry(t *testing.T, s *CoreServer, schema, holder string, claims map[string]any) string {
	t.Helper()
	return inTheRegistryNaming(t, s, schema, holder, claims, nil).SAID
}

func inTheRegistryNaming(t *testing.T, s *CoreServer, schema, holder string, claims, edges map[string]any) store.CredentialRecord {
	t.Helper()
	own := s.OwnerRootAID()
	registry, err := s.ensureRegistry(own)
	if err != nil {
		t.Fatal(err)
	}
	s.engineKeepsCredentialLogs()
	made, err := s.KeriDriver.IssueCredentialInRegistry(own, claims, schema, holder, edges, registry)
	if err != nil {
		t.Fatal(err)
	}
	rec := s.issuedCredentialRecord(made.AcdcSaid, own, holder, schema, made.AcdcJsonB64, made.IxnSaid, "")
	rec.IssuedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
	rec.RegistrySAID, rec.IssSAID = registry, made.IssSaid
	if err := s.DataStore.SaveCredential(rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func anAIAgent(s *CoreServer, aid string, caps ...string) *asset.Asset {
	return &asset.Asset{ID: "a1", DisplayName: "Researcher", AssetType: "ai_agent", PairwiseAID: aid,
		DelegatorAID: s.OwnerRootAID(), Capabilities: caps}
}

func saidsOf(creds []store.CredentialRecord) (out []string) {
	for _, c := range creds {
		out = append(out, c.SAID)
	}
	return out
}

// A grant outside a registry is not the one in force, however new. It is still
// found among what the AI agent was ever issued, and a new grant withdraws it.
func TestAGrantOutsideARegistryIsNotInForceAndIsStillWithdrawn(t *testing.T) {
	w := newControllerWorld(t)
	s, h := w.s, hostWrapper{s: w.s}
	const agent = "Eagentaid"
	proper, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	wide := outsideARegistry(t, s, schemas.AIAgentGrant.Schema.SAID, agent, map[string]any{"name": "x", "capabilities": []string{"agent.create"}})
	if g := s.findCapabilityGrant(agent); g == nil || g.SAID != proper {
		t.Errorf("in force is %+v, want %s", g, proper)
	}
	if got := saidsOf(h.GrantsHeldBy(agent, true)); !slices.Equal(got, []string{proper}) {
		t.Errorf("usable: %v", got)
	}
	if got := saidsOf(h.GrantsHeldBy(agent, false)); !slices.Equal(got, []string{wide, proper}) {
		t.Errorf("ever issued: %v", got)
	}
	if got := saidsOf(s.capabilityGrantsStanding(schemas.AIAgentGrant, agent)); !slices.Equal(got, []string{wide, proper}) {
		t.Errorf("what a new grant replaces: %v", got)
	}
	next, err := s.issueCapabilityGrant(anAIAgent(s, agent), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	for _, said := range []string{proper, wide} {
		if now := held(t, s, said).Status; now != "revoked" {
			t.Errorf("%s is %q once %s replaced it", said, now, next)
		}
	}
}

// A key an App Body outside a registry names is no app's, and an App Grant
// outside one gives an app nothing and takes nothing from the one it has.
func TestAnAppRestsOnNoCredentialOutsideARegistry(t *testing.T) {
	onlyAddons(t, anAddOnWithAnAppRoute())
	w := newAnAppWorld(t)
	s := w.cw.s
	asTheApp := func(key ed25519Key) int {
		was := w.appKey
		w.appKey = key
		defer func() { w.appKey = was }()
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, w.signedAsTheApp(t, http.MethodGet, "/api/app-reads/agent-1", ""))
		return rec.Code
	}
	if code := asTheApp(w.appKey); code != http.StatusOK {
		t.Fatalf("the app itself: %d", code)
	}
	other := aPersonsKey(77)
	host, vk, _ := agentbody.Identity(other)
	outsideARegistry(t, s, schemas.AppBody.Schema.SAID, appAID, map[string]any{"host": host, "verkey": vk})
	if code := asTheApp(other); code != http.StatusForbidden {
		t.Errorf("another key, named by a body outside a registry: %d", code)
	}
	outside := outsideARegistry(t, s, schemas.AppGrant.Schema.SAID, appAID, map[string]any{"capabilities": []string{}})
	if code := asTheApp(w.appKey); code != http.StatusOK {
		t.Errorf("the app, beside a newer grant outside a registry: %d", code)
	}
	if err := s.DataStore.UpdateCredentialStatus(outside, "revoked"); err != nil {
		t.Fatal(err)
	}
	if code := asTheApp(w.appKey); code != http.StatusOK {
		t.Errorf("the app, once that one was withdrawn: %d", code)
	}
	withoutItsRecord(t, s, w.grant)
	outsideARegistry(t, s, schemas.AppGrant.Schema.SAID, appAID, map[string]any{"capabilities": []string{"agent.message.read"}, "name": "again"})
	if code := asTheApp(w.appKey); code != http.StatusForbidden {
		t.Errorf("the app with only a grant outside a registry: %d", code)
	}
}

// A Controller Grant lets in no computer that is not on the owner's list, and
// says nothing against one that is: one outside a registry shuts nobody out.
func TestAControllerGrantOutsideARegistryLetsNobodyInAndShutsNobodyOut(t *testing.T) {
	w := newControllerWorld(t)
	computer := theOwnerAndAComputer[1]
	host, vk, _ := agentbody.Identity(aPersonsKey(77))
	outsideARegistry(t, w.s, schemas.ControllerGrant.Schema.SAID, host, map[string]any{"public_key": vk, "label": "second", "grade": "enrolled"})
	second := *w
	second.ctlAID, second.ctlSeed = host, aPersonsKey(77).priv.Seed()
	if rec := computer.ask(t, &second, http.MethodGet, "/api/profile", nil); rec.Code != http.StatusForbidden {
		t.Errorf("a computer nobody authorized: %d %s", rec.Code, rec.Body)
	}
	// The authorized one, its own grant's record naming no registry.
	row, _, _ := w.s.controllers().Get(w.ctlAID)
	if _, err := recordDB(t, w.s).Exec(`UPDATE credentials SET registry_said = '', iss_said = '' WHERE said = ?`, row.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	if rec := computer.ask(t, w, http.MethodGet, "/api/profile", nil); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
		t.Errorf("an authorized computer was shut out: %d %s", rec.Code, rec.Body)
	}
}

// The owner reads once, by name, that a grant is passed over and what to do;
// nothing is said of one in a registry, of a computer's, or of a withdrawn one.
func TestTheOwnerReadsWhichGrantIsPassedOver(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	proper, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	passed := outsideARegistry(t, s, schemas.AIAgentGrant.Schema.SAID, agent, map[string]any{"name": "Researcher", "capabilities": []string{}})
	body := outsideARegistry(t, s, schemas.AIAgentBody.Schema.SAID, agent, map[string]any{"host": "Ehost"})
	ctl := outsideARegistry(t, s, schemas.ControllerGrant.Schema.SAID, "Ehost", map[string]any{"label": "x"})
	ended := outsideARegistry(t, s, schemas.AppGrant.Schema.SAID, "Eapp", map[string]any{"name": "y"})
	if err := s.DataStore.UpdateCredentialStatus(ended, "revoked"); err != nil {
		t.Fatal(err)
	}
	s.settleTheCredentials()
	s.settleTheCredentials()
	rows := whyNotKnown(t, s, passed)
	if len(rows) != 1 {
		t.Fatalf("%d rows, want one", len(rows))
	}
	if why := rows[0].Reason; !strings.Contains(why, "Researcher") || !strings.Contains(why, "names no registry") || !strings.Contains(why, "grant it again") {
		t.Errorf("the owner reads %q", why)
	}
	if rows := whyNotKnown(t, s, body); len(rows) != 1 || !strings.Contains(rows[0].Reason, "approve its machine again") {
		t.Errorf("of a body the owner reads %+v", rows)
	}
	for _, said := range []string{proper, ctl, ended} {
		if n := len(whyNotKnown(t, s, said)); n != 0 {
			t.Errorf("%d rows about %s", n, said)
		}
	}
	if now := held(t, s, passed).Status; now != "issued" {
		t.Errorf("its record was changed to %q", now)
	}
}

// The owner's list: what names no registry, and what a computer asked for with
// what it gives, those with something only the owner gives first. A computer
// does not read it.
func TestTheOwnerLooksThroughTheGrants(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	owner, computer := theOwnerAndAComputer[0], theOwnerAndAComputer[1]
	row, _, _ := s.controllers().Get(w.ctlAID)
	schema, restsOn := schemas.AIAgentGrant.Schema.SAID, row.CredentialSAID
	names := map[string]string{} // by identifier
	keep := func(name string, inARegistry bool, attrs map[string]any) string {
		edges := map[string]any{"authorised_by": map[string]any{"n": restsOn, "s": schemas.ControllerGrant.Schema.SAID}}
		var said string
		if inARegistry {
			said = inTheRegistryNaming(t, s, schema, "Eagent", attrs, edges).SAID
		} else {
			said = outsideARegistry(t, s, schema, "Eagent", attrs)
		}
		names[said] = name
		return said
	}
	by := func(kind string) map[string]any { return map[string]any{"kind": kind, "signer": w.ctlAID} }
	claims := keep("Eclaims", true, map[string]any{"name": "one", "capabilities": []string{"app:chat:read", "app:tasks:claim"}, "request": by("controller")})
	keep("Ereads", true, map[string]any{"name": "two", "capabilities": []string{"app:chat:read", "app:chat"}, "request": by("controller")})
	keep("Eowners", true, map[string]any{"name": "three", "capabilities": []string{"app:tasks:admin"}, "request": by("owner")})
	keep("Enobody", true, map[string]any{"name": "four", "capabilities": []string{}})
	keep("Eoutside", false, map[string]any{"name": "five", "capabilities": []string{"app:tasks:admin"}})
	keep("Eanother", true, map[string]any{"name": "six", "capabilities": []string{"app:tasks:admin"}, "request": by("a kind made later")})
	keep("Eunread", true, map[string]any{"name": 7})
	// What the AI agent "one" asked for rests on its own grant.
	restsOn = claims
	keep("Emade", true, map[string]any{"name": "eight", "capabilities": []string{"app:chat:read"}, "request": by(authorisation.KindAIAgentBody)})
	keep("Emadewide", true, map[string]any{"name": "nine", "capabilities": []string{"app:tasks:admin"}, "request": by(authorisation.KindAIAgentBody)})
	schema = schemas.AIAgentBody.Schema.SAID
	keep("Ebody", true, map[string]any{"host": "Ehost"})

	rec := owner.ask(t, w, http.MethodGet, "/api/grants/to-look-through", nil)
	var out grantsToLookThrough
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	saids := func(p partToLookThrough) (all []string) {
		for _, g := range p.Grants {
			all = append(all, names[g.SAID])
		}
		return all
	}
	if got := saids(out.NoRegistry); !slices.Equal(got, []string{"Eoutside"}) || !strings.Contains(out.NoRegistry.Says, "can't be told") || out.NoRegistry.Grants[0].InForce {
		t.Errorf("no registry: %+v", out.NoRegistry)
	}
	if got := saids(out.AskedByAComputer); !slices.Equal(got, []string{"Eclaims", "Ereads"}) {
		t.Fatalf("asked by a computer: %v", got)
	}
	first := out.AskedByAComputer.Grants[0]
	if !slices.Equal(first.OnlyTheOwnerGives, []string{"app:tasks:claim"}) || first.Computer != w.ctlAID || first.ComputerName == "" ||
		len(first.Gives) != 2 || first.Name != "one" || !first.InForce {
		t.Errorf("the first: %+v", first)
	}
	if got := saids(out.AskedByAnAIAgent); !slices.Equal(got, []string{"Emadewide", "Emade"}) {
		t.Fatalf("asked by an AI agent: %v", got)
	}
	if made := out.AskedByAnAIAgent.Grants[0]; made.AIAgent != "Eagent" || made.AIAgentName != "one" || made.Computer != "" ||
		!slices.Equal(made.OnlyTheOwnerGives, []string{"app:tasks:admin"}) || !strings.Contains(out.AskedByAnAIAgent.Says, "AI agent that asked") {
		t.Errorf("made by an AI agent: %+v", made)
	}
	// Nothing is left out without being counted: the computer's own grant too.
	wantCounted := map[string]int{askedByTheOwner: 1, contentsNotRead: 1, requestOfAnotherKind + `"a kind made later"`: 1,
		schemas.AIAgentBody.Schema.Name: 1, schemas.ControllerGrant.Schema.Name: 1}
	if !maps.Equal(out.NotListed, wantCounted) {
		t.Errorf("counted %v, want %v", out.NotListed, wantCounted)
	}
	if out.NamesNobody != 1 {
		t.Errorf("%d name nobody, want 1", out.NamesNobody)
	}
	if rec := computer.ask(t, w, http.MethodGet, "/api/grants/to-look-through", nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), reasonOwnerOnly) {
		t.Errorf("a computer read it: %d %s", rec.Code, rec.Body)
	}
}

// A grant that lost its registry's name counts again once its contents and the
// registry's log both show the name, with nothing said in Activity; and when it is
// withdrawn afterwards, its registry holds that.
func TestAGrantThatLostItsRegistrysNameCountsAgain(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const agent = "Eagentaid"
	said, err := s.issueCapabilityGrant(anAIAgent(s, agent, "system.info.read"), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	was := held(t, s, said)
	if _, err := recordDB(t, s).Exec(`UPDATE credentials SET registry_said = '', iss_said = '' WHERE said = ?`, said); err != nil {
		t.Fatal(err)
	}
	if s.findCapabilityGrant(agent) != nil {
		t.Fatal("it counts without its registry")
	}
	s.settleTheCredentials()
	if now := held(t, s, said); now != was {
		t.Errorf("want %+v\ngot  %+v", was, now)
	}
	if g := s.findCapabilityGrant(agent); g == nil || g.SAID != said {
		t.Errorf("in force is %+v", g)
	}
	if n := len(whyNotKnown(t, s, said)); n != 0 {
		t.Errorf("%d rows in Activity", n)
	}
	now := held(t, s, said)
	if _, _, err := s.withdrawCredential(&now); err != nil {
		t.Fatal(err)
	}
	if !s.alreadyRevoked(was.RegistrySAID, said) {
		t.Error("its registry does not hold its withdrawal")
	}
}

// A grant or body of an asset whose own contents name no registry is not verified,
// at the route that verifies a credential or at a sign-in, and the answer says
// why. A credential of another kind outside a registry still is.
func TestAnAssetsCredentialOutsideARegistryIsNotVerified(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	for schema, verified := range map[string]bool{
		schemas.AIAgentGrant.Schema.SAID: false, schemas.AIAgentBody.Schema.SAID: false, schemas.AppGrant.Schema.SAID: false,
		schemas.AppBody.Schema.SAID: false, schemas.ControllerGrant.Schema.SAID: false, schemas.EmployeeAuthorization.SAID: true,
	} {
		name := schemas.Get(schema).Name
		acdc := held(t, s, outsideARegistry(t, s, schema, "Eholder", map[string]any{"name": "x"})).AcdcJson
		rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, "/api/credential/verify", map[string]any{"acdc_json": acdc})
		var out struct {
			Verified bool     `json:"verified"`
			Errors   []string `json:"errors"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if out.Verified != verified || slices.Contains(out.Errors, assetCredentialNamesNoRegistry) == verified {
			t.Errorf("%s: %s", name, rec.Body)
		}
		if ok, _, reason := s.verifyPresentedCredentialACDC(t.Context(), acdc, "Eholder", "", "", "", nil); ok != verified || strings.Contains(reason, assetCredentialNamesNoRegistry) == verified {
			t.Errorf("%s, at a sign-in: %v %q", name, ok, reason)
		}
	}
}
