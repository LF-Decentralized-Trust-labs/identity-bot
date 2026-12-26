package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

const aSchemaNobodyHereCarries = "EUnknownSchemaNobodyCarries0000000000000000"

// whoAsks sends a request through the router as the owner at this computer, or
// signed by a computer the owner authorized.
type whoAsks struct {
	name string
	ask  func(t *testing.T, w *controllerWorld, method, path string, body any) *httptest.ResponseRecorder
}

var theOwnerAndAComputer = []whoAsks{
	{"the owner", func(t *testing.T, w *controllerWorld, method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		w.s.router.ServeHTTP(rec, local(method, path, string(b)))
		return rec
	}},
	{"a computer", func(t *testing.T, w *controllerWorld, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		resetSeenSignatures(t)
		b, _ := json.Marshal(body)
		target, err := w.s.whoThisIdentityAgentIs()
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		w.s.router.ServeHTTP(rec, asThatMachineTo(t, target, w.ctlAID, method, path, string(b), w.ctlSeed, "", time.Time{}))
		return rec
	}},
}

// claimsOfASchema are claims the schema's own document accepts, made by reading
// that document, so a schema added later is tried without being named here.
func claimsOfASchema(t *testing.T, sc *schemas.BuiltinSchema) map[string]any {
	t.Helper()
	var doc struct {
		Properties struct {
			A struct {
				OneOf []struct {
					Properties map[string]struct {
						Type, Format, Const string
						Enum                []string
					}
					Required []string
				} `json:"oneOf"`
			} `json:"a"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(sc.JSON), &doc); err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{}
	for _, block := range doc.Properties.A.OneOf {
		for _, name := range block.Required {
			def := block.Properties[name]
			switch {
			case name == "d" || name == "dt":
			case def.Const != "":
				claims[name] = def.Const
			case len(def.Enum) > 0:
				claims[name] = def.Enum[0]
			case def.Type == "boolean":
				claims[name] = true
			case def.Type == "integer":
				claims[name] = 1
			case def.Type == "array":
				claims[name] = []any{"x"}
			case def.Type == "object":
				claims[name] = map[string]any{}
			case def.Format == "date":
				claims[name] = "2030-01-01"
			default:
				claims[name] = "x"
			}
		}
	}
	if err := sc.CheckClaims(claims); err != nil {
		t.Fatalf("%s: the claims made for it do not fit: %v", sc.Name, err)
	}
	return claims
}

// Every schema this core carries, and one it does not, over each of the three
// routes, asked by the owner and by a computer: served to whoever the schema
// says, and otherwise refused with nothing signed, anchored or kept.
func TestEverySchemaIsIssuedOnlyForWhoeverItSays(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	own := s.OwnerRootAID()
	all := map[string]map[string]any{aSchemaNobodyHereCarries: {"anything": "x"}}
	for said, sc := range schemas.Catalog {
		all[said] = claimsOfASchema(t, sc)
	}
	state := func() (events, credentials int) {
		kel, err := s.DataStore.GetEvents(own)
		if err != nil {
			t.Fatal(err)
		}
		creds, err := s.DataStore.GetCredentials()
		if err != nil {
			t.Fatal(err)
		}
		return len(kel), len(creds)
	}
	for said, claims := range all {
		name := "a schema not carried"
		if sc := schemas.Get(said); sc != nil {
			name = sc.Name + " " + said[:8]
		}
		for _, who := range theOwnerAndAComputer {
			computer := who.name == "a computer"
			allowed := map[schemas.MayHaveItIssued]bool{
				schemas.Nobody: false, schemas.TheOwner: !computer, schemas.TheOwnerOrAComputer: true,
			}[schemas.WhoMayHaveItIssued(said)]
			raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: said, Issuer: own, Recipient: "Eholder",
				Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","for":"` + who.name + `"}`)})
			if err != nil {
				t.Fatal(err)
			}
			asked := map[string]any{"schema_said": said, "holder_aid": "Eholder", "claims": claims}
			for path, try := range map[string]struct {
				body    any
				allowed int
			}{
				"/api/credential/prepare": {asked, http.StatusOK},
				"/api/credential/issue":   {asked, http.StatusCreated},
				// Let past the check, it is the key log that refuses this one:
				// nothing anchors it.
				"/api/credential/record": {map[string]any{"acdc_json_b64": base64.StdEncoding.EncodeToString(raw), "ixn_said": "Enone"},
					http.StatusConflict},
			} {
				events, kept := state()
				rec := who.ask(t, w, http.MethodPost, path, try.body)
				want := http.StatusForbidden
				if allowed {
					want = try.allowed
				}
				if rec.Code != want {
					t.Errorf("%s, %s, by %s: %d, want %d: %s", name, path, who.name, rec.Code, want, rec.Body)
				}
				if e, k := state(); !allowed && (e != events || k != kept) {
					t.Errorf("%s, %s, by %s: refused, and the key log grew by %d and the credentials by %d",
						name, path, who.name, e-events, k-kept)
				}
			}
		}
	}
}

// The three answers as they are given today. A schema is moved here on purpose,
// with the decision written in ADR-050 Amendment 9.
func TestWhoMayHaveEachSchemaIssued(t *testing.T) {
	want := map[string]schemas.MayHaveItIssued{
		schemas.EmployeeAuthorization.SAID:     schemas.TheOwnerOrAComputer,
		schemas.Guardianship.SAID:              schemas.TheOwner,
		schemas.SchoolPickupAuthorization.SAID: schemas.TheOwner,
		schemas.IdentityAttestation.SAID:       schemas.TheOwner,
		schemas.ContactAttestation.SAID:        schemas.TheOwner,
		schemas.ProofOfAge.SAID:                schemas.TheOwner,
		aSchemaNobodyHereCarries:               schemas.TheOwner,
	}
	for said := range schemas.Catalog {
		// Any other is one of the asset template's, and says nothing.
		if _, named := want[said]; !named && !schemas.IsAssetCredential(said) {
			t.Errorf("%s: who may have it issued is not decided here", schemas.Get(said).Name)
		}
	}
	for said, who := range want {
		if got := schemas.WhoMayHaveItIssued(said); got != who {
			t.Errorf("%s: %d, want %d", said, got, who)
		}
	}
	if got := (schemas.BuiltinSchema{}).MayHaveItIssued; got != schemas.Nobody {
		t.Errorf("a schema that does not say answers %d", got)
	}
}

// What only the owner has issued, only the owner withdraws: a computer is refused
// and it stands. A computer withdraws a credential of every other schema.
func TestACredentialOnlyTheOwnerHasIssuedIsWithdrawnOnlyByTheOwner(t *testing.T) {
	w := newControllerWorld(t)
	own := w.s.OwnerRootAID()
	saids := []string{aSchemaNobodyHereCarries}
	for said := range schemas.Catalog {
		saids = append(saids, said)
	}
	for _, schema := range saids {
		ownersAlone := schemas.WhoMayHaveItIssued(schema) == schemas.TheOwner
		for _, who := range theOwnerAndAComputer {
			said := "E" + schema[1:20] + strings.ReplaceAll(who.name, " ", "")
			if err := w.s.DataStore.SaveCredential(store.CredentialRecord{SAID: said, SchemaSAID: schema,
				IssuerAID: own, HolderAID: "Eholder", Status: "issued"}); err != nil {
				t.Fatal(err)
			}
			rec := who.ask(t, w, http.MethodPost, "/api/credentials/"+said+"/revoke", nil)
			now, err := w.s.DataStore.GetCredential(said)
			if err != nil {
				t.Fatal(err)
			}
			code, status := http.StatusOK, "revoked"
			if ownersAlone && who.name == "a computer" {
				code, status = http.StatusForbidden, "issued"
			}
			if rec.Code != code || now.Status != status {
				t.Errorf("schema %s, by %s: %d, want %d, and it is %q: %s", schema, who.name, rec.Code, code, now.Status, rec.Body)
			}
		}
	}
}

// Building a credential for the device that holds the key refuses what issuing
// one refuses: a placeholder, and claims the schema does not accept.
func TestACredentialIsPreparedOnlyAsItWouldBeIssued(t *testing.T) {
	w := newControllerWorld(t)
	for what, c := range map[string]struct {
		body map[string]any
		says string
	}{
		"a placeholder": {map[string]any{"schema_said": "EEmployeeAuth__placeholder__v1", "claims": map[string]any{"org_name": "x"}},
			schemas.EmployeeAuthorization.SAID},
		"claims that do not fit": {map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID, "claims": map[string]any{"org_name": "x"}},
			"org_aid"},
	} {
		for _, path := range []string{"/api/credential/issue", "/api/credential/prepare"} {
			rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, path, c.body)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.says) {
				t.Errorf("%s, %s: %d %s", what, path, rec.Code, rec.Body)
			}
		}
	}
}

// A credential the key log truly anchors is still recorded only for whoever its
// schema says, and one already kept is answered as it is, with nothing written.
func TestAnAnchoredCredentialIsRecordedOnlyForWhoeverItsSchemaSays(t *testing.T) {
	owner, computer := theOwnerAndAComputer[0], theOwnerAndAComputer[1]
	for _, c := range []struct {
		schema string
		by     whoAsks
		want   int
	}{
		{schemas.AIAgentGrant.Schema.SAID, owner, http.StatusForbidden},
		{schemas.AIAgentGrant.Schema.SAID, computer, http.StatusForbidden},
		{schemas.AppBody.Schema.SAID, computer, http.StatusForbidden},
		{schemas.Guardianship.SAID, computer, http.StatusForbidden},
		{aSchemaNobodyHereCarries, computer, http.StatusForbidden},
		{schemas.Guardianship.SAID, owner, http.StatusCreated},
		{schemas.EmployeeAuthorization.SAID, computer, http.StatusCreated},
	} {
		w := newControllerWorld(t)
		s := w.s
		own := s.OwnerRootAID()
		made, err := s.KeriDriver.IssueCredential(own, map[string]interface{}{"name": "x"}, c.schema, "Eholder", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.saveOwnInteraction(own, made.IxnEvent, made.IxnRawBytesB64, made.SequenceNumber, ""); err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"acdc_json_b64": made.AcdcJsonB64, "ixn_said": made.IxnSaid}
		rec := c.by.ask(t, w, http.MethodPost, "/api/credential/record", body)
		if rec.Code != c.want {
			t.Errorf("%s by %s: %d, want %d: %s", c.schema, c.by.name, rec.Code, c.want, rec.Body)
		}
		kept, _ := s.DataStore.GetCredential(made.AcdcSaid)
		if (kept != nil) != (c.want == http.StatusCreated) {
			t.Errorf("%s by %s: kept is %v", c.schema, c.by.name, kept != nil)
		}
		if kept == nil {
			continue
		}
		if rec := computer.ask(t, w, http.MethodPost, "/api/credential/record", body); rec.Code != http.StatusOK {
			t.Errorf("%s: sent again: %d %s", c.schema, rec.Code, rec.Body)
		}
		if again := held(t, s, made.AcdcSaid); again != *kept {
			t.Errorf("%s: sending it again changed its record", c.schema)
		}
	}
}

// Making a guardianship issues its credential, so a computer makes none.
func TestAGuardianshipIsMadeOnlyForWhoeverMayHaveItsCredentialIssued(t *testing.T) {
	w := newControllerWorld(t)
	body := map[string]any{"type": "minor_child", "dependent_name": "Sam", "hosting_type": "cloud"}
	count := func() int {
		all, err := w.s.DataStore.GetGuardianships()
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}
	// Refused by the gate, however the path ends, and not by the handler alone.
	for _, path := range []string{"/api/guardianship/", "/api/guardianship"} {
		if rec := theOwnerAndAComputer[1].ask(t, w, http.MethodPost, path, body); rec.Code != http.StatusForbidden ||
			!strings.Contains(rec.Body.String(), "making a guardianship says whose guardian the owner is") || count() != 0 {
			t.Errorf("%s by a computer: %d %s, %d kept", path, rec.Code, rec.Body, count())
		}
	}
	if rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, "/api/guardianship/", body); rec.Code != http.StatusCreated || count() != 1 {
		t.Errorf("by the owner: %d %s, %d kept", rec.Code, rec.Body, count())
	}
}

// Changing a guardianship and ending it, either way, are the owner's as making it
// is: a computer is refused at the gate and the record stays as it was.
func TestAGuardianshipIsChangedAndEndedOnlyByTheOwner(t *testing.T) {
	w := newControllerWorld(t)
	owner, computer := theOwnerAndAComputer[0], theOwnerAndAComputer[1]
	for name, c := range map[string]struct {
		method, after string
		body          any
		status        string
	}{
		"changing":     {http.MethodPut, "", map[string]any{"dependent_aid": "Eanother", "status": "active"}, "active"},
		"ending":       {http.MethodDelete, "", nil, "revoked"},
		"emancipating": {http.MethodPost, "/emancipate", nil, "emancipated"},
	} {
		rec := owner.ask(t, w, http.MethodPost, "/api/guardianship/", map[string]any{"type": "minor_child", "dependent_name": "Sam", "dependent_aid": "ESam"})
		var made store.GuardianshipRecord
		if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil || rec.Code != http.StatusCreated {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		path := "/api/guardianship/" + made.ID + c.after
		rec = computer.ask(t, w, c.method, path, c.body)
		if now, _ := w.s.DataStore.GetGuardianship(made.ID); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), reasonOwnerOnly) ||
			now.Status != "active" || now.DependentAID != "ESam" {
			t.Errorf("%s, by a computer: %d %s, and it is %+v", name, rec.Code, rec.Body, now)
		}
		rec = owner.ask(t, w, c.method, path, c.body)
		if now, _ := w.s.DataStore.GetGuardianship(made.ID); rec.Code != http.StatusOK || now.Status != c.status {
			t.Errorf("%s, by the owner: %d %s, and it is %+v", name, rec.Code, rec.Body, now)
		}
	}
}

// An Employee Authorization a computer has issued to a dependent names the
// Guardianship credential of the guardianship the owner made, while it is in
// force, and none once the owner ended it.
func TestAComputersEmployeeAuthorizationRestsOnTheOwnersGuardianshipOnly(t *testing.T) {
	w := newControllerWorld(t)
	owner, computer := theOwnerAndAComputer[0], theOwnerAndAComputer[1]
	rec := owner.ask(t, w, http.MethodPost, "/api/guardianship/", map[string]any{"type": "minor_child", "dependent_name": "Sam", "dependent_aid": "ESam"})
	var made store.GuardianshipRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil || made.CredentialSAID == "" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	names := func() bool {
		rec := computer.ask(t, w, http.MethodPost, "/api/credential/issue", map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID,
			"holder_aid": "ESam", "claims": claimsOfASchema(t, schemas.EmployeeAuthorization)})
		var out struct {
			Acdc string `json:"acdc_json_b64"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusCreated {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		raw, _ := base64.StdEncoding.DecodeString(out.Acdc)
		return strings.Contains(string(raw), made.CredentialSAID)
	}
	if !names() {
		t.Error("in force, it is not named")
	}
	if rec := owner.ask(t, w, http.MethodDelete, "/api/guardianship/"+made.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if names() {
		t.Error("ended, it is still named")
	}
}

// Claims that name a holder name the one the credential is issued to, of a schema
// carried here or not: anything else is refused with nothing issued.
func TestTheClaimsNameNoOtherHolder(t *testing.T) {
	w := newControllerWorld(t)
	for _, schema := range []string{schemas.EmployeeAuthorization.SAID, aSchemaNobodyHereCarries} {
		for _, path := range []string{"/api/credential/issue", "/api/credential/prepare"} {
			for _, c := range []struct {
				holder string
				i      any
				served bool
			}{{"Eholder", "Eholder", true}, {"Eholder", "Eanother", false}, {"", "Eanother", false}, {"Eholder", "", false}, {"Eholder", 7, false}} {
				claims := map[string]any{"anything": "x"}
				if known := schemas.Get(schema); known != nil {
					claims = claimsOfASchema(t, known)
				}
				claims["i"] = c.i
				before, _ := w.s.DataStore.GetCredentials()
				rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, path, map[string]any{"schema_said": schema, "holder_aid": c.holder, "claims": claims})
				after, _ := w.s.DataStore.GetCredentials()
				if served := rec.Code < 300; served != c.served || !served && (rec.Code != http.StatusBadRequest || len(after) != len(before)) {
					t.Errorf("%s to %q, claims naming %v: %d %s", path, c.holder, c.i, rec.Code, rec.Body)
				}
			}
		}
	}
}

// What a credential rests on is the owner's to name. A computer that names it is
// refused on both routes, with nothing anchored; one that does not has the
// guardianship on record named for it.
func TestAComputerDoesNotNameWhatACredentialRestsOn(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	owner, computer := theOwnerAndAComputer[0], theOwnerAndAComputer[1]
	if rec := owner.ask(t, w, http.MethodPost, "/api/guardianship/", map[string]any{"type": "minor_child", "dependent_name": "Pat", "dependent_aid": "Epat"}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code, rec.Body)
	}
	of, err := s.DataStore.GetGuardianshipByDependentAID("Epat")
	if err != nil || of == nil || of.CredentialSAID == "" {
		t.Fatalf("%+v, %v", of, err)
	}
	ask := func(who whoAsks, path string, edges any) *httptest.ResponseRecorder {
		body := map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID, "holder_aid": "Epat",
			"claims": claimsOfASchema(t, schemas.EmployeeAuthorization)}
		if edges != nil {
			body["edges"] = edges
		}
		return who.ask(t, w, http.MethodPost, path, body)
	}
	named := map[string]any{"guardianship": map[string]any{"n": "Esomebodyelses", "s": schemas.Guardianship.SAID}}
	events := func() int {
		all, err := s.DataStore.GetEvents(s.OwnerRootAID())
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}
	for _, path := range []string{"/api/credential/issue", "/api/credential/prepare"} {
		before := events()
		if rec := ask(computer, path, named); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "edges") {
			t.Errorf("a computer naming them at %s: %d %s", path, rec.Code, rec.Body)
		}
		if events() != before {
			t.Error("something was anchored")
		}
		if rec := ask(owner, path, named); rec.Code >= 300 {
			t.Errorf("the owner at %s: %d %s", path, rec.Code, rec.Body)
		}
		// Left out, or empty, which names none either.
		for _, none := range []any{nil, map[string]any{}} {
			if rec := ask(computer, path, none); rec.Code >= 300 {
				t.Errorf("a computer naming %v at %s: %d %s", none, path, rec.Code, rec.Body)
			} else if path == "/api/credential/issue" {
				var made struct {
					Raw string `json:"acdc_json_b64"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &made)
				if raw, _ := base64.StdEncoding.DecodeString(made.Raw); !strings.Contains(string(raw), of.CredentialSAID) {
					t.Errorf("naming %v, the guardianship on record is not named: %s", none, raw)
				}
			}
		}
	}
}
