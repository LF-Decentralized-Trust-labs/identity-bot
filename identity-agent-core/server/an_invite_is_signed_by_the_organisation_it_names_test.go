package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/endpoint"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/store"
	"identity-agent-core/witness"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// anInvitingPlace is the one address an inviting Identity Agent is reached
// at in these tests: it serves the invites kept in asks, key logs, and
// counts the redeems that reach it.
type anInvitingPlace struct {
	*httptest.Server
	asks    map[string][]byte
	redeems int
	// takes, where it is set, answers the redeems; otherwise each is only counted.
	takes http.Handler
}

func anInvitingPlaceServing(t *testing.T, logs ...*CoreServer) *anInvitingPlace {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	place := &anInvitingPlace{asks: map[string][]byte{}}
	r := chi.NewRouter()
	r.Get("/public/oobi/{aid}", func(w http.ResponseWriter, req *http.Request) {
		for _, s := range logs {
			if id, _ := s.DataStore.GetIdentity(); id != nil && chi.URLParam(req, "aid") == id.AID {
				s.handleOobiServe(w, req)
				return
			}
		}
		http.NotFound(w, req)
	})
	r.Get("/i/{token}", func(w http.ResponseWriter, req *http.Request) {
		if ask, ok := place.asks[chi.URLParam(req, "token")]; ok {
			_, _ = w.Write(ask)
			return
		}
		http.NotFound(w, req)
	})
	redeem := func(w http.ResponseWriter, req *http.Request) {
		place.redeems++
		if place.takes != nil {
			place.takes.ServeHTTP(w, req)
		}
	}
	r.Post("/api/employees/invites/{token}/redeem", redeem)
	r.Post("/api/signer/invites/{token}/redeem", redeem)
	place.Server = httptest.NewServer(r)
	t.Cleanup(place.Close)
	return place
}

// serves keeps ask at the place and answers the link a person scans for it.
func (p *anInvitingPlace) serves(token string, ask []byte) string {
	p.asks[token] = ask
	return p.URL + "/i/" + token
}

// aPersonsDeviceThatReads is a person's Identity Agent that reads key logs at
// place, as one whose owner has recorded somebody there does.
func aPersonsDeviceThatReads(t *testing.T, place *anInvitingPlace) *CoreServer {
	t.Helper()
	scanner := adoptingOwnerFrom(t, bytes.Repeat([]byte{0x44}, 64))
	if err := scanner.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	if err := scanner.DataStore.SaveContact(store.ContactRecord{AID: "EAnotherPersonAtThatHost",
		OobiURL: place.URL + "/public/oobi/EAnotherPersonAtThatHost", Status: "accepted",
		ContactSource: "owner_added", ContactCategory: "general"}); err != nil {
		t.Fatal(err)
	}
	return scanner
}

func scanAt(path string, body map[string]any, h http.HandlerFunc) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
	return rec
}

// Through the scan routes: an invite to be employed by, or to own, an
// organisation is shown and acted on only where the organisation it names
// signed it. One signed by another identifier's key, however validly, is
// refused before the person sees it, and approving it sends nothing and keeps
// nothing; so is one that gives the signer's address twice, once for each
// reader.
func TestAnInviteIsShownOnlyWhereTheOrganisationItNamesSignedIt(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	another, _ := foundedWith(t, agentWithIdentityDerivedFrom(t, bytes.Repeat([]byte{0x51}, 64)), nil, 0)
	place := anInvitingPlaceServing(t, org, another)
	orgID, _ := org.DataStore.GetIdentity()
	anotherID, _ := another.DataStore.GetIdentity()
	orgOOBI := place.URL + "/public/oobi/" + orgID.AID
	anotherOOBI := place.URL + "/public/oobi/" + anotherID.AID
	anotherSeed, err := another.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	invite := func(action int) map[string]interface{} {
		return map[string]interface{}{"v": "ASK1", "t": action, "org_name": "The Organisation",
			"org_aid": orgID.AID, "org_oobi": orgOOBI, "site_aid": orgID.AID, "site_oobi": orgOOBI,
			"role": "Engineer", "invite_token": "tok"}
	}
	signedByAnother := func(fields map[string]interface{}) []byte {
		unsigned, _ := json.Marshal(fields)
		out, err := signAsk(unsigned, anotherSeed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	scanner := aPersonsDeviceThatReads(t, place)
	identitiesBefore := ownerIdentitiesOn(t, scanner)

	for name, action := range map[string]int{"an invite to be employed": 3, "an invite to own": 4} {
		// Signed, validly, by an identifier that is not the organisation named.
		fields := invite(action)
		fields["signer_oobi"] = anotherOOBI
		refused := map[string][]byte{"signed by another identifier": signedByAnother(fields)}

		// The same, giving the signer's address a second time in capitals, as
		// the organisation's, after the first: signed over both.
		fields["SIGNER_OOBI"] = orgOOBI
		both := signedByAnother(fields)
		var kept map[string]json.RawMessage
		_ = json.Unmarshal(both, &kept)
		second := kept["SIGNER_OOBI"]
		delete(kept, "SIGNER_OOBI")
		first, _ := json.Marshal(kept)
		refused["giving the signer's address twice"] = append(append(first[:len(first)-1], `,"SIGNER_OOBI":`...), append(second, '}')...)

		for how, ask := range refused {
			link := place.serves("refused", ask)
			if rec := scanAt("/api/scan/decode", map[string]any{"url": link}, scanner.handleScanDecode); rec.Code == http.StatusOK {
				t.Errorf("%s, %s, was shown: %s", name, how, rec.Body.String())
			}
			if rec := scanAt("/api/scan/execute", map[string]any{"url": link, "approved": true,
				"ask_digest": askDigest(ask)}, scanner.handleScanExecute); rec.Code == http.StatusOK {
				t.Errorf("%s, %s, was acted on: %s", name, how, rec.Body.String())
			}
		}

		// Signed by the organisation named, with the key in force in its log,
		// and served where the organisation is.
		own, err := org.signAnInviteAsThisOrganisation(invite(action), orgOOBI)
		if err != nil {
			t.Fatal(err)
		}
		rec := scanAt("/api/scan/decode", map[string]any{"url": place.serves("own", own)}, scanner.handleScanDecode)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), orgID.AID) {
			t.Errorf("%s signed by the organisation it names was not shown: %d %s", name, rec.Code, rec.Body.String())
		}
		// The organisation's own invite, copied to another place, is refused:
		// what the person agrees to send would go there.
		if rec := scanAt("/api/scan/decode", map[string]any{"url": serveAsk(t, own)}, scanner.handleScanDecode); rec.Code == http.StatusOK {
			t.Errorf("%s served from another place than its organisation's was shown: %s", name, rec.Body.String())
		}
	}
	if place.redeems != 0 {
		t.Errorf("%d redeems were sent for invites the organisation never signed", place.redeems)
	}
	if c, _ := scanner.DataStore.GetContact(orgID.AID); c != nil {
		t.Errorf("a refused invite kept the organisation as a contact: %+v", c)
	}
	if ownerIdentitiesOn(t, scanner) != identitiesBefore {
		t.Error("a refused invite made an identity")
	}

	// The employment invite the organisation signed is acted on: the redeem
	// reaches the place the organisation is.
	own, err := org.signAnInviteAsThisOrganisation(invite(3), orgOOBI)
	if err != nil {
		t.Fatal(err)
	}
	rec := scanAt("/api/scan/execute", map[string]any{"url": place.serves("own", own), "approved": true,
		"ask_digest": askDigest(own)}, scanner.handleScanExecute)
	if rec.Code != http.StatusOK || place.redeems != 1 {
		t.Fatalf("the organisation's own invite was not acted on: %d %s (%d redeems)", rec.Code, rec.Body.String(), place.redeems)
	}
	if c, _ := scanner.DataStore.GetContact(orgID.AID); c == nil || c.ContactCategory != "professional" || c.OobiURL != orgOOBI {
		t.Errorf("the organisation whose invite was accepted is not kept as a contact: %+v", c)
	}
	// Somebody else found at the address is not recorded in its place.
	scanner.keepTheOrganisationAsAContact(orgID.AID, anotherOOBI)
	if c, _ := scanner.DataStore.GetContact(anotherID.AID); c != nil {
		t.Errorf("another identifier was recorded in the organisation's place: %+v", c)
	}

	// One the organisation signed that names a second organisation to relate to.
	two := invite(4)
	two["site_aid"], two["site_oobi"] = anotherID.AID, anotherOOBI
	ask, err := org.signAnInviteAsThisOrganisation(two, orgOOBI)
	if err != nil {
		t.Fatal(err)
	}
	if rec := scanAt("/api/scan/decode", map[string]any{"url": place.serves("two", ask)}, scanner.handleScanDecode); rec.Code == http.StatusOK {
		t.Errorf("an invite naming two organisations was shown: %s", rec.Body)
	}
}

// What an organisation mints is what a person's device shows: an invite made
// by the route that invites an employee, and one made for an owner, is signed
// as the organisation and read by the scan route. An organisation with no
// identity invites no employee, and keeps no invite for the try.
func TestAnOrganisationMintsInvitesAPersonsDeviceShows(t *testing.T) {
	org, portal := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	place := anInvitingPlaceServing(t, org)
	u, _ := url.Parse(place.URL)
	port, _ := strconv.Atoi(u.Port())
	org.EndpointService = endpoint.New(nil, port)
	org.EndpointService.SetOverrideURL(place.URL)
	ah, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ah.Store.UpsertAsset(*portal); err != nil {
		t.Fatal(err)
	}
	org.assetHandler = ah
	orgID, _ := org.DataStore.GetIdentity()
	orgOOBI := place.URL + "/public/oobi/" + orgID.AID
	scanner := aPersonsDeviceThatReads(t, place)

	rec := httptest.NewRecorder()
	org.handleCreateEmployeeInvite(rec, httptest.NewRequest(http.MethodPost, "/api/employees/invites",
		strings.NewReader(`{"role":"Engineer","label":"x","max_uses":1,"asset_id":"`+portal.ID+`"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("the organisation could not invite an employee: %d %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &minted)
	ownerToken, err := org.mintSignerAsk("The Organisation", orgID.AID, orgOOBI, "tok", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"an employee": minted.Token, "an owner": ownerToken} {
		mintedAsks.Lock()
		ask := mintedAsks.m[token]
		mintedAsks.Unlock()
		if got := jsonStringField(ask, "signer_oobi"); got != orgOOBI {
			t.Errorf("the invite for %s names %q as its signer, not the organisation's own address", name, got)
		}
		shown := scanAt("/api/scan/decode", map[string]any{"url": place.serves(token, ask)}, scanner.handleScanDecode)
		if shown.Code != http.StatusOK || !strings.Contains(shown.Body.String(), orgID.AID) {
			t.Errorf("the invite the organisation minted for %s was not shown: %d %s", name, shown.Code, shown.Body.String())
		}
	}

	// With no identity there is nothing to sign as.
	none := aDeskWithNoIdentity(t)
	nah := none.assetHandler
	if err := nah.Store.UpsertAsset(*portal); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	none.handleCreateEmployeeInvite(rec, httptest.NewRequest(http.MethodPost, "/api/employees/invites",
		strings.NewReader(`{"role":"Engineer","label":"x","max_uses":1,"asset_id":"`+portal.ID+`"}`)))
	if rec.Code != http.StatusConflict || len(nah.Store.ListEmployeeInvites()) != 0 {
		t.Fatalf("an organisation with no identity answered %d and kept %d invites: %s",
			rec.Code, len(nah.Store.ListEmployeeInvites()), rec.Body.String())
	}
}

// An Ask reads one way: one that gives a key twice, or in two cases, at any
// depth, is refused before anything reads it, and an ordinary one is not.
func TestAnAskThatGivesAKeyTwiceIsRefused(t *testing.T) {
	for name, ask := range map[string]string{
		"the same key twice":        `{"v":"ASK1","t":2,"signer_oobi":"a","signer_oobi":"b"}`,
		"a key in two cases":        `{"v":"ASK1","t":2,"signer_oobi":"a","Signer_OOBI":"b"}`,
		"a key with a long s":       "{\"v\":\"ASK1\",\"t\":2,\"signer_oobi\":\"a\",\"\u017figner_oobi\":\"b\"}",
		"a key with a Kelvin sign":  "{\"v\":\"ASK1\",\"t\":2,\"invite_token\":\"a\",\"invite_to\u212aen\":\"b\"}",
		"inside an object":          `{"v":"ASK1","t":2,"x":{"k":1,"K":2}}`,
		"inside a list":             `{"v":"ASK1","t":2,"x":[{"k":1,"k":2}]}`,
		"a second document after":   `{"v":"ASK1","t":2}{"t":3}`,
		"something that is not one": `{"v":"ASK1","t":2`,
	} {
		if err := anAskReadsOneWay([]byte(ask)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if err := anAskReadsOneWay([]byte(`{"v":"ASK1","t":2,"x":[{"k":1},{"k":2}],"y":{"k":1}}`)); err != nil {
		t.Errorf("an Ask that gives each key once was refused: %v", err)
	}
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
	// Action 1 is verified by its own handler, so the base layer takes it as
	// it is; and gives nothing twice to that handler.
	if err := s.verifyAskSignature([]byte(`{"v":"ASK1","t":1,"x":1}`)); err != nil {
		t.Fatalf("an Ask that gives each key once: %v", err)
	}
	if err := s.verifyAskSignature([]byte(`{"v":"ASK1","t":1,"x":1,"X":2}`)); err == nil {
		t.Error("the base layer took an Ask that gives a key twice")
	}
}

// The base an answer is sent to is the address as it was written.
func TestAnAskPointersBaseIsTheAddressAsWritten(t *testing.T) {
	ctx, err := parseAskPointer("https://relay.example/a%2Fb/i/tok")
	if err != nil || ctx.Base != "https://relay.example/a%2Fb" || ctx.Token != "tok" {
		t.Fatalf("%+v, %v", ctx, err)
	}
}

// An invite that names one organisation to agree to and another whose key log
// is read is refused, whoever signed it; and the same identifier at another
// address is another signer.
func TestAnInviteNamesOneOrganisationAtOneAddress(t *testing.T) {
	p := signerPayload{OrgAID: "EORG", SiteAID: "EORG", InviteToken: "tok"}.asItsOrganisationSignsAt("https://org.example")
	if err := p.namesOneOrganisation(); err != nil {
		t.Fatalf("an invite naming one organisation was refused: %v", err)
	}
	two := p
	two.SiteAID, two.SiteOOBI = "EOTHER", "https://org.example/public/oobi/EOTHER"
	if err := two.namesOneOrganisation(); err == nil {
		t.Fatal("an invite naming two organisations was taken")
	}
	const base = "https://org.example"
	if signed, err := theOrganisationAsks(p.OrgAID, p.OrgOOBI, p.SignerOOBI, base); err != nil || !signed {
		t.Fatalf("an invite the organisation signed: signed %v, %v", signed, err)
	}
	if signed, _ := theOrganisationAsks(p.OrgAID, p.OrgOOBI, "https://elsewhere.example/public/oobi/EORG", base); signed {
		t.Fatal("an invite signed at another address passed as the organisation's")
	}
	if _, err := theOrganisationAsks("", "", "", base); err == nil {
		t.Fatal("an invite that names no organisation was taken")
	}
	if _, err := theOrganisationAsks("EANOTHER", p.OrgOOBI, p.OrgOOBI, base); err == nil {
		t.Fatal("an invite naming one identifier, with the address of another, was taken")
	}
	// Under the very address it was served at, path included.
	for base, taken := range map[string]bool{
		"https://org.example":         true,
		"https://org.example/":        true,
		"https://org.example/a":       false,
		"https://org.example/public/": false,
		"https://org.example.evil":    false,
		"https://elsewhere.example":   false,
		"http://org.example":          false,
		"":                            false,
	} {
		if _, err := theOrganisationAsks(p.OrgAID, p.OrgOOBI, p.OrgOOBI, base); (err == nil) != taken {
			t.Errorf("an invite served at %q for an organisation at %s: taken %v, want %v", base, p.OrgOOBI, err == nil, taken)
		}
	}
}

// A signature proves which identifier asks and not what it is called: the
// consent screen says a name is the organisation's own word unless the
// person's own contacts hold that identifier under that very name.
func TestANameNothingBacksIsShownAsTheOrganisationsOwnWord(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	place := anInvitingPlaceServing(t, org)
	scanner := aPersonsDeviceThatReads(t, place)
	orgAID := org.thisIdentityAgentsIdentifier()
	orgOOBI := place.URL + "/public/oobi/" + orgAID
	marked := func(action int, name string) bool {
		t.Helper()
		ask, err := org.signAnInviteAsThisOrganisation(map[string]interface{}{"v": "ASK1", "t": action,
			"org_name": name, "org_aid": orgAID, "org_oobi": orgOOBI, "site_aid": orgAID, "site_oobi": orgOOBI,
			"role": "Engineer", "invite_token": "tok"}, orgOOBI)
		if err != nil {
			t.Fatal(err)
		}
		rec := scanAt("/api/scan/decode", map[string]any{"url": place.serves("name", ask)}, scanner.handleScanDecode)
		if rec.Code != http.StatusOK {
			t.Fatalf("the organisation's own invite was not shown: %d %s", rec.Code, rec.Body)
		}
		return strings.Contains(rec.Body.String(), "are its own word")
	}
	for _, action := range []int{3, 4} {
		if !marked(action, "A Known Company") {
			t.Errorf("action %d: a name from an organisation the person does not know was shown as fact", action)
		}
	}
	keep := func(source, status string) {
		t.Helper()
		if err := scanner.DataStore.SaveContact(store.ContactRecord{AID: orgAID, Alias: "A Known Company", OobiURL: orgOOBI,
			Status: status, ContactSource: source, ContactCategory: "professional"}); err != nil {
			t.Fatal(err)
		}
	}
	keep(witness.ContactSourceInbound, "pending_inbound")
	if !marked(3, "A Known Company") {
		t.Error("a contact request nobody accepted made a name known")
	}
	// Made by signing in there, or by an earlier invite: the name is the one
	// the organisation gave.
	keep("keri", "verified")
	if !marked(3, "A Known Company") {
		t.Error("a contact the person never agreed to made a name known")
	}
	// A name that would show as nothing is not shown, and what the invite
	// says is still marked.
	for _, name := range []string{"", "   ", "\u200b", "\u3164"} {
		if !marked(4, name) || theNameShown(name, orgAID) != orgAID {
			t.Errorf("the name %q was shown, or the invite unmarked", name)
		}
	}
	keep("owner_added", "accepted")
	for _, action := range []int{3, 4} {
		if marked(action, "A Known Company") {
			t.Errorf("action %d: a name the person's own contacts hold was marked as unproved", action)
		}
		if !marked(action, "Another Known Company") {
			t.Errorf("action %d: a known organisation's new name was shown as fact", action)
		}
	}
}

// An invite and an agreement made by an earlier version are refused in words
// that say what to do: the organisation's Identity Agent is to be updated
// where it made the invite, the person's device where it made the agreement.
func TestAnEarlierVersionsInviteAndAgreementAreRefusedWithWhatToDo(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	another, _ := foundedWith(t, agentWithIdentityDerivedFrom(t, bytes.Repeat([]byte{0x51}, 64)), nil, 0)
	place := anInvitingPlaceServing(t, org, another)
	scanner := aPersonsDeviceThatReads(t, place)
	orgOOBI := place.URL + "/public/oobi/" + org.thisIdentityAgentsIdentifier()
	oneUse := place.URL + "/public/oobi/" + another.thisIdentityAgentsIdentifier()
	seed, err := another.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []int{3, 4} {
		// In the form from before ADR-030 Amendment 7.
		unsigned, _ := json.Marshal(map[string]interface{}{"v": "ASK1", "t": action, "org_name": "The Organisation",
			"org_aid": org.thisIdentityAgentsIdentifier(), "org_oobi": orgOOBI,
			"site_aid": org.thisIdentityAgentsIdentifier(), "site_oobi": orgOOBI,
			"role": "Engineer", "invite_token": "tok", "signer_oobi": oneUse})
		ask, err := signAsk(unsigned, seed)
		if err != nil {
			t.Fatal(err)
		}
		rec := scanAt("/api/scan/decode", map[string]any{"url": place.serves("earlier", ask)}, scanner.handleScanDecode)
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "ask for a new invite once that is put right") {
			t.Errorf("action %d: %d %s", action, rec.Code, rec.Body)
		}
	}

	owner := aPairwiseIdentityFrom(t, 61)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
	sign := func(text []byte) string {
		sig, err := login.SignString(string(text), owner.seed)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	vouch, _ := json.Marshal(map[string]string{"v": "VOUCH1", "action": "sign_org",
		"signer_aid": owner.aid, "org_aid": "EORG", "name": "Sam Founder"})
	rec := redeemAt(t, r, "tok-a", signedRedeem(t, SignerAcceptance{
		InviteToken: "tok-a", PairwiseAID: owner.aid, PublicKey: owner.key, OwnerKeys: testOwnerKeys(),
		Name: "Sam Founder", VouchSig: sign(vouch), VouchPayload: string(vouch), OwnerKEL: owner.kel,
	}, sign))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "update that device and scan the invite again") ||
		strings.Contains(rec.Body.String(), ErrRedeemNotProven.Error()) {
		t.Fatalf("an earlier version's agreement: %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)
}

// A project that keeps its own roster has the core sign its invites: what it
// is given is what a person's device shows, and where the organisation's key
// is not held here it is given nothing.
func TestAnotherRosterGetsItsInvitesSignedByTheOrganisation(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	place := anInvitingPlaceServing(t, org)
	scanner := aPersonsDeviceThatReads(t, place)
	invite := EmploymentInvite{OrgName: "The Organisation", Role: "Engineer", InviteToken: "tok"}
	ask, err := org.SignEmploymentInvite(place.URL+"/", invite)
	if err != nil {
		t.Fatal(err)
	}
	rec := scanAt("/api/scan/decode", map[string]any{"url": place.serves("own", ask)}, scanner.handleScanDecode)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), org.thisIdentityAgentsIdentifier()) {
		t.Fatalf("the invite was not shown: %d %s", rec.Code, rec.Body)
	}
	if ask, err := org.SignEmploymentInvite(place.URL, EmploymentInvite{InviteToken: "a/b"}); err == nil {
		t.Fatalf("an invite no person's device would answer was signed: %s", ask)
	}
	// Nor is a founding invite shown whose name would show as nothing.
	founding, _ := json.Marshal(signerPayload{OrgName: "\u200b", InviteToken: "tok"})
	if _, err := (addSignerAsk{}).Preview(scanner, AskContext{Base: place.URL, Token: "tok", AskBytes: founding, T: 4}); !errors.Is(err, errAFoundingAskNamesNoName) {
		t.Fatalf("a founding invite with nothing to read as a name: %v", err)
	}
	id, _ := org.DataStore.GetIdentity()
	id.HandedOver = true
	if err := org.DataStore.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
	if ask, err := org.SignEmploymentInvite(place.URL, invite); !errors.Is(err, ErrThisOrganisationSignsNoInvite) || ask != nil {
		t.Fatalf("an Identity Agent that does not hold the organisation's key signed its invite: %s, %v", ask, err)
	}
	// It still invites the organisation's owners, not signed as the organisation.
	aid := org.thisIdentityAgentsIdentifier()
	org.EndpointService = endpoint.New(nil, 0)
	org.EndpointService.SetOverrideURL(place.URL)
	const code = "asked-with-no-key-held"
	if _, err := org.mintSignerAsk("The Organisation", aid, place.URL+"/public/oobi/"+aid, code, ""); err != nil {
		t.Fatalf("an Identity Agent that does not hold the organisation's key could not ask its owners: %v", err)
	}
	if whoSignedTheInvite(t, code) == aid {
		t.Fatal("an invite was signed as an organisation whose key is not held here")
	}
}

// Through the scan route: org_aid is the very identifier that signed, and an
// invite's code is one plain word. Anything more in either is refused before
// it is shown, and approving it keeps no contact and sends nothing.
func TestAnInviteGivesOneIdentifierAndOnePlainCode(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	place := anInvitingPlaceServing(t, org)
	scanner := aPersonsDeviceThatReads(t, place)
	orgAID := org.thisIdentityAgentsIdentifier()
	// The organisation's log, served at any address that ends in its identifier.
	served := place.Config.Handler
	place.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/public/oobi/") {
			r.URL.Path, r.URL.RawPath = "/public/oobi/"+orgAID, ""
		}
		served.ServeHTTP(w, r)
	})
	before, _ := scanner.DataStore.GetContacts()
	refused := func(what string, action int, aid, code string) {
		t.Helper()
		oobi := place.URL + "/public/oobi/" + aid
		ask, err := org.signAnInviteAsThisOrganisation(map[string]interface{}{"v": "ASK1", "t": action,
			"org_name": "", "org_aid": aid, "org_oobi": oobi, "site_aid": aid, "site_oobi": oobi,
			"invite_token": code}, oobi)
		if err != nil {
			t.Fatal(err)
		}
		link := place.serves("refused", ask)
		if rec := scanAt("/api/scan/decode", map[string]any{"url": link}, scanner.handleScanDecode); rec.Code == http.StatusOK {
			t.Errorf("action %d, %s %q: shown: %s", action, what, aid+" "+code, rec.Body)
		}
		if rec := scanAt("/api/scan/execute", map[string]any{"url": link, "approved": true,
			"ask_digest": askDigest(ask)}, scanner.handleScanExecute); rec.Code == http.StatusOK {
			t.Errorf("action %d, %s %q: acted on: %s", action, what, aid+" "+code, rec.Body)
		}
	}
	for _, action := range []int{3, 4} {
		for _, prefix := range []string{"EANOTHER/", "EANOTHER?/", "EANOTHER#/", "EANOTHER%2f", "Another Organisation/", "../"} {
			refused("an identifier", action, prefix+orgAID, "tok")
		}
		for _, code := range []string{"../x", "a/b", "a?b", "a#b", "a%2fb", "a b", ""} {
			refused("a code", action, orgAID, code)
		}
	}
	after, _ := scanner.DataStore.GetContacts()
	if place.redeems != 0 || len(after) != len(before) {
		t.Errorf("refused invites sent %d redeems and made %d contacts", place.redeems, len(after)-len(before))
	}
}

// An invite to own that the organisation it names did not sign is answered
// only by a device holding an owner identity that organisation's key log
// names: a person it would bring in is refused, and nothing is sent or made.
func TestAnInviteTheOrganisationDidNotSignIsAnsweredOnlyByAnOwnerItsLogNames(t *testing.T) {
	body := map[string]string{}
	inviter := captureRedeem(t, &body)
	defer inviter.Close()
	device := adoptingOwner(t)
	if err := device.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	// The organisation's log, verified, names no owner identity of this device.
	standInForTheOrganisationsLog(t, device)
	p := signerPayload{OrgName: "Test Organisation", OrgAID: "EORG", SiteAID: "EORG", InviteToken: "tok"}.asItsOrganisationSignsAt(inviter.URL)
	p.SignerOOBI = inviter.URL + "/public/oobi/ESOMEBODYELSE"
	ask, _ := json.Marshal(p)
	before := ownerIdentitiesOn(t, device)
	if _, err := (addSignerAsk{}).Preview(device, AskContext{Base: inviter.URL, Token: "tok", AskBytes: ask, T: 4}); err == nil {
		t.Fatal("an invite the organisation did not sign was shown to a person its log does not name")
	}
	if _, err := (addSignerAsk{}).Execute(device, AskContext{Base: inviter.URL, Token: "tok", AskBytes: ask, T: 4},
		ScanDecision{Approved: true}); err == nil {
		t.Fatal("an invite the organisation did not sign was answered by a person its log does not name")
	}
	if len(body) != 0 || ownerIdentitiesOn(t, device) != before {
		t.Fatalf("a refused invite sent a redeem or made an identity: %v", body)
	}

	// The same invite, where the organisation's log names an owner identity
	// this device holds, is shown.
	owner, _, err := device.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	itAgreedToOwn(t, device, owner, "EORG")
	device.organisationsLog = aLogOf(aFoundingNaming(t, owner))
	shown, err := (addSignerAsk{}).Preview(device, AskContext{Base: inviter.URL, Token: "tok", AskBytes: ask, T: 4})
	if err != nil {
		t.Fatalf("an owner the organisation's log names was not shown its invite: %v", err)
	}
	// And is told the organisation's own key did not ask.
	told := false
	for _, d := range shown.Details {
		told = told || d.Label == "Who is asking"
	}
	if !told {
		t.Error("the owner was not told that the organisation itself did not ask")
	}
	// Even that owner answers it only where the organisation's address is, and
	// only from a log that verifies.
	if _, err := (addSignerAsk{}).Execute(device, AskContext{Base: "https://elsewhere.example", Token: "tok", AskBytes: ask, T: 4},
		ScanDecision{Approved: true}); err == nil || !strings.Contains(err.Error(), "not served from the address") {
		t.Errorf("an owner's device answered an invite served elsewhere: %v", err)
	}
	device.verifyParty = func(string, string, string) (login.VerifiedParty, error) {
		return login.VerifiedParty{}, errors.New("the log does not verify")
	}
	if _, err := (addSignerAsk{}).Preview(device, AskContext{Base: inviter.URL, Token: "tok", AskBytes: ask, T: 4}); !errors.Is(err, errOnlyAnOwnerAnswersThis) {
		t.Errorf("an owner was matched against a log that does not verify: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("a refused invite sent a redeem: %v", body)
	}
}

// The log an owner is named in is the log acted on: where the organisation's
// log names this device's owner identity when the invite is checked and no
// longer when it is used, nothing is agreed to, made or sent.
func TestAnOwnerIsNamedInTheVeryLogThatIsActedOn(t *testing.T) {
	body := map[string]string{}
	inviter := captureRedeem(t, &body)
	defer inviter.Close()
	device := adoptingOwner(t)
	if err := device.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	standInForTheOrganisationsLog(t, device)
	namesNobody := device.organisationsLog
	owner, _, err := device.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	itAgreedToOwn(t, device, owner, "EORG")
	namesOwner := aLogOf(aFoundingNaming(t, owner))
	reads := 0
	device.organisationsLog = func(aid, oobi string) ([]map[string]interface{}, error) {
		if reads++; reads == 1 {
			return namesOwner(aid, oobi)
		}
		return namesNobody(aid, oobi)
	}
	p := signerPayload{OrgName: "Test Organisation", OrgAID: "EORG", SiteAID: "EORG", InviteToken: "tok"}.asItsOrganisationSignsAt(inviter.URL)
	p.SignerOOBI = inviter.URL + "/public/oobi/ESOMEBODYELSE"
	ask, _ := json.Marshal(p)
	before := ownerIdentitiesOn(t, device)
	if _, err := (addSignerAsk{}).Execute(device, AskContext{Base: inviter.URL, Token: "tok", AskBytes: ask, T: 4},
		ScanDecision{Approved: true}); err == nil {
		t.Fatal("an invite was answered from a log that no longer names this device's owner identity")
	}
	if reads < 2 || len(body) != 0 || ownerIdentitiesOn(t, device) != before {
		t.Fatalf("after %d reads of the log, a redeem was sent or an identity made: %v", reads, body)
	}
}

// aFoundingNaming is an organisation's founding event that names owner as its
// owner.
func aFoundingNaming(t *testing.T, owner string) *keri.Event {
	t.Helper()
	seal, err := drivers.OwnerSeal(owner)
	if err != nil {
		t.Fatal(err)
	}
	pub := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(150)).Public().(ed25519.PublicKey))
	next, _ := keri.NextDigest(iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seedOf(151)).Public().(ed25519.PublicKey)))
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{pub}, NextDigests: []string{next},
		Isith: json.RawMessage(`"1"`), Nsith: json.RawMessage(`"1"`), Data: []json.RawMessage{seal}})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// theAddressNothingAnswersAt is where a test's invite is served and its
// organisation is, for a test that reads the organisation's log from a
// stand-in; anOrganisationsAddressForATest is aid's key log there.
const theAddressNothingAnswersAt = "http://127.0.0.1:1"

func anOrganisationsAddressForATest(aid string) string {
	return theAddressNothingAnswersAt + "/public/oobi/" + aid
}

// asItsOrganisationSignsAt is the invite as its organisation, reached at
// base, mints it: naming one organisation at one address under base, which is
// the signer's.
func (p signerPayload) asItsOrganisationSignsAt(base string) signerPayload {
	if p.OrgAID == "" {
		p.OrgAID = p.SiteAID
	}
	if p.OrgOOBI == "" {
		p.OrgOOBI = p.SiteOOBI
	}
	if p.OrgOOBI == "" {
		p.OrgOOBI = base + "/public/oobi/" + p.OrgAID
	}
	p.SiteAID, p.SiteOOBI, p.SignerOOBI = p.OrgAID, p.OrgOOBI, p.OrgOOBI
	return p
}

// Through the redeem route: an agreement to own an organisation is taken only
// at the invite it names. The agreement a person signed at one invite, sent
// with a redeem of another that is itself correctly signed, is refused and
// nothing is sealed; so is one that names another organisation.
func TestAnAgreementToOwnIsTakenOnlyAtTheInviteItNames(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 61)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a", "tok-b")
	sign := func(text []byte) string {
		sig, err := login.SignString(string(text), owner.seed)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	redeemSigned := func(token string, vouch []byte, vouchSig string) map[string]interface{} {
		return signedRedeem(t, SignerAcceptance{
			InviteToken: token, PairwiseAID: owner.aid, PublicKey: owner.key, OwnerKeys: testOwnerKeys(),
			Name: "Sam Founder", VouchSig: vouchSig, VouchPayload: string(vouch), OwnerKEL: owner.kel,
		}, sign)
	}
	redeemWith := func(token string, vouch []byte) map[string]interface{} {
		return redeemSigned(token, vouch, sign(vouch))
	}
	atA := ownershipVouchText(owner.aid, "EORG", "tok-a", "Sam Founder")
	if rec := redeemAt(t, r, "tok-b", redeemWith("tok-b", atA)); rec.Code != http.StatusForbidden {
		t.Fatalf("an agreement made at one invite was taken at another: %d %s", rec.Code, rec.Body)
	}
	elsewhere := ownershipVouchText(owner.aid, "EANOTHERORG", "tok-b", "Sam Founder")
	if rec := redeemAt(t, r, "tok-b", redeemWith("tok-b", elsewhere)); rec.Code != http.StatusForbidden {
		t.Fatalf("an agreement to own another organisation was taken: %d %s", rec.Code, rec.Body)
	}
	unsigned := redeemSigned("tok-b", ownershipVouchText(owner.aid, "EORG", "tok-b", "Sam Founder"), sign([]byte("something else")))
	if rec := redeemAt(t, r, "tok-b", unsigned); rec.Code != http.StatusForbidden {
		t.Fatalf("an agreement its identity did not sign was taken: %d %s", rec.Code, rec.Body)
	}
	nothingWasSealed(t, s)
	// The refused redeems spent nothing: the invite is still redeemable by
	// the agreement that names it.
	atB := ownershipVouchText(owner.aid, "EORG", "tok-b", "Sam Founder")
	if rec := redeemAt(t, r, "tok-b", redeemWith("tok-b", atB)); rec.Code != http.StatusOK {
		t.Fatalf("the agreement that names this invite was refused: %d %s", rec.Code, rec.Body)
	}
}
