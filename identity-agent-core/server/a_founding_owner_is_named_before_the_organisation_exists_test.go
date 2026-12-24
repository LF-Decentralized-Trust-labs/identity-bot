package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/asset"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/endpoint"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A person's own Identity Agent becomes the founding owner of an organisation
// that has no identity yet.
//
// The desk is the core that mints the founding invite: it has a name for the
// organisation and nothing else, no identifier and no key log. The phone is the
// person's Identity Agent, which scans the invite. Both are real cores, with
// their own stores and KERI engines, talking over HTTP through the routes a
// running core mounts.

// aFoundingDesk is a core with no identity that mints founding invites, served
// at an address of its own.
type aFoundingDesk struct {
	*CoreServer
	srv *httptest.Server
}

const theDesksOrganisationName = "Acme Co-operative"

func aDeskWithNoIdentity(t *testing.T) *aFoundingDesk {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the desk is on this machine in the test
	desk := agentWithNoIdentity(t)
	// The desk signs the Ask it serves with an identifier made for that one
	// Ask, so it has a seed of its own to make it from.
	if _, err := secureenclave.MakeThisMachinesOwnSeed(desk.DataDir); err != nil {
		t.Fatal(err)
	}
	eng := startedEngine(t)
	desk.KeriDriver = eng
	desk.engineSigns()
	if sq, ok := desk.DataStore.(*store.SQLiteStore); ok {
		desk.WitnessService = witness.NewService(witness.NewSQLiteStore(sq.DB()), sq, eng, "desktop")
	}
	st, err := asset.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	desk.assetHandler = &asset.Handler{Store: st}
	if err := desk.DataStore.SaveProfile(store.ProfileData{OrgName: theDesksOrganisationName}); err != nil {
		t.Fatal(err)
	}
	d := &aFoundingDesk{CoreServer: desk}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router := chi.NewRouter()
		d.mountChallengeBundleRoute(router)
		router.Get("/public/oobi/{aid}", d.handleOobiServe)
		router.Route("/api", func(r chi.Router) { d.mountSignerRoutes(r) })
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(d.srv.Close)
	u, _ := url.Parse(d.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	d.EndpointService = endpoint.New(nil, port)
	d.EndpointService.SetOverrideURL(d.srv.URL)
	return d
}

// mintsAFoundingInvite has the person at the desk ask for the invite its
// screen shows, and returns the link a phone scans.
func (d *aFoundingDesk) mintsAFoundingInvite(t *testing.T) (link, inviteToken string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signer/invites", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	d.handleCreateSignerInvite(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the desk could not mint a founding invite: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Invite asset.EmployeeInvite `json:"invite"`
		URL    string               `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got.URL, got.Invite.Token
}

// aFoundersPhone is a person's own Identity Agent, made from their recovery
// words, that can mint identities with a witness that receipts them.
func aFoundersPhone(t *testing.T, desk *aFoundingDesk) *CoreServer {
	t.Helper()
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	phone := adoptingOwnerFrom(t, phraseSeed)
	if err := phone.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	// The person reached the desk on purpose, so its address is one they
	// recorded: without that, this phone never reads a key log at a local
	// address.
	if err := phone.DataStore.SaveContact(store.ContactRecord{
		AID: "EDESKSADDRESS", Alias: "the desk", OobiURL: desk.srv.URL + "/oobi/EDESKSADDRESS",
		Status: "active", ContactSource: "manual",
	}); err != nil {
		t.Fatal(err)
	}
	return phone
}

// scans has the phone read the link and show its consent screen, as a scan
// does, and returns what the screen showed.
func scans(t *testing.T, phone *CoreServer, link string) (GenericPreview, *httptest.ResponseRecorder) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"url": link})
	rec := httptest.NewRecorder()
	phone.handleScanDecode(rec, httptest.NewRequest(http.MethodPost, "/api/scan/decode", strings.NewReader(string(body))))
	var p GenericPreview
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	return p, rec
}

// agrees has the person approve what the phone showed for link.
func agrees(t *testing.T, phone *CoreServer, link, askDigest string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"url": link, "approved": true, "ask_digest": askDigest})
	rec := httptest.NewRecorder()
	phone.handleScanExecute(rec, httptest.NewRequest(http.MethodPost, "/api/scan/execute", strings.NewReader(string(body))))
	return rec
}

// scansAndAgrees is a scan and an approval, which must both succeed.
func scansAndAgrees(t *testing.T, phone *CoreServer, link string) map[string]interface{} {
	t.Helper()
	p, rec := scans(t, phone, link)
	if rec.Code != http.StatusOK {
		t.Fatalf("the phone could not show the founding invite: %d %s", rec.Code, rec.Body.String())
	}
	rec = agrees(t, phone, link, p.AskDigest)
	if rec.Code != http.StatusOK {
		t.Fatalf("the founding redeem failed: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// THE FAULT. On main the phone tried to verify an organisation that does not
// exist yet, failed, and refused: nobody could become the founding owner of an
// organisation founded by the exchange.
func TestAFoundingOwnerRedeemsBeforeTheOrganisationHasAnIdentity(t *testing.T) {
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	link, _ := desk.mintsAFoundingInvite(t)

	got := scansAndAgrees(t, phone, link)

	issuedTo, _ := got["machine_owner_aid"].(string)
	if issuedTo == "" || got["pairwise_aid"] != issuedTo {
		t.Fatalf("a founding redeem names the identity the black box is issued to as the redeemer: %v", got)
	}
	sealed, err := desk.sealedOwnerAuthority()
	if err != nil || sealed == nil || sealed.AID != issuedTo {
		t.Fatalf("the desk did not seal the identity that redeemed: %+v (%v)", sealed, err)
	}
	if _, minted, err := phone.DataStore.MachineOwnerIdentity(issuedTo); err != nil || !minted {
		t.Fatalf("the redeeming identity is not one the phone minted and keeps: %v", err)
	}
	// It names a witness, and the desk reached it and found the history whole.
	_, kel, err := phone.ownerIdentityProof(issuedTo)
	if err != nil {
		t.Fatal(err)
	}
	if c := desk.askTheWitnesses(issuedTo, kel); c.Designated == 0 || !c.Corroborated() {
		t.Fatalf("the desk could not have the redeeming identity's witnesses confirm its history: %+v", c)
	}
	// It is the identity the black box is issued to, so it is also the key the
	// organisation's backups are sealed to.
	if cfg, err := desk.backupService().LoadConfig(); err != nil || len(cfg.SealToPublicKeysB64) != 1 ||
		len(cfg.SealToOwnerBytesB64) != 1 || cfg.SealToOwnerBytesB64[0] == "" {
		t.Fatalf("the desk did not record the founder's key to seal its backups to, with its bytes: %+v (%v)", cfg, err)
	}

	// What the phone later asks the desk under the key the redeem was made
	// with is signed by that identity: the desk checks it against the key it
	// sealed.
	in, ok := phone.redeemedInvites.recall(got["invite_token"].(string))
	if !ok || in.redeemer != issuedTo {
		t.Fatalf("the phone does not remember the invite as redeemed by %s: %+v", issuedTo, in)
	}
	var verified error = errors.New("the desk was never asked")
	published := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, verified = VerifyInvitePoll(r, got["invite_token"].(string), sealed.PublicKey, time.Now())
		_ = json.NewEncoder(w).Encode(map[string]string{"machine": "ready"})
	}))
	defer published.Close()
	in.base, in.publishedPath = published.URL, "/published"
	phone.redeemedInvites.remember(got["invite_token"].(string), in)
	rec := httptest.NewRecorder()
	phone.handleWhatTheInvitingAppPublished(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/published",
		strings.NewReader(`{"invite_token":"`+got["invite_token"].(string)+`"}`)))
	if rec.Code != http.StatusOK || verified != nil {
		t.Fatalf("the poll was not signed by the identity that redeemed: %d %s (%v)", rec.Code, rec.Body.String(), verified)
	}
}

// The identity the black box is issued to claims the machine, and the
// founding names a different identity, fresh at each claim: the owner
// identity named in the founding. The desk's sealed owner is untouched by
// any of it.
func TestTheIdentityTheBlackBoxIsIssuedToClaimsItAndTheFoundingNamesAnother(t *testing.T) {
	aMachineThatMayFound(t)
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	link, _ := desk.mintsAFoundingInvite(t)
	issuedTo, _ := scansAndAgrees(t, phone, link)["machine_owner_aid"].(string)

	var named []string
	for i := 0; i < 2; i++ {
		m := aFoundingMachine(t)
		code := m.offeredFromItsScreen(t)
		rec, a := adopt(t, phone, m.srv.URL, code, issuedTo)
		if a.State != store.AttemptFounded {
			t.Fatalf("claim %d did not found the machine: %d %s", i+1, rec.Code, rec.Body.String())
		}
		if a.ClaimerAID != issuedTo {
			t.Fatalf("claim %d was made as %s, not as the identity the black box is issued to", i+1, a.ClaimerAID)
		}
		if a.OwnerAID == "" || a.OwnerAID == issuedTo {
			t.Fatalf("claim %d named %q in the founding; the owner identity named in the founding is a fresh one", i+1, a.OwnerAID)
		}
		named = append(named, a.OwnerAID)
	}
	if named[0] == named[1] {
		t.Fatal("two claims named the same owner identity in their foundings")
	}
	if sealed, err := desk.sealedOwnerAuthority(); err != nil || sealed == nil || sealed.AID != issuedTo {
		t.Fatalf("claiming a machine changed the desk's sealed owner: %+v (%v)", sealed, err)
	}
}

// aBareDesk is a core whose identity is identity ("" for none), holding the
// signer invites given, with the real KERI engine checking every key log
// presented to it and its signer routes mounted.
func aBareDesk(t *testing.T, identity string) (*CoreServer, http.Handler) {
	t.Helper()
	var s *CoreServer
	if identity == "" {
		s = agentWithNoIdentity(t)
	} else {
		s = serverWithIdentity(t, identity)
	}
	s.KeriDriver = startedEngine(t)
	if err := s.DataStore.SaveProfile(store.ProfileData{OrgName: theDesksOrganisationName}); err != nil {
		t.Fatal(err)
	}
	st, err := asset.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.assetHandler = &asset.Handler{Store: st}
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) { s.mountSignerRoutes(r) })
	return s, r
}

// foundingBody is the request body of a founding redeem a.
func foundingBody(a SignerAcceptance) map[string]interface{} {
	return map[string]interface{}{
		"pairwise_aid": a.PairwiseAID, "machine_owner_aid": a.MachineOwnerAID, "name": a.Name,
		"public_key": a.PublicKey, "oobi": a.OOBI,
		"owner_key": a.OwnerKey, "owner_next_key": a.OwnerNextKey,
		"owner_next_post_quantum_digest":       a.OwnerNextPostQuantumDigest,
		"owner_after_next_key":                 a.OwnerAfterNextKey,
		"owner_after_next_post_quantum_digest": a.OwnerAfterNextPostQuantumDigest,
		"backup_seal_public_key_b64":           a.BackupSealPublicKeyB64,
		"backup_seal_owner_bytes_b64":          a.BackupSealOwnerBytesB64,
		"vouch_sig":                            a.VouchSig, "vouch_payload": a.VouchPayload,
		"owner_kel": a.OwnerKEL, "owner_signature": a.OwnerSignature, "owner_key_signature": a.OwnerKeySignature,
	}
}

// resigned signs a again as id, after a test changed it.
func resigned(t *testing.T, a SignerAcceptance, id aPairwiseIdentity) SignerAcceptance {
	t.Helper()
	sig, err := login.SignString(string(SignerRedeemSigningInput(a)), id.seed)
	if err != nil {
		t.Fatal(err)
	}
	a.OwnerSignature = sig
	return a
}

// inviteIsUnspentAndNothingSealed fails the test if a refused redeem spent the
// invite or sealed anybody.
func inviteIsUnspentAndNothingSealed(t *testing.T, s *CoreServer, token string) {
	t.Helper()
	nothingWasSealed(t, s)
	if inv, ok := s.assetHandler.Store.GetEmployeeInvite(token); ok && inv.UseCount != 0 {
		t.Fatalf("a refused redeem spent the invite: %d uses", inv.UseCount)
	}
	if n := len(s.assetHandler.Store.ListEmployees()); n != 0 {
		t.Fatalf("a refused redeem wrote %d rows to the roster", n)
	}
}

// What a founding redeem must be is decided by the invite's own record, and
// every other form is refused with nothing recorded and the invite unspent.
func TestAFoundingRedeemIsWhatTheInvitesOwnRecordSays(t *testing.T) {
	id := aWitnessedIdentityFrom(t, 61)
	other := aWitnessedIdentityFrom(t, 62)
	for _, c := range []struct {
		name     string
		identity string // the desk's
		minted   string // the identity the invite was minted under
		hold     bool
		change   func(SignerAcceptance) SignerAcceptance
		status   int
	}{
		{"no identity named to claim the machine", "", "", true, func(a SignerAcceptance) SignerAcceptance {
			a.MachineOwnerAID = ""
			return a
		}, http.StatusBadRequest},
		{"another identity named to claim the machine", "", "", true, func(a SignerAcceptance) SignerAcceptance {
			a.MachineOwnerAID = other.aid
			return a
		}, http.StatusBadRequest},
		{"an owner key given", "", "", true, func(a SignerAcceptance) SignerAcceptance {
			a.OwnerKeys = testOwnerKeys()
			return a
		}, http.StatusBadRequest},
		{"an invite the desk does not hold", "", "", false, nil, http.StatusBadRequest},
		{"a founding invite redeemed after the organisation was founded", "EORG", "", true, nil, http.StatusBadRequest},
		{"an ordinary invite redeemed with no owner key", "EORG", "EORG", true, nil, http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, r := aBareDesk(t, c.identity)
			if c.hold {
				holdsASignerInvite(t, s, "tok", c.minted)
			}
			a := aProvenFoundingAcceptance(t, s, "tok", id)
			if c.change != nil {
				a = resigned(t, c.change(a), id)
			}
			rec := redeemAt(t, r, "tok", foundingBody(a))
			if rec.Code != c.status {
				t.Fatalf("answered %d, want %d: %s", rec.Code, c.status, rec.Body.String())
			}
			inviteIsUnspentAndNothingSealed(t, s, "tok")
		})
	}
}

// The founding vouch is the person's agreement to found THIS organisation at
// THIS invite as THIS identity. One that names anything else is refused, and
// a founding vouch never shows a name on an owner list.
func TestAFoundingVouchAgreesToThisOrganisationAtThisInvite(t *testing.T) {
	id := aWitnessedIdentityFrom(t, 63)
	for _, c := range []struct {
		name  string
		vouch func(s *CoreServer) []byte
	}{
		{"another invite", func(s *CoreServer) []byte {
			return foundingVouchText(id.aid, "another-token", s.theNameThisOrganisationInvitesUnder(), "Sam Founder")
		}},
		{"another signer", func(s *CoreServer) []byte {
			return foundingVouchText(aWitnessedIdentityFrom(t, 64).aid, "tok", s.theNameThisOrganisationInvitesUnder(), "Sam Founder")
		}},
		{"another organisation name", func(*CoreServer) []byte {
			return foundingVouchText(id.aid, "tok", "Somebody Else Ltd", "Sam Founder")
		}},
		{"another name for the person", func(s *CoreServer) []byte {
			return foundingVouchText(id.aid, "tok", s.theNameThisOrganisationInvitesUnder(), "Not Sam")
		}},
		{"an ordinary vouch", func(*CoreServer) []byte {
			b, _ := json.Marshal(map[string]string{"v": "VOUCH1", "action": "sign_org", "signer_aid": id.aid, "org_aid": "", "name": "Sam Founder"})
			return b
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, r := aBareDesk(t, "")
			holdsASignerInvite(t, s, "tok", "")
			a := aProvenFoundingAcceptance(t, s, "tok", id)
			a.VouchPayload = string(c.vouch(s))
			sig, err := login.SignString(a.VouchPayload, id.seed)
			if err != nil {
				t.Fatal(err)
			}
			a.VouchSig = sig
			rec := redeemAt(t, r, "tok", foundingBody(resigned(t, a, id)))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("a vouch naming %s answered %d: %s", c.name, rec.Code, rec.Body.String())
			}
			inviteIsUnspentAndNothingSealed(t, s, "tok")
		})
	}

	// Signed by another key than the one the redeem proves.
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", id)
	if a.VouchSig, _ = login.SignString(a.VouchPayload, seedOf(99)); true {
		a = resigned(t, a, id)
	}
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusForbidden {
		t.Fatalf("a vouch signed by another key answered %d", rec.Code)
	}

	// A founding vouch names no organisation identifier, so no owner list
	// shows a name from it, whatever identifier it is read against.
	good := aProvenFoundingAcceptance(t, s, "tok", id)
	row := asset.Employee{PairwiseAID: id.aid, Name: good.Name, IsSigner: true, VouchSig: good.VouchSig, VouchPayload: good.VouchPayload}
	for _, org := range []string{"", "EORG"} {
		if _, shown := signedNameOf(id.aid, org, id.key, []asset.Employee{row}); shown {
			t.Fatalf("a founding vouch showed a name on the owner list of %q", org)
		}
	}
}

// A founder whose answer was lost redeems again: the same redeem is answered
// as the first was and writes nothing. The same identifier with another key,
// and another identifier, are refused: the founding owner has agreed already.
func TestAFounderWhoseAnswerWasLostIsAnsweredAgain(t *testing.T) {
	id := aWitnessedIdentityFrom(t, 65)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", id)
	first := redeemAt(t, r, "tok", foundingBody(a))
	if first.Code != http.StatusOK {
		t.Fatalf("the founding redeem was refused: %d %s", first.Code, first.Body.String())
	}
	again := redeemAt(t, r, "tok", foundingBody(a))
	if again.Code != http.StatusOK || again.Body.String() != first.Body.String() {
		t.Fatalf("the same redeem again was answered %d %s, not as the first: %s", again.Code, again.Body.String(), first.Body.String())
	}
	if n := len(s.assetHandler.Store.ListEmployees()); n != 1 {
		t.Fatalf("the repeat wrote to the roster: %d rows", n)
	}
	if inv, _ := s.assetHandler.Store.GetEmployeeInvite("tok"); inv.UseCount != 1 {
		t.Fatalf("the repeat spent the invite again: %d uses", inv.UseCount)
	}

	// The same identifier, with a key of somebody else's.
	stranger := aWitnessedIdentityFrom(t, 66)
	b := a
	b.PublicKey = stranger.key
	b.VouchSig, _ = login.SignString(b.VouchPayload, stranger.seed)
	b = resigned(t, b, stranger)
	if rec := redeemAt(t, r, "tok", foundingBody(b)); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "has agreed already") {
		t.Fatalf("the founder's identifier with another key answered %d %s", rec.Code, rec.Body.String())
	}
	// Another identifier altogether, proving itself.
	c := aProvenFoundingAcceptance(t, s, "tok", stranger)
	if rec := redeemAt(t, r, "tok", foundingBody(c)); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "has agreed already") {
		t.Fatalf("another identifier answered %d %s", rec.Code, rec.Body.String())
	}
	if sealed, _ := s.sealedOwnerAuthority(); sealed == nil || sealed.AID != id.aid || sealed.PublicKey != id.key {
		t.Fatalf("the sealed owner changed: %+v", sealed)
	}
}

// An Ask that names an organisation is verified as one that exists. One that
// cannot be verified is refused, and the founding path is never taken
// instead: nothing is minted.
func TestAnAskNamingAnOrganisationThatCannotBeVerifiedIsRefused(t *testing.T) {
	body := map[string]string{}
	org := captureRedeem(t, &body)
	defer org.Close()
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	before := ownerIdentitiesOn(t, phone)
	for _, named := range []signerPayload{
		{OrgAID: "EUNVERIFIABLE"},
		{SiteAID: "EUNVERIFIABLE"},
		{OrgOOBI: org.URL + "/oobi/EUNVERIFIABLE"},
		{SiteOOBI: org.URL + "/oobi/EUNVERIFIABLE"},
	} {
		named.OrgName, named.InviteToken = theDesksOrganisationName, "tok"
		ask, _ := json.Marshal(named)
		_, err := addSignerAsk{}.Execute(phone, AskContext{Base: org.URL, Token: "tok", AskBytes: ask, T: 4},
			ScanDecision{Approved: true})
		if err == nil {
			t.Fatalf("an Ask naming %+v was taken as a founding", named)
		}
	}
	if len(body) != 0 {
		t.Fatalf("a redeem was sent: %v", body)
	}
	if after := ownerIdentitiesOn(t, phone); after != before {
		t.Fatalf("an identity was minted for an Ask that was refused: %d before, %d after", before, after)
	}
}

// ownerIdentitiesOn counts the owner identities a device has minted.
func ownerIdentitiesOn(t *testing.T, s *CoreServer) int {
	t.Helper()
	sq, ok := s.DataStore.(*store.SQLiteStore)
	if !ok {
		t.Skip("the store does not list owner identities")
	}
	all, err := sq.MachineOwnerIdentities()
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

// Each founding invite is agreed to as an identity of its own, and a retry of
// one invite is made as the identity it was agreed to as before.
func TestEachFoundingInviteIsAgreedToAsAnIdentityOfItsOwn(t *testing.T) {
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	first, _ := desk.mintsAFoundingInvite(t)
	got := scansAndAgrees(t, phone, first)

	// A second desk, for a second organisation.
	other := aDeskWithNoIdentity(t)
	if err := phone.DataStore.SaveContact(store.ContactRecord{
		AID: "EOTHERDESK", Alias: "the other desk", OobiURL: other.srv.URL + "/oobi/EOTHERDESK",
		Status: "active", ContactSource: "manual",
	}); err != nil {
		t.Fatal(err)
	}
	second, _ := other.mintsAFoundingInvite(t)
	got2 := scansAndAgrees(t, phone, second)
	if got["pairwise_aid"] == got2["pairwise_aid"] {
		t.Fatal("two founding invites were agreed to as the same identity")
	}
	a, _ := desk.sealedOwnerAuthority()
	b, _ := other.sealedOwnerAuthority()
	if a == nil || b == nil || a.PublicKey == b.PublicKey {
		t.Fatalf("two founding invites share a key: %+v %+v", a, b)
	}

	// The first invite, agreed to again (its answer lost): the same identity,
	// which the desk answers as it did the first time.
	again := scansAndAgrees(t, phone, first)
	if again["pairwise_aid"] != got["pairwise_aid"] {
		t.Fatalf("a retry of an invite was made as %v, not as %v", again["pairwise_aid"], got["pairwise_aid"])
	}
}

// Nothing is looked up under an empty name: an invite redeemed with no party
// and no identity of its own signs nothing, whatever a device kept under the
// empty name.
func TestNothingIsSignedUnderAnEmptyName(t *testing.T) {
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	// A relationship kept under the empty name, as an earlier founding left.
	if err := phone.loginHandler.Store.Put(login.SiteRelationship{SiteAID: "", PairwiseAID: "EEMPTYNAMED"}); err != nil {
		t.Fatal(err)
	}
	in := redeemedInvite{base: desk.srv.URL, publishedPath: "/published"}
	if _, ok := phone.relationshipThisInviteWasRedeemedWith(in); ok {
		t.Fatal("a relationship was found under the empty name")
	}
	phone.redeemedInvites.remember("tok", in)
	rec := httptest.NewRecorder()
	phone.handleWhatTheInvitingAppPublished(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/published",
		strings.NewReader(`{"invite_token":"tok"}`)))
	if rec.Code == http.StatusOK || rec.Code == http.StatusAccepted {
		t.Fatalf("a poll was signed under the empty name: %d %s", rec.Code, rec.Body.String())
	}
}

// A stranger who names the founder's identifier with a key of their own is
// refused, and a desk that calls a founding a ceremony gets no ceremony.
func TestAStrangerNamingTheFoundersIdentifierIsRefused(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 67)
	stranger := aWitnessedIdentityFrom(t, 68)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	// The founder's identifier and log, the stranger's key and signatures.
	a.PublicKey = stranger.key
	a.VouchSig, _ = login.SignString(a.VouchPayload, stranger.seed)
	a = resigned(t, a, stranger)
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusForbidden {
		t.Fatalf("a stranger naming the founder's identifier answered %d: %s", rec.Code, rec.Body.String())
	}
	inviteIsUnspentAndNothingSealed(t, s, "tok")

	// A desk that answers a founding redeem as a ceremony.
	body := map[string]string{}
	org := captureRedeem(t, &body)
	defer org.Close()
	desk := aDeskWithNoIdentity(t)
	phone := aFoundersPhone(t, desk)
	ask, _ := json.Marshal(signerPayload{OrgName: theDesksOrganisationName, InviteToken: "tok"})
	got, err := addSignerAsk{}.Execute(phone, AskContext{Base: org.URL, Token: "tok", AskBytes: ask, T: 4},
		ScanDecision{Approved: true})
	if err != nil {
		t.Fatal(err)
	}
	if got["ceremony"] != false {
		t.Fatalf("a founding was taken as a ceremony: %v", got)
	}
	if in, _ := phone.redeemedInvites.recall("tok"); in.ceremony {
		t.Fatal("a ceremony was remembered for a founding")
	}
	if kept := phone.readCeremonyInvites(); len(kept) != 0 {
		t.Fatalf("a ceremony was kept on disk for a founding: %v", kept)
	}
	if body["owner_key"] != "" || body["owner_key_signature"] != "" || body["machine_owner_aid"] != body["pairwise_aid"] {
		t.Fatalf("a founding redeem sent owner keys, or two identities: %v", body)
	}
}

// Nothing the identity the black box is issued to signs can be read as a key
// event, so none of its signatures can be offered as one.
func TestNothingTheIdentityTheBlackBoxIsIssuedToSignsIsAKeyEvent(t *testing.T) {
	id := aWitnessedIdentityFrom(t, 69)
	a := SignerAcceptance{InviteToken: "tok", PairwiseAID: id.aid, MachineOwnerAID: id.aid, PublicKey: id.key}
	prepare, err := foundingText(map[string]string{"role": prepareFoundingRole, "claimer": id.aid})
	if err != nil {
		t.Fatal(err)
	}
	cancel, err := foundingText(map[string]string{"role": cancelFoundingRole, "claimer": id.aid})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string][]byte{
		"the redeem":         SignerRedeemSigningInput(a),
		"the founding vouch": foundingVouchText(id.aid, "tok", theDesksOrganisationName, "Sam"),
		"the invite poll":    []byte(InvitePollText("tok", time.Now().UTC().Format(time.RFC3339), "nonce")),
		"the claim":          prepare,
		"the cancellation":   cancel,
		"an owner request":   []byte(canonicalOwnerRequestOver("", "POST", "/api/x", "2026-12-06T00:00:00Z", "Edigest")),
	} {
		if _, err := keri.ParseEvent(text); err == nil {
			t.Errorf("%s parses as a key event", name)
		}
	}
}

// Where the inviting Identity Agent says it answers polls is a path under the address
// the invite was redeemed at, never another host.
func TestAFoundingsPublishedAddressIsUnderTheDesksOwn(t *testing.T) {
	for _, bad := range []string{"//elsewhere.example/x", "https://elsewhere.example/x", "/x?y", "/../x", `\\x`} {
		if got := publishedPathFrom([]byte(`{"published_at":"` + bad + `"}`)); got != "" {
			t.Fatalf("published_at %q was taken as %q", bad, got)
		}
	}
}

// holdsASignerInvite gives s a store of invites, where it has none, holding a
// signer invite token minted while its identity was siteAID ("" for none).
func holdsASignerInvite(t *testing.T, s *CoreServer, token, siteAID string) {
	t.Helper()
	if s.assetHandler == nil {
		st, err := asset.NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s.assetHandler = &asset.Handler{Store: st}
	}
	if err := s.assetHandler.Store.CreateEmployeeInvite(asset.EmployeeInvite{
		Token: token, Role: "Super Admin", IsSigner: true, MaxUses: 1, SiteAID: siteAID}); err != nil {
		t.Fatal(err)
	}
}

// aProvenFoundingAcceptance is a founding redeem of token by id, in the form
// a founding redeem takes, proving control of id and carrying its founding
// vouch for the name s invites under: for a test about a guard that runs
// after the proof.
func aProvenFoundingAcceptance(t *testing.T, s *CoreServer, token string, id aPairwiseIdentity) SignerAcceptance {
	t.Helper()
	a := SignerAcceptance{InviteToken: token, PairwiseAID: id.aid, MachineOwnerAID: id.aid,
		PublicKey: id.key, OwnerKEL: id.kel, Name: "Sam Founder"}
	a = givesABackupKey(t, a)
	a.VouchPayload = string(foundingVouchText(id.aid, token, s.theNameThisOrganisationInvitesUnder(), a.Name))
	var err error
	if a.VouchSig, err = login.SignString(a.VouchPayload, id.seed); err != nil {
		t.Fatal(err)
	}
	if a.OwnerSignature, err = login.SignString(string(SignerRedeemSigningInput(a)), id.seed); err != nil {
		t.Fatal(err)
	}
	return a
}

// Once a founding owner is sealed, nobody else founds the organisation at
// another invite minted before it was founded: the stranger is refused as a
// conflict with the owner it answers to (409), never as a fault of the desk, and the
// founder at that other invite is answered as the founder.
func TestOnceAFounderIsSealedNoOtherFoundingInviteSealsAnybody(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 81)
	stranger := aWitnessedIdentityFrom(t, 82)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok1", "")
	holdsASignerInvite(t, s, "tok2", "")
	if rec := redeemAt(t, r, "tok1", foundingBody(aProvenFoundingAcceptance(t, s, "tok1", founder))); rec.Code != http.StatusOK {
		t.Fatalf("the founding redeem was refused: %d %s", rec.Code, rec.Body.String())
	}
	rec := redeemAt(t, r, "tok2", foundingBody(aProvenFoundingAcceptance(t, s, "tok2", stranger)))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "has agreed already") {
		t.Fatalf("a stranger at a second founding invite was answered %d %s", rec.Code, rec.Body.String())
	}
	if inv, _ := s.assetHandler.Store.GetEmployeeInvite("tok2"); inv.UseCount != 0 {
		t.Fatalf("the stranger's refused redeem spent the invite: %d uses", inv.UseCount)
	}
	if rec := redeemAt(t, r, "tok2", foundingBody(aProvenFoundingAcceptance(t, s, "tok2", founder))); rec.Code != http.StatusOK {
		t.Fatalf("the founder at the second invite was answered %d %s", rec.Code, rec.Body.String())
	}
	if n := len(s.assetHandler.Store.ListEmployees()); n != 1 {
		t.Fatalf("the roster holds %d rows, not the founder's one", n)
	}
	if sealed, _ := s.sealedOwnerAuthority(); sealed == nil || sealed.AID != founder.aid {
		t.Fatalf("the sealed owner changed: %+v", sealed)
	}
}

// A founder sealed whose roster row was never written (the write failed after
// the seal and the invite was handed back) is answered as the founder when
// they ask again, and the row is written then.
func TestAFounderSealedWithoutARosterRowIsWrittenWhenTheyAskAgain(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 83)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	if _, err := s.AcceptFoundingSigner(a); err != nil {
		t.Fatalf("the founding was refused: %v", err)
	}
	// What the route does when the roster cannot be written after the seal.
	if err := s.assetHandler.Store.ReleaseEmployeeInvite("tok"); err != nil {
		t.Fatal(err)
	}
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusOK {
		t.Fatalf("the founder asking again was answered %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.assetHandler.Store.GetEmployee(founder.aid); !ok {
		t.Fatal("the founder is still not on the roster")
	}
	if inv, _ := s.assetHandler.Store.GetEmployeeInvite("tok"); inv.UseCount != 1 {
		t.Fatalf("the invite is not spent: %d uses", inv.UseCount)
	}
}

// aWitnessedIdentityFrom is an identity made as an honest device makes the
// identity a founding redeem is made as: its founding names a witness. The
// witness is not one the desk can reach, so its history is asked about and
// not confirmed, which a redeem accepts.
func aWitnessedIdentityFrom(t *testing.T, b byte) aPairwiseIdentity {
	t.Helper()
	seed, nextSeed := seedOf(b), seedOf(b+100)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := iacrypto.VerkeyQB64(priv.Public().(ed25519.PublicKey))
	next := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(nextSeed).Public().(ed25519.PublicKey))
	eng := keriengine.New()
	eng.SetEventSignature(func(_, key string, raw []byte) (string, error) {
		if key != pub {
			return "", errors.New("not this identity's key")
		}
		return keri.MatterQB64(keri.CodeEd25519Sig, ed25519.Sign(priv, raw))
	})
	icp, err := eng.Incept(drivers.InceptionRequest{PublicKey: pub, NextPublicKey: next, Name: "founder",
		Witnesses: []string{iacrypto.NonTransferableAIDQB64(aWitnessKey(7))}, Toad: 1})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(raw), seed)
	if err != nil {
		t.Fatal(err)
	}
	return aPairwiseIdentity{seed: seed, aid: ev.Identifier, key: pub,
		kel: []map[string]interface{}{{"raw_bytes_b64": icp.RawBytesB64, "cesr_signature": sig}}}
}

// The identity a founding redeem is made as names witnesses. One that names
// none, proving itself in every other way, is refused through the real route,
// and nothing is spent or sealed.
func TestAFoundingRedeemAsAnIdentityThatNamesNoWitnessIsRefused(t *testing.T) {
	bare := aPairwiseIdentityFrom(t, 84)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	rec := redeemAt(t, r, "tok", foundingBody(aProvenFoundingAcceptance(t, s, "tok", bare)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "names none") {
		t.Fatalf("a founding redeem as an identity with no witness was answered %d %s", rec.Code, rec.Body.String())
	}
	inviteIsUnspentAndNothingSealed(t, s, "tok")
}

// An invitation to found an organisation that gives it no name is refused
// before the person is shown anything to agree to, and before anything is
// minted or sent.
func TestAnInvitationToFoundAnOrganisationWithNoNameIsRefused(t *testing.T) {
	ctx := AskContext{AskBytes: []byte(`{"invite_token":"tok","org_name":"  "}`)}
	if _, err := (addSignerAsk{}).Preview(nil, ctx); !errors.Is(err, errAFoundingAskNamesNoName) {
		t.Fatalf("a nameless founding invitation was previewed: %v", err)
	}
	if _, err := (addSignerAsk{}).Execute(nil, ctx, ScanDecision{Approved: true}); !errors.Is(err, errAFoundingAskNamesNoName) {
		t.Fatalf("a nameless founding invitation was agreed to: %v", err)
	}
}

// The founder asking again with a vouch that does not hold is told why (403),
// not that somebody else founded the organisation.
func TestAFounderWhoseRetryDoesNotProveItselfIsToldWhy(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 85)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	a := aProvenFoundingAcceptance(t, s, "tok", founder)
	if rec := redeemAt(t, r, "tok", foundingBody(a)); rec.Code != http.StatusOK {
		t.Fatalf("the founding redeem was refused: %d %s", rec.Code, rec.Body.String())
	}
	b := a
	b.Name = "Somebody Else"
	b = resigned(t, b, founder)
	if rec := redeemAt(t, r, "tok", foundingBody(b)); rec.Code != http.StatusForbidden {
		t.Fatalf("the founder's retry with a vouch that does not hold was answered %d %s", rec.Code, rec.Body.String())
	}
	nothingChangedButTheFounding(t, s, "tok", 1, founder)
}

// A stranger who names the founder's identifier and key at another founding
// invite, but signs with a key of their own, cannot prove them: refused with
// 403 through the route, that invite unspent, and nothing else changed.
func TestAStrangerNamingTheFoundersIdentifierAndKeyAtAnotherInviteIsRefused(t *testing.T) {
	founder := aWitnessedIdentityFrom(t, 86)
	stranger := aWitnessedIdentityFrom(t, 87)
	s, r := aBareDesk(t, "")
	holdsASignerInvite(t, s, "tok", "")
	holdsASignerInvite(t, s, "tok2", "")
	if rec := redeemAt(t, r, "tok", foundingBody(aProvenFoundingAcceptance(t, s, "tok", founder))); rec.Code != http.StatusOK {
		t.Fatalf("the founding redeem was refused: %d %s", rec.Code, rec.Body.String())
	}
	b := aProvenFoundingAcceptance(t, s, "tok2", founder)
	b.Name = "Somebody Else"
	b.VouchPayload = string(foundingVouchText(founder.aid, "tok2", s.theNameThisOrganisationInvitesUnder(), b.Name))
	b.VouchSig, _ = login.SignString(b.VouchPayload, stranger.seed)
	b = resigned(t, b, stranger)
	if rec := redeemAt(t, r, "tok2", foundingBody(b)); rec.Code != http.StatusForbidden {
		t.Fatalf("a stranger naming the founder's identifier and key was answered %d %s", rec.Code, rec.Body.String())
	}
	nothingChangedButTheFounding(t, s, "tok2", 0, founder)
}

// nothingChangedButTheFounding checks that token is used uses times, the
// roster holds the founder's one row, and the founder is still the sealed
// owner with their own key.
func nothingChangedButTheFounding(t *testing.T, s *CoreServer, token string, uses int, founder aPairwiseIdentity) {
	t.Helper()
	if inv, _ := s.assetHandler.Store.GetEmployeeInvite(token); inv.UseCount != uses {
		t.Fatalf("invite %s is used %d times, not %d", token, inv.UseCount, uses)
	}
	if n := len(s.assetHandler.Store.ListEmployees()); n != 1 {
		t.Fatalf("the roster holds %d rows, not the founder's one", n)
	}
	if sealed, _ := s.sealedOwnerAuthority(); sealed == nil || sealed.AID != founder.aid || sealed.PublicKey != founder.key {
		t.Fatalf("the sealed owner changed: %+v", sealed)
	}
}
