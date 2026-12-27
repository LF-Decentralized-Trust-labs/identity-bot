package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/store"
)

// aCodeFor is what a computer's core makes beside an offer: the part of the code after the #, and the
// check value.
func aCodeFor(t *testing.T, o ControllerOffer, label, orgName string) (codePart, string) {
	t.Helper()
	part, err := newCodePart(o.AID)
	if err != nil {
		t.Fatal(err)
	}
	check, err := checkOfARequest(part.secret, digestOfARequest(o, label, orgName))
	if err != nil {
		t.Fatal(err)
	}
	return part, check
}

// ownsTheAgentAt records that this device's owner founded the identity at an address.
func ownsTheAgentAt(t *testing.T, s *CoreServer, origin, aid string) {
	t.Helper()
	if err := s.DataStore.SaveAdoptedAgent(store.AdoptedAgent{AID: aid, SignsAsAID: aid, URL: origin,
		Kind: "organization"}); err != nil {
		t.Fatal(err)
	}
}

func askOf(t *testing.T, o ControllerOffer, label, orgName, check string) []byte {
	t.Helper()
	b, err := json.Marshal(controllerRequestAsk{V: "ASK1", T: ActionActForIdentity, ControllerOffer: o,
		Label: label, OrgName: orgName, Check: check,
		Expiry: time.Now().UTC().Add(4 * time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The owner approves the computer whose code was scanned and no other, whatever the address serves.
func TestOnlyTheScannedComputersRequestIsShownAndApproved(t *testing.T) {
	s := agentWithNoIdentity(t)
	ownsTheAgentAt(t, s, anAgentOrigin, "EAcme")
	desk := freshOffer(t, anAgentOrigin)
	part, check := aCodeFor(t, desk, "Study laptop", "Acme")
	other := freshOffer(t, anAgentOrigin)
	_, othersOwnCheck := aCodeFor(t, other, "Study laptop", "Acme")
	// Somebody who has also filmed the screen knows the secret, and makes a check value that fits it.
	filmed, err := checkOfARequest(part.secret, digestOfARequest(other, "Study laptop", "Acme"))
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := desk
	elsewhere.ProtectedBy = "nothing at all"

	refused := func(ask []byte, codePart string) error {
		ctx := AskContext{Base: anAgentOrigin, AskBytes: ask, T: ActionActForIdentity, CodePart: codePart}
		_, shown := (actForIdentityAsk{}).Preview(s, ctx)
		_, approved := (actForIdentityAsk{}).Execute(s, ctx, ScanDecision{Approved: true})
		if (shown == nil) != (approved == nil) {
			t.Fatalf("shown and approved differ: %v, %v", shown, approved)
		}
		return shown
	}
	if err := refused(askOf(t, desk, "Study laptop", "Acme", check), part.String()); err != nil {
		t.Fatalf("the computer on the desk was refused: %v", err)
	}
	for what, c := range map[string]struct {
		ask  []byte
		code string
		want error
	}{
		"another computer under the same name":   {askOf(t, other, "Study laptop", "Acme", othersOwnCheck), part.String(), errNotTheComputerScanned},
		"another computer that knows the secret": {askOf(t, other, "Study laptop", "Acme", filmed), part.String(), errNotTheComputerScanned},
		"the check value of the one on the desk": {askOf(t, other, "Study laptop", "Acme", check), part.String(), errNotTheComputerScanned},
		"another name put on it":                 {askOf(t, desk, "Sara's Mac", "Acme", check), part.String(), errNotTheComputerScanned},
		"another organisation's name put on it":  {askOf(t, desk, "Study laptop", "Umbrella", check), part.String(), errNotTheComputerScanned},
		"the two names changed over":             {askOf(t, desk, "Study laptopA", "cme", check), part.String(), errNotTheComputerScanned},
		"another holder of the key put on it":    {askOf(t, elsewhere, "Study laptop", "Acme", check), part.String(), errNotTheComputerScanned},
		"an Identity Agent that drops the check": {askOf(t, desk, "Study laptop", "Acme", ""), part.String(), errAddressIsTooOld},
		"another computer with no check":         {askOf(t, other, "Study laptop", "Acme", ""), part.String(), errNotTheComputerScanned},
		"a code that says nothing of a computer": {askOf(t, desk, "Study laptop", "Acme", check), "", errCodeNamesNoComputer},
		"a code of a version that is not known":  {askOf(t, desk, "Study laptop", "Acme", check), "2" + part.String()[1:], errCodeNamesNoComputer},
		"a code that is cut short":               {askOf(t, desk, "Study laptop", "Acme", check), part.String()[:40], errCodeNamesNoComputer},
		"a code with no secret":                  {askOf(t, desk, "Study laptop", "Acme", check), "1.." + base64.RawURLEncoding.EncodeToString(part.keyDigest), errCodeNamesNoComputer},
	} {
		if err := refused(c.ask, c.code); err != c.want {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
	}
}

// aConnection is a computer that shows a code for an address, and the owner's device that scans it.
type aConnection struct {
	computer, phone *CoreServer
	offer           ControllerOffer
	code, check     string
}

func aConnectionTo(t *testing.T, address, ownedAID string) aConnection {
	t.Helper()
	c := aConnection{computer: aComputerAsking(t), phone: agentWithNoIdentity(t)}
	ownsTheAgentAt(t, c.phone, address, ownedAID)
	c.showsANewCode(t, address)
	return c
}

func (c *aConnection) showsANewCode(t *testing.T, address string) {
	t.Helper()
	c.offer = freshOffer(t, address)
	var err error
	c.code, c.check, err = c.computer.rememberTheCode(c.offer, "Study laptop", "Acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
}

// approved is the note the owner's device makes.
func (c *aConnection) approved(t *testing.T) string {
	t.Helper()
	res, err := (actForIdentityAsk{}).Execute(c.phone, AskContext{Base: c.offer.AgentOrigin, CodePart: c.code,
		AskBytes: askOf(t, c.offer, "Study laptop", "Acme", c.check), T: ActionActForIdentity},
		ScanDecision{Approved: true, Tier: string(GradeEnrolled)})
	if err != nil {
		t.Fatal(err)
	}
	return res["machine"].(map[string]string)["approval_note"]
}

// reads is what the computer's core makes of a note, asked through its router by its owner.
func (c *aConnection) reads(t *testing.T, note string) (int, approvalRead) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/controller/read-approval", strings.NewReader(`{"note":"`+note+`"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	c.computer.buildRouter().ServeHTTP(rec, req)
	var out approvalRead
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// The computer takes the identity from its owner's note, and only once that identity is at the address.
func TestTheComputerActsOnlyForTheIdentityItsOwnerNamed(t *testing.T) {
	acme, keys := anIdentityWithKeys(t)
	at := anAddressServing(t, map[string]any{"aid": acme.AID, "kel": acme.Records()}, provenWith(keys, 0))
	c := aConnectionTo(t, at.URL, acme.AID)
	ownerRecordsContactAt(t, c.computer, acme.AID, at.URL)
	note := c.approved(t)

	// A note for an earlier code is not an answer to this one, and the code goes on waiting.
	another := aConnectionTo(t, at.URL, acme.AID)
	before := another.approved(t)
	if code, got := c.reads(t, before); code != http.StatusOK || got.Opened || got.AgentAID != "" {
		t.Fatalf("a note for another code was read: %d %+v", code, got)
	}
	other := "x"
	if note[:1] == other {
		other = "y"
	}
	if code, got := c.reads(t, other+note[1:]); code != http.StatusOK || got.Opened {
		t.Fatalf("a note that was changed was read: %d %+v", code, got)
	}

	code, got := c.reads(t, note)
	if code != http.StatusOK || !got.Verified || got.AgentAID != acme.AID || got.PublicKey != acme.Key() || got.Grade != GradeEnrolled {
		t.Fatalf("the owner's own note was refused: %d %+v", code, got)
	}
	// The secret ends with the code it was made for.
	if code, _ := c.reads(t, note); code != http.StatusConflict {
		t.Fatalf("a note was read twice: %d", code)
	}
}

// Somebody else's identity at the address, however sound its own key log, is not the one named.
func TestAnotherIdentityAtTheAddressIsRefused(t *testing.T) {
	acme, _ := anIdentityWithKeys(t)
	umbrella, theirKeys := anIdentityWithKeys(t)
	at := anAddressServing(t, map[string]any{"aid": umbrella.AID, "kel": umbrella.Records()}, provenWith(theirKeys, 0))
	c := aConnectionTo(t, at.URL, acme.AID)
	ownerRecordsContactAt(t, c.computer, acme.AID, at.URL)
	if code, got := c.reads(t, c.approved(t)); code != http.StatusOK || !got.Opened || got.Verified || got.AgentAID != "" || got.Why == "" {
		t.Fatalf("another identity was taken for the one the owner named: %d %+v", code, got)
	}
}

// An address that shows an older key log than the owner's device knows is refused; one that is further on
// is not, since another owner may have changed the keys.
func TestAnOlderKeyLogThanTheOwnersIsRefused(t *testing.T) {
	acme, keys := anIdentityWithKeys(t)
	older := acme.Records()
	acme.Interact("one more")
	known := acme.Records()
	acme.Interact("and another")
	for what, c := range map[string]struct {
		served []map[string]interface{}
		taken  bool
	}{"older": {older, false}, "the same": {known, true}, "further on": {acme.Records(), true}} {
		at := anAddressServing(t, map[string]any{"aid": acme.AID, "kel": c.served}, provenWith(keys, 0))
		conn := aConnectionTo(t, at.URL, acme.AID)
		ownerRecordsContactAt(t, conn.computer, acme.AID, at.URL)
		if err := conn.phone.DataStore.SaveContactKEL(store.ContactKELRecord{AID: acme.AID, KEL: known, KelVerified: true}); err != nil {
			t.Fatal(err)
		}
		if _, got := conn.reads(t, conn.approved(t)); got.Verified != c.taken {
			t.Errorf("a key log that is %s: %+v", what, got)
		}
	}
}

// The owner's device names an identity from its own records, never from the request.
func TestAnAddressTheOwnerHasNothingAtIsRefused(t *testing.T) {
	c := aConnectionTo(t, anAgentOrigin, "EAcme")
	c.phone = agentWithNoIdentity(t)
	ownsTheAgentAt(t, c.phone, "https://elsewhere.example", "EAcme")
	if _, err := (actForIdentityAsk{}).Execute(c.phone, AskContext{Base: anAgentOrigin, CodePart: c.code,
		AskBytes: askOf(t, c.offer, "Study laptop", "Acme", c.check),
		Request:  httptest.NewRequest(http.MethodPost, "/api/scan/execute", nil)}, ScanDecision{Approved: true}); err == nil {
		t.Fatal("a computer was approved for an Identity Agent the owner does not have")
	}
}

// A new code ends the one before, and a code ends by itself.
func TestACodeEndsWithTheNextOneAndByItself(t *testing.T) {
	c := aConnectionTo(t, anAgentOrigin, "EAcme")
	first := c.approved(t)
	c.showsANewCode(t, anAgentOrigin)
	if _, got := c.reads(t, first); got.Opened {
		t.Fatal("the answer to a code that was replaced was read")
	}
	if c.computer.theCodeOnScreen(time.Now().Add(controllerOfferWindow)) == nil {
		t.Fatal("an approval in the last moment of the code could not be read")
	}
	if c.computer.theCodeOnScreen(time.Now().Add(codeOnScreenLasts+time.Second)) != nil {
		t.Fatal("the secret is held after its code ended")
	}
	if code, _ := c.reads(t, first); code != http.StatusConflict {
		t.Fatal("the secret came back")
	}
}

// A computer this identity does not know is granted only with the note for it, whether or not a request
// waits here. Without a note, one that may act
// is renewed as it is and can be removed, and gains nothing.
func TestAComputerNotKnownIsGrantedOnlyWithItsNote(t *testing.T) {
	s, _ := grantWorld(t)
	r := s.buildRouter()
	g := aGrant(GradeEnrolled)
	send := func(method, path, extra string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body := ""
		if method == "POST" {
			body = `{"controller_aid":"` + g.ControllerAID + `","public_key":"` + g.PublicKey + `","label":"the laptop"` + extra + `}`
		}
		r.ServeHTTP(w, local(method, path, body))
		return w
	}
	refusedAsNew := func(when string) {
		t.Helper()
		if w := send("POST", "/api/controllers", `,"grade":"enrolled"`); w.Code != http.StatusUpgradeRequired ||
			!strings.Contains(w.Body.String(), "update the Identity Agent on the device that approves") {
			t.Fatalf("%s, a computer was granted without its note: %d %s", when, w.Code, w.Body)
		}
		if _, had, _ := s.controllers().Get(g.ControllerAID); had {
			t.Fatalf("%s, the refused computer was recorded", when)
		}
	}
	refusedAsNew("never seen")
	if w := send("POST", "/api/controllers", `,"grade":"scoped","approval_note":"`+strings.Repeat("n", approvalNoteMaxChars+1)+`","agent_aid":"`+s.thisIdentityAgentsIdentifier()+`"`); w.Code != http.StatusBadRequest {
		t.Fatal("a note of any length was taken")
	}
	mine := `,"agent_aid":"` + s.thisIdentityAgentsIdentifier() + `"`
	if w := send("POST", "/api/controllers", `,"grade":"scoped","approval_note":"locked"`+mine); w.Code != http.StatusOK {
		t.Fatalf("a computer with its note was refused: %d %s", w.Code, w.Body)
	}
	if kept, _, _ := s.controllers().Get(g.ControllerAID); kept.ApprovalNote != "locked" {
		t.Fatalf("the note was not kept for the computer: %+v", kept)
	}
	if w := send("GET", "/api/controllers", ""); strings.Contains(w.Body.String(), "locked") {
		t.Fatalf("the list hands out the note: %s", w.Body)
	}
	// While it may act it is renewed without one, but a borrowed computer is not turned into a kept one.
	if w := send("POST", "/api/controllers", `,"grade":"scoped"`); w.Code != http.StatusOK {
		t.Fatalf("a computer that may act could not be renewed: %d %s", w.Code, w.Body)
	}
	// The computer may not have read its note yet, or not have been signed for yet.
	if kept, _, _ := s.controllers().Get(g.ControllerAID); kept.ApprovalNote != "locked" {
		t.Fatalf("renewing without a note took the computer's note away: %+v", kept)
	}
	now := time.Now().UTC()
	stays := func(when string, want ControllerGrant) {
		t.Helper()
		if w := send("POST", "/api/controllers", `,"grade":"enrolled"`); w.Code != http.StatusUpgradeRequired {
			t.Fatalf("%s, a computer was kept without a note: %d %s", when, w.Code, w.Body)
		}
		if got, _, _ := s.controllers().Get(g.ControllerAID); got.Grade != want.Grade || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("%s, the refused grant changed the one there was: %+v", when, got)
		}
	}
	borrowed, _, _ := s.controllers().Get(g.ControllerAID)
	stays("borrowed", borrowed)
	over := borrowed
	over.ExpiresAt = now.Add(-time.Hour).Truncate(time.Second)
	if err := s.controllers().Put(over); err != nil {
		t.Fatal(err)
	}
	stays("its time over", over)
	if w := send("POST", "/api/controllers", `,"grade":"scoped"`); w.Code != http.StatusUpgradeRequired {
		t.Fatalf("a computer whose time is over was let in again without a note: %d %s", w.Code, w.Body)
	}
	// With a note it may be kept, and is then renewed as kept.
	if w := send("POST", "/api/controllers", `,"grade":"enrolled","approval_note":"locked"`+mine); w.Code != http.StatusOK {
		t.Fatalf("a computer with its note was refused: %d %s", w.Code, w.Body)
	}
	if w := send("POST", "/api/controllers", `,"grade":"enrolled"`); w.Code != http.StatusOK {
		t.Fatalf("a kept computer could not be renewed: %d %s", w.Code, w.Body)
	}
	if w := send("DELETE", "/api/controllers/"+g.ControllerAID, ""); w.Code != http.StatusOK {
		t.Fatalf("a computer could not be removed: %d %s", w.Code, w.Body)
	}
	refusedAsNew("removed and back")
	// The same for a caller inside this program, and for a removal that lands while a renewal is on its way.
	bare := g
	bare.ApprovalNote = ""
	if _, err := s.grantController(bare, now, coretypes.Authority{}); !errors.Is(err, errNoNote) {
		t.Fatalf("a removed computer was brought back from inside: %v", err)
	}
}

// Without a note a computer gets neither a withdrawn grant back nor another person to speak for.
func TestARenewalWithoutANoteGivesNothingNew(t *testing.T) {
	bob := asset.Employee{PairwiseAID: "EBOB", Name: "Bob", Role: "Signer", Status: "active", IsSigner: true, VouchSig: "0Bvouch"}
	for what, c := range map[string]struct {
		happens func(*testing.T, *CoreServer, ControllerGrant)
		signer  string
		want    int
	}{
		"nothing": {func(*testing.T, *CoreServer, ControllerGrant) {}, "", http.StatusOK},
		"its grant is withdrawn": {func(t *testing.T, s *CoreServer, g ControllerGrant) {
			if err := s.withdrawControllerGrant(g.CredentialSAID); err != nil {
				t.Fatal(err)
			}
		}, "", http.StatusUpgradeRequired},
		"its person leaves": {func(t *testing.T, s *CoreServer, _ ControllerGrant) {
			if _, _, err := s.assetHandler.Store.SetEmployeeStatus("EBOB", "revoked", ""); err != nil {
				t.Fatal(err)
			}
		}, "", http.StatusUpgradeRequired},
		"another person is named": {func(*testing.T, *CoreServer, ControllerGrant) {}, talkSigner, http.StatusUpgradeRequired},
	} {
		t.Run(what, func(t *testing.T) {
			w := newControllerWorld(t)
			if err := w.s.assetHandler.Store.UpsertEmployee(bob); err != nil {
				t.Fatal(err)
			}
			g := grantFor(7, GradeEnrolled)
			g.Signer = "EBOB"
			g, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{})
			if err != nil {
				t.Fatal(err)
			}
			c.happens(t, w.s, g)
			rec := httptest.NewRecorder()
			w.s.router.ServeHTTP(rec, local("POST", "/api/controllers", `{"controller_aid":"`+g.ControllerAID+
				`","public_key":"`+g.PublicKey+`","label":"the laptop","grade":"enrolled","signer":"`+c.signer+`"}`))
			if rec.Code != c.want {
				t.Fatalf("answered %d, not %d: %s", rec.Code, c.want, rec.Body)
			}
			if now, _, _ := w.s.controllers().Get(g.ControllerAID); now.Signer != "EBOB" {
				t.Fatalf("it speaks for %q now", now.Signer)
			}
		})
	}
}

// One paired before computers were given grants may read, and nothing it asks for is issued. It needs the
// note to be given a grant.
func TestAComputerFromBeforeGrantsNeedsTheNote(t *testing.T) {
	s, _ := grantWorld(t)
	g, err := s.controllers().Grant(aGrant(GradeEnrolled), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	note := g.ApprovalNote
	g.ApprovalNote = ""
	if _, err := s.grantController(g, time.Now().UTC(), coretypes.Authority{}); !errors.Is(err, errNoNote) {
		t.Fatalf("it was given a grant without the note: %v", err)
	}
	g.ApprovalNote = note
	if g, err = s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil || g.CredentialSAID == "" {
		t.Fatalf("it was refused with its note: %+v %v", g, err)
	}
}

// The same for one whose grant was issued before credential logs were kept: it can't be shown to stand.
func TestAComputerWhoseGrantHasNoLogNeedsTheNote(t *testing.T) {
	s, _ := grantWorld(t)
	g, err := s.grantController(aGrant(GradeEnrolled), time.Now().UTC(), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordDB(t, s).Exec(`DELETE FROM credential_tel_events WHERE acdc_said = ?`, g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	again := aGrant(GradeEnrolled)
	again.ApprovalNote = ""
	if _, err := s.grantController(again, time.Now().UTC(), coretypes.Authority{}); !errors.Is(err, errNoNote) {
		t.Fatalf("it was given a grant without the note: %v", err)
	}
	again.ApprovalNote = "locked"
	now, err := s.grantController(again, time.Now().UTC(), coretypes.Authority{})
	if err != nil || now.CredentialSAID == g.CredentialSAID || s.thisMachinesGrantStands(now) != nil {
		t.Fatalf("with its note it has no grant that stands: %+v %v", now, err)
	}
}

// A note of the grade before is not handed to a computer whose grade changed.
func TestANoteOfAnotherGradeIsNotKept(t *testing.T) {
	s, _ := grantWorld(t)
	if _, err := s.grantController(aGrant(GradeEnrolled), time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	g := aGrant(GradeScoped)
	g.ApprovalNote = ""
	if kept, err := s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil || kept.ApprovalNote != "" {
		t.Fatalf("%+v %v", kept, err)
	}
}

// An identity founded before key logs named messaging keys, with its key on another device, can't tie
// the keys at its address to its log. A computer recorded there already signs in again all the same.
func TestAComputerOfAnOlderIdentitySignsInAgain(t *testing.T) {
	theirs := signedlog.Incept(t, signedlog.NewKeys(t, 2))
	_, keys := anIdentityWithKeys(t)
	keys.AID = theirs.AID
	at := anAddressServing(t, map[string]any{"aid": theirs.AID, "kel": theirs.Records()}, provenWith(keys, 0))
	c := aConnectionTo(t, at.URL, theirs.AID)
	ownerRecordsContactAt(t, c.computer, theirs.AID, at.URL)
	if _, got := c.reads(t, c.approved(t)); got.Verified {
		t.Fatal("a computer never recorded there took keys that nothing ties to the identity")
	}
	if err := c.computer.beAFrontEndFor(AFrontEndFor{AgentAID: theirs.AID, AgentURL: at.URL}); err != nil {
		t.Fatal(err)
	}
	if _, got := c.reads(t, c.approved(t)); !got.Verified || got.AgentAID != theirs.AID {
		t.Fatalf("a computer recorded there can't sign in again: %+v", got)
	}
}

// One owner's identities can stand behind one relay, which decides which of them a request reaches. A
// grant says which identity it is for, so another one refuses it.
func TestAGrantForAnotherIdentityIsRefused(t *testing.T) {
	s, _ := grantWorld(t)
	r := s.buildRouter()
	g := aGrant(GradeEnrolled)
	for what, said := range map[string]string{
		"another identity": `,"agent_aid":"EAcme"`, "a note, and no identity": "",
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, local("POST", "/api/controllers", `{"controller_aid":"`+g.ControllerAID+`","public_key":"`+g.PublicKey+
			`","label":"the laptop","grade":"enrolled","approval_note":"locked"`+said+`}`))
		if w.Code != http.StatusMisdirectedRequest {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	if _, had, _ := s.controllers().Get(g.ControllerAID); had {
		t.Fatal("a computer approved for another identity was recorded here")
	}
}

// A computer that acts for an identity already goes on when its address gives no proof of the keys. It
// does not learn from such an address whom a new approval is for.
func TestAnApprovalIsReadOnlyWhereTheAddressProvesItsKeys(t *testing.T) {
	acme, _ := anIdentityWithKeys(t)
	at := anAddressServing(t, map[string]any{"aid": acme.AID, "kel": acme.Records()}, http.NotFound)
	c := aConnectionTo(t, at.URL, acme.AID)
	ownerRecordsContactAt(t, c.computer, acme.AID, at.URL)
	if err := c.computer.beAFrontEndFor(AFrontEndFor{AgentAID: acme.AID, AgentURL: at.URL}); err != nil {
		t.Fatal(err)
	}
	if !c.computer.isAlreadyAFrontEndFor(acme.AID, at.URL) {
		t.Fatal("the computer is not recorded there, so this shows nothing")
	}
	if _, got := c.reads(t, c.approved(t)); !got.Opened || got.Verified || got.AgentAID != "" {
		t.Fatalf("an address that proved nothing was taken for the identity: %+v", got)
	}
}

// The worked example of ADR-041 Amendment 3, for whoever writes the other side.
func TestTheWorkedExample(t *testing.T) {
	secret := []byte("0123456789abcdef")
	o := ControllerOffer{AID: "BExampleComputer", PublicKey: "DExampleComputer", ProtectedBy: "a secure element",
		AgentOrigin: "https://agent.example/acme", Timestamp: "2026-12-26T20:00:00Z", Signature: "0IExampleSignature"}
	digest := digestOfARequest(o, "Study laptop", "Acme")
	check, err := checkOfARequest(secret, digest)
	if err != nil {
		t.Fatal(err)
	}
	note, err := lockNoteWith([]byte("nonce-of-12b"), secret, digest, approvalNote{AgentAID: "EAcme",
		Entry: keyLogEntry{S: "a", D: "EEntry"}, ControllerAID: o.AID, Grade: GradeEnrolled})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{
		"code":   codePart{secret: secret, keyDigest: digestOfAComputersKey(o.AID)}.String(),
		"digest": hex.EncodeToString(digest), "check": check, "note": note,
	}
	adr, err := os.ReadFile("../../docs/adr/041-one-neutral-scheme-for-the-protocols-device-codes.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range got {
		if !strings.Contains(string(adr), v) {
			t.Errorf("the ADR's worked example has another %s: %s", name, v)
		}
	}
}

// What follows the # never leaves the device: not to the address, and not in an error.
func TestTheSecretOfACodeIsNeverSentOrSaid(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	c := aConnectionTo(t, anAgentOrigin, "EAcme")
	asked := ""
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked += r.RequestURI + " " + r.Referer()
		_, _ = w.Write(askOf(t, c.offer, "Study laptop", "Acme", c.check))
	}))
	defer site.Close()
	ctx, err := c.phone.buildAskContext(site.URL + "/i/token#" + c.code)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.CodePart != c.code || strings.Contains(ctx.URL, "#") || ctx.Token != "token" {
		t.Fatalf("the code was not taken apart: %+v", ctx)
	}
	if asked == "" || strings.Contains(asked, c.code) {
		t.Fatalf("the address was sent the secret: %q", asked)
	}
	for _, bad := range []string{"http://127.0.0.1:9/i/token", "https://%zz/i/token", "https://a.example/nothing"} {
		if _, err := c.phone.buildAskContext(bad + "#" + c.code); err == nil || strings.Contains(err.Error(), c.code) {
			t.Errorf("%s: the error says the secret, or there is none: %v", bad, err)
		}
	}
}

// The whole way through the scan routes: the address serves another computer's request behind the
// pointer, and the owner is shown nothing and approves nothing; it serves the right one, and the grant
// that follows carries a note only that computer can read.
func TestAScanShowsAndApprovesOnlyTheComputerOnTheDesk(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	var served []byte
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(served) }))
	defer site.Close()
	c := aConnectionTo(t, site.URL, "EAcme")
	other := freshOffer(t, site.URL)
	_, othersCheck := aCodeFor(t, other, "Study laptop", "Acme")
	theirs, right := askOf(t, other, "Study laptop", "Acme", othersCheck), askOf(t, c.offer, "Study laptop", "Acme", c.check)

	r := c.phone.buildRouter()
	scan := func(path string, body map[string]any) (int, map[string]any) {
		body["url"] = site.URL + "/i/token#" + c.code
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, local("POST", path, string(b)))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	served = theirs
	if code, out := scan("/api/scan/decode", map[string]any{}); code == http.StatusOK {
		t.Fatalf("another computer was shown to the owner: %v", out)
	}
	// Shown the right one, and served another when it is approved, with the digest of that other one too.
	served = right
	if code, out := scan("/api/scan/decode", map[string]any{}); code != http.StatusOK {
		t.Fatalf("the computer on the desk was not shown: %d %v", code, out)
	}
	served = theirs
	for _, digest := range []string{askDigest(right), askDigest(theirs)} {
		if code, out := scan("/api/scan/execute", map[string]any{"approved": true, "ask_digest": digest}); code == http.StatusOK {
			t.Fatalf("another computer was approved: %v", out)
		}
	}
	served = right
	code, out := scan("/api/scan/execute", map[string]any{"approved": true, "ask_digest": askDigest(right), "tier": "enrolled"})
	machine, _ := out["machine"].(map[string]any)
	if code != http.StatusOK || machine["controller_aid"] != c.offer.AID || machine["agent_aid"] != "EAcme" {
		t.Fatalf("the computer on the desk was not approved: %d %v", code, out)
	}
	note, _ := machine["approval_note"].(string)
	part, _ := parseCodePart(c.code)
	n, err := openNote(part.secret, digestOfARequest(c.offer, "Study laptop", "Acme"), note)
	if err != nil || n.AgentAID != "EAcme" || n.ControllerAID != c.offer.AID || n.Grade != GradeEnrolled || n.Entry != (keyLogEntry{S: "0", D: "EAcme"}) {
		t.Fatalf("the note: %+v, %v", n, err)
	}
	stranger, _ := newCodePart(c.offer.AID)
	if _, err := openNote(stranger.secret, digestOfARequest(c.offer, "Study laptop", "Acme"), note); err == nil {
		t.Fatal("somebody without the code's secret read the note")
	}
}

// A note that names another computer, or leaves something out, is not taken, though it opens.
func TestANoteThatDoesNotNameThisComputerIsNotTaken(t *testing.T) {
	acme, keys := anIdentityWithKeys(t)
	at := anAddressServing(t, map[string]any{"aid": acme.AID, "kel": acme.Records()}, provenWith(keys, 0))
	c := aConnectionTo(t, at.URL, acme.AID)
	ownerRecordsContactAt(t, c.computer, acme.AID, at.URL)
	part, _ := parseCodePart(c.code)
	good := approvalNote{AgentAID: acme.AID, Entry: keyLogEntry{S: "0", D: acme.AID}, ControllerAID: c.offer.AID, Grade: GradeScoped}
	reads := func(n approvalNote) approvalRead {
		locked, err := lockNote(part.secret, digestOfARequest(c.offer, "Study laptop", "Acme"), n)
		if err != nil {
			t.Fatal(err)
		}
		_, got := c.reads(t, locked)
		return got
	}
	for what, change := range map[string]func(*approvalNote){
		"another computer": func(n *approvalNote) { n.ControllerAID = "BAnother" },
		"no identity":      func(n *approvalNote) { n.AgentAID = "" },
		"no entry":         func(n *approvalNote) { n.Entry = keyLogEntry{} },
	} {
		n := good
		change(&n)
		if got := reads(n); got.Verified || got.AgentAID != "" {
			t.Errorf("%s: %+v", what, got)
		}
	}
	if got := reads(good); !got.Verified {
		t.Fatalf("the sound note was refused: %+v", got)
	}
}

// A computer that is only a front end asks again when its time is over, so it reads the answer too.
func TestAFrontEndReadsAnApproval(t *testing.T) {
	c := aConnectionTo(t, anAgentOrigin, "EAcme")
	if err := c.computer.beAFrontEndFor(AFrontEndFor{AgentAID: "EAcme", AgentURL: anAgentOrigin}); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.reads(t, "nothing"); code != http.StatusOK {
		t.Fatalf("a front end would not read its owner's answer: %d", code)
	}
}

// The address hands the check value on as it came, and says that it knows this exchange: a computer
// shows no code when the address doesn't say so.
func TestTheAddressHandsOnTheCheckValue(t *testing.T) {
	s := &CoreServer{}
	code, out := leaveARequest(t, s, freshOffer(t, anAgentOrigin), map[string]string{"check": "the-check-value"})
	if code != http.StatusOK || out["proves_both_ways"] != "1" {
		t.Fatalf("the address did not say it knows this exchange: %d %v", code, out)
	}
	status, served := servedAt(s, out["token"])
	var ask controllerRequestAsk
	if err := json.Unmarshal(served, &ask); err != nil || status != http.StatusOK {
		t.Fatalf("the request is not served: %d %s", status, served)
	}
	if ask.Check != "the-check-value" {
		t.Fatalf("the check value was not handed on: %s", served)
	}
}
