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

	"identity-agent-core/backup"
	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

const aContactWhoSends = "EContactWhoSends"

// aCredentialBy is a genuine credential, in the base64 form an issuer sends it.
func aCredentialBy(t *testing.T, issuer, says string) (said, acdcB64 string) {
	t.Helper()
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: "Eschema", Issuer: issuer,
		Recipient: "Eholder", Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","says":"` + says + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cred.SAID, base64.StdEncoding.EncodeToString(raw)
}

// anAgentThatIssued is an Identity Agent with a contact, and a credential it
// issued that has the status given.
func anAgentThatIssued(t *testing.T, status string) (*CoreServer, store.CredentialRecord) {
	t.Helper()
	s := agentWithDerivedIdentity(t)
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: aContactWhoSends, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	own := s.thisIdentityAgentsIdentifier()
	said, acdc := aCredentialBy(t, own, "issued here")
	if err := s.DataStore.SaveCredential(store.CredentialRecord{SAID: said, IssuerAID: own, HolderAID: "Eholder",
		SchemaSAID: "Eschema", AcdcJson: acdc, IxnSAID: "Eixn", IssuedAt: "2026-01-01T00:00:00Z", Status: status, Format: "acdc",
		RegistrySAID: "Eregistry", IssSAID: "Eiss"}); err != nil {
		t.Fatal(err)
	}
	return s, held(t, s, said)
}

func held(t *testing.T, s *CoreServer, said string) store.CredentialRecord {
	t.Helper()
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		t.Fatalf("%s is not held: %v", said, err)
	}
	return *rec
}

// theContactSends sends s a credential of aCredentialBy's, to the identity it is
// made out to.
func theContactSends(t *testing.T, s *CoreServer, d credentialDelivery) error {
	t.Helper()
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return (credentialIssuance{}).Perform(s, InboundMessage{ToAID: "Eholder",
		FromAID: aContactWhoSends, Type: didcomm.TypeCredentialIssuance, Body: body})
}

func asksTheCore(s *CoreServer, method, path string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local(method, path, string(b)))
	return rec
}

// What a contact sends is taken in only under its own identifier and as its own.
func TestAReceivedCredentialIsTheOneItsIdentifierNames(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	another, _ := aCredentialBy(t, aContactWhoSends, "another")
	ofSomebodyElse, theirs := aCredentialBy(t, "ESomebodyElse", "not the sender's")
	ofThisIdentity, ours := aCredentialBy(t, s.thisIdentityAgentsIdentifier(), "issued here and not on record")
	for what, d := range map[string]credentialDelivery{
		"another identifier":         {SAID: another, AcdcJSON: acdc},
		"somebody else's":            {SAID: ofSomebodyElse, AcdcJSON: theirs},
		"this identity's":            {SAID: ofThisIdentity, AcdcJSON: ours},
		"a document with no digest":  {SAID: "Efree", AcdcJSON: `{"@context":[],"d":"Efree","i":"` + aContactWhoSends + `"}`},
		"something that is not JSON": {SAID: "Efree", AcdcJSON: "x"},
	} {
		if err := theContactSends(t, s, d); err == nil {
			t.Errorf("%s was taken in", what)
		}
		if rec, _ := s.DataStore.GetCredential(d.SAID); rec != nil {
			t.Errorf("%s was kept", what)
		}
	}
	if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
		t.Fatalf("their own was refused: %v", err)
	}
	if got := held(t, s, said).Status; got != "pending_inbound" {
		t.Fatalf("it is %q", got)
	}
}

// The same credential may arrive again at any time, and has the standing it had.
func TestACredentialSentAgainKeepsItsStanding(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	s.EventHub = NewEventHub() // not running, so what it is told stays countable
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	sent := credentialDelivery{SAID: said, AcdcJSON: acdc, CredentialType: "employment", SchemaSAID: "Eanother"}
	if err := theContactSends(t, s, sent); err != nil {
		t.Fatal(err)
	}
	if told := len(s.EventHub.broadcast); told != 1 {
		t.Fatalf("the owner was told %d times of a new credential", told)
	}
	<-s.EventHub.broadcast
	waiting := held(t, s, said)
	if waiting.SchemaSAID != "Eschema" {
		t.Fatalf("its schema is kept as %q, not as its contents name it", waiting.SchemaSAID)
	}
	again := func(want store.CredentialRecord) {
		t.Helper()
		renamed := sent
		renamed.IssuerName, renamed.CredentialType = "Somebody important", "director"
		if err := theContactSends(t, s, renamed); err != nil {
			t.Fatalf("sent again it was refused: %v", err)
		}
		if now := held(t, s, said); now != want {
			t.Fatalf("sent again it became %+v, was %+v", now, want)
		}
		if told := len(s.EventHub.broadcast); told != 0 {
			t.Fatalf("the owner was told of it %d times more", told)
		}
	}
	again(waiting)
	if rec := asksTheCore(s, "POST", "/api/credentials/"+said+"/accept", nil); rec.Code != 200 {
		t.Fatalf("accepting: %d %s", rec.Code, rec.Body)
	}
	<-s.EventHub.broadcast // that it was accepted
	accepted := waiting
	accepted.Status = "received"
	again(accepted)
	// One marked revoked is taken in again as one not held
	// (TestAReceivedCredentialMarkedRevokedCanBeRemovedOrSentAgain).
	withItsRecordAs(t, s, said, "withdrawing")
	withdrawn := waiting
	withdrawn.Status = "withdrawing"
	again(withdrawn)

	// Renewed, it is another credential, and waits to be accepted beside it.
	renewed, contents := aCredentialBy(t, aContactWhoSends, "theirs, renewed")
	if err := theContactSends(t, s, credentialDelivery{SAID: renewed, AcdcJSON: contents}); err != nil {
		t.Fatal(err)
	}
	if held(t, s, renewed).Status != "pending_inbound" || held(t, s, said) != withdrawn {
		t.Fatal("the renewed credential did not come in beside the one it renews")
	}
}

// A credential handed in by the owner is received, as is one that waited.
func TestTheOwnerTakesInACredentialByHand(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
		t.Fatal(err)
	}
	other, otherACDC := aCredentialBy(t, "ESomebodyElse", "by hand")
	for id, b64 := range map[string]string{said: acdc, other: otherACDC} {
		plain, _ := base64.StdEncoding.DecodeString(b64)
		if rec := asksTheCore(s, "POST", "/api/credentials/receive", map[string]string{"acdc_json": " " + string(plain) + "\n"}); rec.Code != 201 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if got := held(t, s, id); got.Status != "received" || got.SchemaSAID != "Eschema" {
			t.Fatalf("it is %+v", got)
		}
	}
	document := map[string]string{"acdc_json": `{"@context":[],"d":"Edocument"}`}
	if rec := asksTheCore(s, "POST", "/api/credentials/receive", document); rec.Code != 201 {
		t.Fatalf("a document with no digest: %d %s", rec.Code, rec.Body)
	}
	mismatched := map[string]string{"acdc_json": `{"v":"ACDC10JSON000000_","@context":[],"d":"Emismatched","i":"ESomebodyElse"}`}
	if rec := asksTheCore(s, "POST", "/api/credentials/receive", mismatched); rec.Code != 400 {
		t.Fatalf("contents that do not digest to their identifier: %d", rec.Code)
	}
}

// One identifier, one credential: a record keeps its contents, its registry and
// its standing, whatever else comes under its identifier and whatever is asked
// about it.
func TestOneIdentifierKeepsOneCredential(t *testing.T) {
	for _, status := range []string{"issued", "revoked", "withdrawing", "superseded", "discarded"} {
		s, before := anAgentThatIssued(t, status)
		stands := func(what string) {
			t.Helper()
			if got, _ := s.DataStore.GetCredential(before.SAID); got == nil || *got != before {
				t.Fatalf("%s, %s: the record became %+v", status, what, got)
			}
		}
		_, theirs := aCredentialBy(t, aContactWhoSends, "theirs")
		for _, contents := range []string{before.AcdcJson, theirs, "x", `{"@context":[],"d":"` + before.SAID + `"}`} {
			if err := theContactSends(t, s, credentialDelivery{SAID: before.SAID, AcdcJSON: contents}); err == nil {
				t.Errorf("%s: %.20q was taken in", status, contents)
			}
			stands("received")
		}
		plain, _ := base64.StdEncoding.DecodeString(before.AcdcJson)
		for _, c := range []struct {
			method, path string
			body         any
			want         int
		}{
			{"POST", "/api/credentials/" + before.SAID + "/accept", nil, 409},
			{"POST", "/api/credentials/" + before.SAID + "/reject", nil, 409},
			{"DELETE", "/api/credentials/" + before.SAID, nil, 409},
			{"POST", "/api/credentials/receive", map[string]string{"acdc_json": string(plain)}, 201},
			{"POST", "/api/credentials/receive", map[string]string{
				"acdc_json": `{"@context":[],"d":"` + before.SAID + `","i":"` + before.IssuerAID + `"}`}, 409},
		} {
			if rec := asksTheCore(s, c.method, c.path, c.body); rec.Code != c.want {
				t.Errorf("%s, %s %s: %d %s, want %d", status, c.method, c.path, rec.Code, rec.Body, c.want)
			}
			stands(c.method + " " + c.path)
		}
	}
}

// The record of a credential issued here is kept whatever its status says; one
// that came from somebody else may be removed.
func TestTheRecordOfACredentialIssuedHereIsKept(t *testing.T) {
	s, before := anAgentThatIssued(t, "issued")
	for _, status := range []string{"pending_inbound", "received"} {
		withItsRecordAs(t, s, before.SAID, status)
		for _, c := range [][2]string{{"DELETE", ""}, {"POST", "/reject"}} {
			if rec := asksTheCore(s, c[0], "/api/credentials/"+before.SAID+c[1], nil); rec.Code != 409 {
				t.Errorf("%s, %s%s: %d %s", status, c[0], c[1], rec.Code, rec.Body)
			}
		}
		if got := held(t, s, before.SAID).Status; got != status {
			t.Errorf("it is %q", got)
		}
	}
	for _, c := range [][2]string{{"DELETE", ""}, {"POST", "/reject"}} {
		said, acdc := aCredentialBy(t, aContactWhoSends, "theirs"+c[1])
		if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []int{204, 404} {
			if rec := asksTheCore(s, c[0], "/api/credentials/"+said+c[1], nil); rec.Code != want {
				t.Errorf("%s%s of somebody else's: %d %s, want %d", c[0], c[1], rec.Code, rec.Body, want)
			}
		}
	}
	if rec := asksTheCore(s, "POST", "/api/credentials/Enone/accept", nil); rec.Code != 404 {
		t.Errorf("accepting one not held: %d", rec.Code)
	}
}

// A document under a credential's identifier gives way to that credential.
func TestADocumentGivesWayToTheCredentialItsIdentifierNames(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	document := map[string]string{"acdc_json": `{"@context":[],"d":"` + said + `"}`}
	if rec := asksTheCore(s, "POST", "/api/credentials/receive", document); rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
		t.Fatal(err)
	}
	if got := held(t, s, said); got.Status != "pending_inbound" || got.AcdcJson != acdc || got.IssuerAID != aContactWhoSends {
		t.Fatalf("it is %+v", got)
	}
	if rec := asksTheCore(s, "POST", "/api/credentials/receive", document); rec.Code != 409 {
		t.Fatalf("the document after it: %d %s", rec.Code, rec.Body)
	}
}

// Only its issuer withdraws a credential. One received, waiting, or taken in by
// hand under an identifier is not revoked here, and stays its holder's to remove
// and to receive.
func TestACredentialIssuedElsewhereIsNotRevokedHere(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	own := s.thisIdentityAgentsIdentifier()
	revoke := func(said string) {
		t.Helper()
		before := held(t, s, said)
		if rec := asksTheCore(s, "POST", "/api/credentials/"+said+"/revoke", nil); rec.Code != 409 {
			t.Errorf("%s: revoking it: %d %s", before.Status, rec.Code, rec.Body)
		}
		if now := held(t, s, said); now != before {
			t.Errorf("%s: it became %+v", before.Status, now)
		}
	}
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	send := func() {
		t.Helper()
		if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
			t.Fatalf("the issuer sending it: %v", err)
		}
	}
	send()
	revoke(said)
	if rec := asksTheCore(s, "POST", "/api/credentials/"+said+"/accept", nil); rec.Code != 200 {
		t.Fatalf("accepting it: %d %s", rec.Code, rec.Body)
	}
	revoke(said)
	if rec := asksTheCore(s, "DELETE", "/api/credentials/"+said, nil); rec.Code != 204 {
		t.Fatalf("removing it: %d %s", rec.Code, rec.Body)
	}
	// A document under its identifier, then the credential itself.
	byHand := func(said, issuer string) int {
		return asksTheCore(s, "POST", "/api/credentials/receive",
			map[string]string{"acdc_json": `{"@context":[],"d":"` + said + `","i":"` + issuer + `"}`}).Code
	}
	if code := byHand(said, "Ex"); code != 201 {
		t.Fatalf("a document by hand: %d", code)
	}
	revoke(said)
	send()
	if got := held(t, s, said); got.Status != "pending_inbound" || got.AcdcJson != acdc {
		t.Fatalf("it is %+v", got)
	}

	// The same under the identifier of one this identity goes on to issue.
	ours, contents := aCredentialBy(t, own, "ours to come")
	if code := byHand(ours, own); code != 409 {
		t.Fatalf("a document naming this identity as its issuer: %d", code)
	}
	if code := byHand(ours, "Ex"); code != 201 {
		t.Fatalf("a document by hand: %d", code)
	}
	revoke(ours)
	if err := s.keepIssuedCredential(s.issuedCredentialRecord(ours, own, "Eholder", "Eschema", contents, "Eixn", "")); err != nil {
		t.Fatal(err)
	}
	if got := held(t, s, ours); got.Status != "issued" || got.IssuerAID != own || got.AcdcJson != contents {
		t.Fatalf("once issued it is %+v", got)
	}
}

// Whether a removal is done is what the key log says: throughout a removal
// recorded before the key moved, whatever becomes of the request to the device.
func TestARemovalIsDoneOnceTheKeyLogHoldsIt(t *testing.T) {
	for _, ending := range []string{"signed as asked", "refused, then signed another way"} {
		t.Run(ending, func(t *testing.T) {
			c := newTwoCores(t)
			g := grantFor(6, GradeEnrolled)
			said := c.grantedOnBoth(t, g)
			s := c.requester.s
			if err := s.DataStore.UpdateCredentialStatus(said, "revoked"); err != nil {
				t.Fatal(err)
			}
			if err := s.controllers().Revoke(g.ControllerAID); err != nil {
				t.Fatal(err)
			}
			shows := func(when string, done bool) {
				t.Helper()
				listed, _ := s.keyLogReport()["grants_withdrawing"].([]map[string]string)
				if (len(listed) == 0) != done {
					t.Errorf("%s: still authorized: %v", when, listed)
				}
				rec := asksTheCore(s, "POST", "/api/credentials/"+said+"/revoke", nil)
				if strings.Contains(rec.Body.String(), `"already":true`) != done {
					t.Errorf("%s: revoking it: %d %s", when, rec.Code, rec.Body)
				}
				if got := held(t, s, said).Status; got != "revoked" {
					t.Errorf("%s: it is recorded as %q", when, got)
				}
			}
			engine := s.KeriDriver
			s.KeriDriver = noPreparedRevocations{engine}
			shows("asking fails", false)
			s.KeriDriver = engine
			s.askAgainForWithdrawals()
			if got := s.withdrawalState(said); got != "waiting" {
				t.Fatalf("a tick asks the device: %q", got)
			}
			shows("asked", false)
			if _, err := recordDB(t, s).Exec(`UPDATE signing_requests SET expires_at = ?`,
				time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			if listed := s.withdrawingGrants(); len(listed) != 1 {
				t.Errorf("expired: still authorized: %v", listed)
			}
			shows("expired", false)
			if ending == "signed as asked" {
				s.askAgainForWithdrawals()
				c.signAll(t)
				shows("signed", true)
				return
			}
			for _, row := range s.waitingRows() {
				if row.Pending.Revokes == said {
					s.withdrawalRefused(row.ID)
				}
			}
			if listed := s.withdrawingGrants(); len(listed) != 1 || s.withdrawalState(said) != "refused" {
				t.Errorf("refused: still authorized: %v, %s", listed, s.withdrawalState(said))
			}
			// The device withdraws it of its own accord, and only the seal comes.
			rec := held(t, s, said)
			p, err := engine.(drivers.PreparedRevoker).PrepareRevocation(rec.IssuerAID, said, rec.RegistrySAID, rec.IssSAID)
			if err != nil {
				t.Fatal(err)
			}
			sn, tip, err := s.ownTip(rec.IssuerAID)
			if err != nil {
				t.Fatal(err)
			}
			ixn, err := keri.BuildInteraction(keri.InteractionInput{Prefix: rec.IssuerAID, PriorSAID: tip, SN: sn + 1,
				Data: []json.RawMessage{json.RawMessage(`{"i":"` + said + `","s":"1","d":"` + p.RevSAID + `"}`)}})
			if err != nil {
				t.Fatal(err)
			}
			c.noWitnesses = true
			seed, _ := c.device.identitySigningSeed()
			sig, _ := signEventBytes(ixn, seed)
			if n, err := s.adoptWhatTheDeviceSigned(&heldEvent{RawB64: base64.StdEncoding.EncodeToString(ixn), Signature: sig}); err != nil || n != 1 {
				t.Fatalf("taking up what the device signed: %d, %v", n, err)
			}
			shows("in the key log another way", true)
		})
	}
}

// noPreparedRevocations is an engine that cannot prepare a revocation.
type noPreparedRevocations struct{ drivers.KeriEngine }

// A grant recorded as withdrawing that the key log already withdraws is recorded
// as revoked at the next tick, and is not shown as still authorized before it.
func TestAWithdrawalTheKeyLogHoldsIsRecorded(t *testing.T) {
	c := newTwoCores(t)
	a, _ := c.withdrawalAsked(t)
	s := c.requester.s
	said := withdrawingSAID(t, s, a.ControllerAID)
	c.signAll(t)
	withItsRecordAs(t, s, said, credentialStatusWithdrawing)
	if left := s.withdrawingGrants(); len(left) != 0 {
		t.Errorf("still authorized: %v", left)
	}
	s.askAgainForWithdrawals()
	if got := held(t, s, said).Status; got != "revoked" {
		t.Errorf("it is recorded as %q", got)
	}
}

// The key log says a credential is issued by a seal with the exact names of one.
func TestAnIssuingIsReadByTheExactNamesOfItsSeal(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	own := s.thisIdentityAgentsIdentifier()
	for said, seal := range map[string]string{"Eexact": `{"i":"Eexact","s":"0","d":"Eiss"}`, "Ecapital": `{"I":"Ecapital","S":"0","D":"Eiss"}`} {
		if _, err := recordDB(t, s).Exec(`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp)
			SELECT ?1, 1 + COALESCE(MAX(seq_num), 0), 'ixn', ?2, '', '', '' FROM kel WHERE aid = ?1`, own, `{"a":[`+seal+`]}`); err != nil {
			t.Fatal(err)
		}
		if says := s.whatTheLogSaysOf(store.CredentialRecord{SAID: said, IssuerAID: own})[said]; says.issued != (said == "Eexact") || says.unread {
			t.Errorf("%s: %+v", seal, says)
		}
	}
}

// A revocation kept whose anchor has left the key log is not answered as done:
// it is anchored again, once.
func TestARevocationNoLongerInTheKeyLogIsAnchoredAgain(t *testing.T) {
	w, _, g := aMachineGranted(t)
	for i := range w.peers {
		w.reaches(t, i, false)
	}
	r := removesTheMachine(t, w.s, g.ControllerAID)
	before, _ := w.s.DataStore.GetEvents(w.aid)
	if err := w.s.DataStore.SetAsideEventsFrom(w.aid, len(before)-1); err != nil {
		t.Fatal(err)
	}
	if err := w.s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	for _, already := range []bool{false, true} {
		rec := asksTheCore(w.s, "POST", "/api/credentials/"+r.Credential+"/revoke", nil)
		if rec.Code != 200 || strings.Contains(rec.Body.String(), `"already":true`) != already {
			t.Errorf("already %v: %d %s", already, rec.Code, rec.Body)
		}
		if after, _ := w.s.DataStore.GetEvents(w.aid); len(after) != len(before) {
			t.Errorf("already %v: %d events in the key log, want %d", already, len(after), len(before))
		}
	}
}

// A record that came in from outside does not stand in for a credential issued
// here: not where the issuing is recorded, and not where the key log revokes a
// grant this Identity Agent has no record of.
func TestARecordFromOutsideDoesNotStandForOneIssuedHere(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	own := s.thisIdentityAgentsIdentifier()
	for _, issuer := range []string{"Ex", own} {
		said, _ := aCredentialBy(t, own, "granted on another device, "+issuer)
		if _, err := recordDB(t, s).Exec(`INSERT INTO credentials (said, issuer_aid, acdc_json, status) VALUES (?, ?, ?, 'received')`,
			said, issuer, `{"@context":[],"d":"`+said+`"}`); err != nil {
			t.Fatal(err)
		}
		if cred, err := s.recordRevoked(own, said); cred != nil || err != nil {
			t.Errorf("%s: recorded as revoked: %+v, %v", issuer, cred, err)
		}
		if unknown, err := s.noRecordOf(said); !unknown || err != nil {
			t.Errorf("%s: it counts as a record of the grant (%v)", issuer, err)
		}
	}
}

// A removal recorded as revoked before the key moved to another device is asked
// of that device once and stays recorded as revoked, and one the device refused
// is not asked for again.
func TestARemovalRecordedAsRevokedIsAskedOfTheDevice(t *testing.T) {
	c := newTwoCores(t)
	g := grantFor(6, GradeEnrolled)
	if rec := c.requester.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("pairing: %d %s", rec.Code, rec.Body)
	}
	c.signAll(t)
	s := c.requester.s
	kept, _, _ := s.controllers().Get(g.ControllerAID)
	if err := s.DataStore.UpdateCredentialStatus(kept.CredentialSAID, "revoked"); err != nil {
		t.Fatal(err)
	}
	if err := s.controllers().Revoke(g.ControllerAID); err != nil {
		t.Fatal(err)
	}
	stands := func(want string) {
		t.Helper()
		s.recordRemovalsNotInTheLog()
		rec, _ := s.DataStore.GetCredential(kept.CredentialSAID)
		if got := s.withdrawalState(kept.CredentialSAID); got != want || rec == nil || rec.Status != "revoked" {
			t.Fatalf("its withdrawal is %q and not %q: %+v", got, want, rec)
		}
	}
	stands("waiting")
	stands("waiting")
	for _, row := range s.waitingRows() {
		if row.Pending.Revokes == kept.CredentialSAID {
			req, err := s.DataStore.GetSigningRequest(row.ID)
			if err != nil || req == nil {
				t.Fatalf("the request: %v", err)
			}
			req.Status = SigningStatusRefused
			if err := s.DataStore.SaveSigningRequest(*req); err != nil {
				t.Fatal(err)
			}
			s.withdrawalRefused(row.ID)
		}
	}
	stands("refused")
	if listed, _ := s.keyLogReport()["grants_withdrawing"].([]map[string]string); len(listed) != 1 || listed[0]["withdrawal"] != "refused" {
		t.Fatalf("the owner is told of %v", listed)
	}
	if err := s.askToWithdraw(kept.CredentialSAID, false); err != nil {
		t.Fatalf("the owner asking again: %v", err)
	}
	c.signAll(t)
	if r, err := s.removalOf(g.ControllerAID); err != nil || r.State != removalInTheLog {
		t.Fatalf("signed, it is %+v (%v)", r, err)
	}
}

// withoutItsRecord takes a credential's record out of the database, and
// withItsRecordAs sets its status there: a state a test starts from, which no
// method of the store makes.
func withoutItsRecord(t *testing.T, s *CoreServer, said string) {
	t.Helper()
	if _, err := recordDB(t, s).Exec(`DELETE FROM credentials WHERE said = ?`, said); err != nil {
		t.Fatal(err)
	}
}

func withItsRecordAs(t *testing.T, s *CoreServer, said, status string) {
	t.Helper()
	if _, err := recordDB(t, s).Exec(`UPDATE credentials SET status = ? WHERE said = ?`, status, said); err != nil {
		t.Fatal(err)
	}
}

// A record that has both an anchor and the status of a received credential is
// settled when the server starts.
func TestAStartSettlesTheRecordsOfCredentials(t *testing.T) {
	dir := t.TempDir()
	s, err := New(Config{DataDir: dir, Port: 0, EntityType: "individual"})
	if err != nil {
		t.Fatal(err)
	}
	defer stopsForReal(s)
	said, acdc := aCredentialBy(t, "Epairwise", "waits")
	for _, run := range [][]any{
		{`INSERT INTO contacts (aid, relationship_aid, key_scheme) VALUES ('Econtact', 'Epairwise', 1)`},
		{`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp)
			VALUES ('Epairwise', 1, 'ixn', ?, '', '', '')`, `{"a":[{"i":"` + said + `","s":"0","d":"` + said + `"}]}`},
		{`INSERT INTO credentials (said, issuer_aid, holder_aid, acdc_json, ixn_said, status) VALUES (?, 'Epairwise', 'Eholder', ?, 'Eixn', 'pending_inbound')`, said, acdc},
	} {
		if _, err := recordDB(t, s).Exec(run[0].(string), run[1:]...); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if got := held(t, s, said); got.Status != "revoked" {
		t.Errorf("it is %q", got.Status)
	}
	if rows := whyNotKnown(t, s, said); len(rows) != 1 {
		t.Errorf("its owner is told why in %d rows", len(rows))
	}
}

// One received that is marked as revoked is removed on request, or sent again and
// asked about like a new one.
func TestAReceivedCredentialMarkedRevokedCanBeRemovedOrSentAgain(t *testing.T) {
	s, _ := anAgentThatIssued(t, "issued")
	said, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	send := func() {
		t.Helper()
		if err := theContactSends(t, s, credentialDelivery{SAID: said, AcdcJSON: acdc}); err != nil {
			t.Fatal(err)
		}
	}
	send()
	withItsRecordAs(t, s, said, "revoked")
	send()
	if got := held(t, s, said).Status; got != "pending_inbound" {
		t.Errorf("sent again, it is %q", got)
	}
	// It is in force nowhere, and still waits after the records are settled.
	s.ActivityLog = nil
	s.settleTheCredentials()
	if now := held(t, s, said); now.Status != "pending_inbound" || s.HoldsValidCredential(now.HolderAID, now.SchemaSAID, now.IssuerAID) ||
		s.HoldsValidCredential(now.HolderAID, now.SchemaSAID, "") {
		t.Errorf("before its owner accepts it, it counts: %+v", now)
	}
	if rec := asksTheCore(s, "GET", "/api/credentials?status=pending_inbound", nil); !strings.Contains(rec.Body.String(), said) {
		t.Errorf("its owner is not asked: %s", rec.Body)
	}
	if rec := asksTheCore(s, "POST", "/api/credentials/"+said+"/accept", nil); rec.Code != 200 || held(t, s, said).Status != "received" {
		t.Errorf("accepting it: %d %s", rec.Code, rec.Body)
	}
	withItsRecordAs(t, s, said, "revoked")
	if rec := asksTheCore(s, "DELETE", "/api/credentials/"+said, nil); rec.Code != 204 {
		t.Errorf("removing it: %d %s", rec.Code, rec.Body)
	}
}

// A grant whose withdrawal is in the key log and not in its record, as where a
// stop came between the two, is recorded as revoked at the next start, and is in
// force no more. The one granted afterwards is, and the start adds nothing to the
// key log.
func TestAWithdrawalOnlyTheKeyLogHoldsIsRecordedAtAStart(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	own := s.OwnerRootAID()
	grant := func(name string) string {
		t.Helper()
		said, err := s.issueAssetCredential(schemas.AIAgentGrant, "Eagent8", own,
			map[string]any{"name": name, "capabilities": []string{"system.info.read"}}, "", coretypes.Authority{})
		if err != nil {
			t.Fatal(err)
		}
		return said
	}
	said := grant("eight")
	rec := held(t, s, said)
	if ok, err := s.revokeIssuedCredential(&rec); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if held(t, s, said).Status != "issued" {
		t.Fatal("its record says so already")
	}
	events, _ := s.DataStore.GetEvents(own)
	s.settleTheCredentials()
	if now := held(t, s, said).Status; now != "revoked" {
		t.Errorf("it is recorded as %q", now)
	}
	if g := s.findCapabilityGrant("Eagent8"); g != nil {
		t.Errorf("%s is in force", g.SAID)
	}
	if now, _ := s.DataStore.GetEvents(own); len(now) != len(events) {
		t.Errorf("the key log has %d events, and had %d", len(now), len(events))
	}
	next := grant("eight again")
	s.settleTheCredentials()
	if g := s.findCapabilityGrant("Eagent8"); g == nil || g.SAID != next {
		t.Errorf("in force is %+v, not the one granted afterwards", g)
	}
}

// A person who asks for something the rule refuses reads what holds and what they
// can do instead.
func TestARefusalSaysWhatToDo(t *testing.T) {
	s, issued := anAgentThatIssued(t, "issued")
	theirs, acdc := aCredentialBy(t, aContactWhoSends, "theirs")
	if err := theContactSends(t, s, credentialDelivery{SAID: theirs, AcdcJSON: acdc}); err != nil {
		t.Fatal(err)
	}
	says := func(method, path string, code int, words ...string) {
		t.Helper()
		var said struct {
			Details string `json:"details"`
		}
		rec := asksTheCore(s, method, "/api/credentials/"+path, nil)
		if err := json.Unmarshal(rec.Body.Bytes(), &said); err != nil || rec.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		for _, w := range words {
			if !strings.Contains(said.Details, w) {
				t.Errorf("%s %s says %q, and not %q", method, path, said.Details, w)
			}
		}
	}
	says("DELETE", issued.SAID, 409, "You issued this credential", "Withdraw it instead")
	says("POST", issued.SAID+"/accept", 409, "isn't waiting for you")
	says("POST", issued.SAID+"/reject", 409, "isn't waiting for you")
	says("POST", theirs+"/revoke", 409, "Somebody else issued", "You can delete it")
	says("DELETE", "Enone", 404, "no such credential")
	withItsRecordAs(t, s, issued.SAID, "revoked")
	says("DELETE", issued.SAID, 409, "is withdrawn", "can't be deleted")
}

// A backup is asked for when a credential is withdrawn, as when one is issued.
func TestABackupIsAskedForWhenACredentialIsWithdrawn(t *testing.T) {
	s, rec := anAgentThatIssued(t, "issued")
	asked := make(chan string, 8)
	sch := s.backupService().Scheduler
	sch.SetDebounceInterval(time.Millisecond)
	sch.SetAfterRunHook(func(reason string) { asked <- reason })
	withoutRegistry := rec
	withoutRegistry.RegistrySAID, withoutRegistry.IssSAID = "", ""
	if _, status, err := s.withdrawCredential(&withoutRegistry); err != nil || status != "revoked" {
		t.Fatal(status, err)
	}
	select {
	case why := <-asked:
		if why != string(backup.EventCredential) {
			t.Errorf("it was asked for because of %q", why)
		}
	case <-time.After(5 * time.Second):
		t.Error("none was asked for")
	}
}
