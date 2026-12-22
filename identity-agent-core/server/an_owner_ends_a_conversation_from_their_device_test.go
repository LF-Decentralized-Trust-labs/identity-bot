package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/agentmessage"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
	"identity-agent-core/trail"
)

// A person's phone founds an organisation, and so holds the owner identity its
// key log names. The organisation's Identity Agent asks that owner to close a
// conversation; the phone scans the code, shows what it is asked, and signs.
// Two real Identity Agents, over HTTP, as the founding tests have them.

type anOwnerControlWorld struct {
	phone   *CoreServer
	org     *foundingMachine
	orgAt   string
	owner   string
	founded store.FoundingAttempt
}

func anOwnerControlWorldFor(t *testing.T) *anOwnerControlWorld {
	t.Helper()
	phone, org, _, a, _, _ := aPhoneThatFoundsAnOrganisation(t)
	r := chi.NewRouter()
	r.Get("/public/oobi/{aid}", org.handleOobiServe)
	r.Get("/i/{token}", org.handleChallengeBundleServe)
	org.mountOwnerControlRoutes(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	// The phone has the organisation as a contact it recorded, which is what
	// lets a local address in these tests be reached (in use it is public).
	if err := phone.DataStore.SaveContact(store.ContactRecord{AID: a.MachineAID, Alias: "Riverside Bakery",
		OobiURL: srv.URL, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	return &anOwnerControlWorld{phone: phone, org: org, orgAt: srv.URL, owner: a.OwnerAID, founded: a}
}

func (w *anOwnerControlWorld) scan(t *testing.T, path string, body map[string]any) (int, []byte) {
	t.Helper()
	js, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r := chi.NewRouter()
	w.phone.mountScanRoutes(r)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(js)))
	return rec.Code, rec.Body.Bytes()
}

func (w *anOwnerControlWorld) decode(t *testing.T, pointer string) (int, GenericPreview, string) {
	t.Helper()
	code, raw := w.scan(t, "/api/scan/decode", map[string]any{"url": pointer})
	var pv GenericPreview
	_ = json.Unmarshal(raw, &pv)
	return code, pv, string(raw)
}

func (w *anOwnerControlWorld) execute(t *testing.T, pointer, digest string, approved bool) (int, string) {
	t.Helper()
	code, raw := w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": approved, "ask_digest": digest})
	return code, string(raw)
}

func TestTheOwnerTheKeyLogNamesClosesAConversationFromTheirPhone(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "Orchestrator and Researcher", w.orgAt)
	if err != nil {
		t.Fatalf("the organisation could not ask its owner: %v", err)
	}
	if got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); got.State != "pending" {
		t.Fatalf("answered before anybody scanned: %+v", got)
	}

	code, pv, raw := w.decode(t, ask.Pointer)
	if code != http.StatusOK {
		t.Fatalf("the owner's phone refused the request: %d %s", code, raw)
	}
	shown := map[string]string{}
	for _, d := range pv.Details {
		shown[d.Label] = d.Value
	}
	if shown["Identity Agent"] != "Riverside Bakery" || shown["Conversation (a reference, nothing to check)"] != "c_stale" || !strings.Contains(shown["What it does"], "Close") ||
		shown["Who is in it, as the Identity Agent says"] != "Orchestrator and Researcher" {
		t.Fatalf("the screen does not say what is asked: %+v", pv)
	}
	if got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); got.State != "scanned" {
		t.Fatalf("the asker was not told the phone has it: %+v", got)
	}

	if code, _ := w.execute(t, ask.Pointer, "not-the-digest", true); code != http.StatusConflict {
		t.Fatalf("an approval of other bytes was taken: %d", code)
	}
	if code, body := w.execute(t, ask.Pointer, pv.AskDigest, true); code != http.StatusOK {
		t.Fatalf("approved, and not signed: %d %s", code, body)
	}

	if _, err := w.org.OwnerControlAskResultFor(ask.Session, "guess"); err == nil {
		t.Fatal("somebody without the secret was told something")
	}
	got, err := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector)
	if err != nil || got.State != "verified" || got.Control == nil {
		t.Fatalf("the asker was not handed the owner's statement: %+v %v", got, err)
	}
	c := got.Control
	st := c.Proof.Statement
	if st.Kind != agentmessage.PersonKindClose || st.From != w.owner || st.Conversation != "c_stale" ||
		st.Agent != w.org.thisIdentityAgentsIdentifier() || c.Person.Standing != "owner" {
		t.Fatalf("the statement is not the owner's close of that conversation: %+v", c)
	}
	// It holds as any person's statement does, by the key the Identity Agent
	// obeys for that owner, and a checker reads it from the proof kept.
	if err := trail.CheckAuthor(trail.Write{Statement: st, Verkey: c.Proof.Verkey, Signature: c.Proof.Signature},
		st.Agent, namedOwnerRoster{s: w.org.CoreServer}); err != nil {
		t.Fatalf("the owner's statement does not check: %v", err)
	}
	var kept agentmessage.PersonProof
	if err := json.Unmarshal(c.AsProof().PersonStatement, &kept); err != nil || kept.Verify() != nil {
		t.Fatalf("the proof kept is not the signed statement: %v", err)
	}
	// Handed over once; a second answer is refused.
	if again, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); again.Control != nil || !again.Withheld {
		t.Fatalf("the statement was handed over twice: %+v", again)
	}
	if code, _ := w.execute(t, ask.Pointer, pv.AskDigest, true); code == http.StatusOK {
		t.Fatal("a settled request was signed again")
	}
}

func TestADeclineIsSaidAndNothingIsSigned(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	_, pv, _ := w.decode(t, ask.Pointer)
	if code, body := w.execute(t, ask.Pointer, pv.AskDigest, false); code != http.StatusOK {
		t.Fatalf("a decline was not taken: %d %s", code, body)
	}
	if got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); got.State != "declined" || got.Control != nil {
		t.Fatalf("a decline was not said: %+v", got)
	}
}

func TestOnlyAnOwnerTheKeyLogNamesIsAsked(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	self := w.org.thisIdentityAgentsIdentifier()
	for _, who := range []string{self, "EStrangerWhoIsNotTheOwner0000000000000000000"} {
		if _, err := w.org.StartOwnerControlAsk(who, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt); err == nil {
			t.Fatalf("%s was asked as the owner", who)
		}
	}
	for _, kind := range []string{agentmessage.PersonKindMessage, "delete"} {
		if _, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", kind, "", "", w.orgAt); err == nil {
			t.Fatalf("an owner was asked to sign a %s", kind)
		}
	}
	if _, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindLimit, "not a number", "", w.orgAt); err == nil {
		t.Fatal("a limit with no limit was asked")
	}
	if _, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "two\nlines", w.orgAt); err == nil {
		t.Fatal("a description that cannot be shown as it is was asked")
	}
}

// The phone refuses, before any screen, a request served from somewhere other
// than where the Identity Agent it names is, and one for an owner identity it
// no longer signs as.
func TestThePhoneRefusesWhatWasServedElsewhereOrItNoLongerSignsAs(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := w.org.ownerControlAskBytes(ask.Session)
	if !ok {
		t.Fatal("no Ask is served")
	}
	// The same signed Ask, served again from another address. (Read here as
	// the phone reads it once fetched: the scan layer would refuse an address
	// it has no reason to reach before this check is made.)
	if _, err := w.phone.readConversationControl(AskContext{Base: "https://elsewhere.example", Token: ask.Session,
		AskBytes: raw, T: ActionSignConversationControl}); err == nil || !strings.Contains(err.Error(), "not served from") {
		t.Fatalf("a request served from elsewhere was taken: %v", err)
	}
	if _, err := w.phone.readConversationControl(AskContext{Base: w.orgAt, Token: ask.Session,
		AskBytes: raw, T: ActionSignConversationControl}); err != nil {
		t.Fatalf("the request where it was served was refused: %v", err)
	}

	// The phone learns of two events at one place in the owner identity's log:
	// it no longer signs as it.
	if err := w.phone.DataStore.MarkMachineOwnerIdentityDuplicitous(w.owner, 0); err != nil {
		t.Fatal(err)
	}
	code, _, body := w.decode(t, ask.Pointer)
	if code == http.StatusOK || !strings.Contains(body, "no owner identity") {
		t.Fatalf("a phone that gave the owner identity up offered to sign: %d %s", code, body)
	}
}

func TestAnExpiredRequestIsNotShown(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	w.org.ownerControlMu.Lock()
	w.org.ownerControlAsks[ask.Session].expires = time.Now().Add(-time.Second)
	w.org.ownerControlMu.Unlock()
	if got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); got.State != "expired" {
		t.Fatalf("an expired request was not said to be: %+v", got)
	}
}

// An answer that is not the statement asked (here: another conversation,
// signed by the right key) is refused and leaves the request open.
func TestAnAnswerForAnotherConversationIsRefusedAndTheRequestStaysOpen(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	w.org.ownerControlMu.Lock()
	a := w.org.ownerControlAsks[ask.Session]
	other := a.asked
	nonce := a.nonce
	w.org.ownerControlMu.Unlock()
	other.Conversation = "c_another"
	other.Time = time.Now().UTC().Format(time.RFC3339)
	js, _ := json.Marshal(map[string]any{"nonce": nonce, "statement": other, "verkey": "D-not-checked", "signature": "0Bnot",
		"salt": base64.RawURLEncoding.EncodeToString([]byte("sixteen-byte-salt"))})
	rec := httptest.NewRecorder()
	r := chi.NewRouter()
	w.org.mountOwnerControlRoutes(r)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/conversation-control/callback?session="+ask.Session, bytes.NewReader(js)))
	if rec.Code == http.StatusOK {
		t.Fatal("an answer for another conversation was taken")
	}
	if got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector); got.State == "verified" || !strings.Contains(got.LastRefusal, "not the one asked") {
		t.Fatalf("the request did not stay open, or the asker was not told why: %+v", got)
	}
}

// A limit carries its words: the phone shows the new limit, and the statement
// is over exactly those words.
func TestTheOwnerRaisesALimitAndTheStatementIsForThoseWords(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_long", agentmessage.PersonKindLimit, "60", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	code, pv, raw := w.decode(t, ask.Pointer)
	if code != http.StatusOK {
		t.Fatalf("the phone refused a limit: %d %s", code, raw)
	}
	said := ""
	for _, d := range pv.Details {
		if d.Label == "What it does" {
			said = d.Value
		}
	}
	if said != "Set this conversation's turn limit to 60." {
		t.Fatalf("the screen does not show the new limit: %+v", pv.Details)
	}
	if code, body := w.execute(t, ask.Pointer, pv.AskDigest, true); code != http.StatusOK {
		t.Fatalf("approved, and not signed: %d %s", code, body)
	}
	got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector)
	if got.Control == nil || string(got.Control.Words) != "60" ||
		agentmessage.CheckFingerprint(got.Control.Proof.Statement.FingerprintVersion, got.Control.Salt, []byte("60"),
			got.Control.Proof.Statement.Fingerprint, false) != nil {
		t.Fatalf("the statement is not for the limit shown: %+v", got)
	}
}

// Only the owner, or a front end the owner authorised, has the owner asked;
// and the owner asked is always the one the key log names (decision 7).
func TestOnlyTheOwnerOrTheirFrontEndHasTheOwnerAsked(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	stranger := httptest.NewRequest(http.MethodPost, "/api/anything", nil)
	stranger.RemoteAddr = "203.0.113.9:4444"
	if _, err := w.org.startOwnerControlAskFor(stranger, "", "c_stale", agentmessage.PersonKindClose, "", ""); err == nil {
		t.Fatal("somebody who is neither the owner nor a front end the owner authorised had the owner asked")
	}
	front := withController(httptest.NewRequest(http.MethodPost, "/api/anything", nil), ControllerGrant{ControllerAID: "EFrontEnd"})
	w.org.EndpointService.SetOverrideURL(w.orgAt)
	ask, err := w.org.startOwnerControlAskFor(front, "", "c_stale", agentmessage.PersonKindClose, "", "")
	if err != nil {
		t.Fatalf("a front end the owner authorised could not have the owner asked: %v", err)
	}
	w.org.ownerControlMu.Lock()
	from := w.org.ownerControlAsks[ask.Session].asked.From
	w.org.ownerControlMu.Unlock()
	if from != w.owner {
		t.Fatalf("the owner asked is %s, not the owner the key log names %s", from, w.owner)
	}
}

// postAnswer posts an answer to the Identity Agent's callback, as a device or
// anybody else who saw the code would.
func (w *anOwnerControlWorld) postAnswer(t *testing.T, session string, answer map[string]any) int {
	t.Helper()
	js, _ := json.Marshal(answer)
	rec := httptest.NewRecorder()
	r := chi.NewRouter()
	w.org.mountOwnerControlRoutes(r)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/conversation-control/callback?session="+session, bytes.NewReader(js)))
	return rec.Code
}

// A statement signed by any key but the owner's is refused, and a genuine one
// is taken once: the same signature offered to a second request for the same
// conversation is refused as used.
func TestAWrongKeyIsRefusedAndAStatementIsUsedOnce(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	w.org.ownerControlMu.Lock()
	first := w.org.ownerControlAsks[ask.Session]
	asked, nonce := first.asked, first.nonce
	w.org.ownerControlMu.Unlock()

	// Another key, naming itself as the signer: a well-formed statement that is
	// not the one asked, because the signer differs.
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	forged := asked
	forged.Signer = iacrypto.NonTransferableAIDQB64(otherPriv.Public().(ed25519.PublicKey))
	forged.Time = time.Now().UTC().Format(time.RFC3339)
	salt, _ := agentmessage.NewSalt()
	forged.Fingerprint, _ = agentmessage.Fingerprint(salt, nil)
	salt64 := base64.RawURLEncoding.EncodeToString(salt)
	vk, _ := iacrypto.MachineVerkeyForKey(otherPriv.Public().(ed25519.PublicKey))
	sig, _ := iacrypto.MachineSignatureQB64(otherPriv.Public().(ed25519.PublicKey), ed25519.Sign(otherPriv, forged.Bytes()))
	if code := w.postAnswer(t, ask.Session, map[string]any{"nonce": nonce, "statement": forged, "verkey": vk, "signature": sig, "salt": salt64}); code == http.StatusOK {
		t.Fatal("a statement signed by another key was taken")
	}
	// The same, claiming the owner's signer: the signature does not hold.
	claimed := asked
	claimed.Time, claimed.Fingerprint = forged.Time, forged.Fingerprint
	sig2, _ := iacrypto.MachineSignatureQB64(otherPriv.Public().(ed25519.PublicKey), ed25519.Sign(otherPriv, claimed.Bytes()))
	if code := w.postAnswer(t, ask.Session, map[string]any{"nonce": nonce, "statement": claimed, "verkey": vk, "signature": sig2, "salt": salt64}); code == http.StatusOK {
		t.Fatal("a statement naming the owner's key, signed by another, was taken")
	}

	// The owner signs on their phone; then the same signed statement is
	// offered to a second request. It is refused: it was used.
	_, pv, _ := w.decode(t, ask.Pointer)
	if code, body := w.execute(t, ask.Pointer, pv.AskDigest, true); code != http.StatusOK {
		t.Fatalf("approved, and not signed: %d %s", code, body)
	}
	got, _ := w.org.OwnerControlAskResultFor(ask.Session, ask.Collector)
	if got.Control == nil {
		t.Fatalf("the owner's statement was not handed over: %+v", got)
	}
	second, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	w.org.ownerControlMu.Lock()
	w.org.ownerControlAsks[second.Session].asked = asked
	w.org.ownerControlAsks[second.Session].nonce = nonce
	w.org.ownerControlMu.Unlock()
	p := got.Control.Proof
	if code := w.postAnswer(t, second.Session, map[string]any{"nonce": nonce, "statement": p.Statement, "verkey": p.Verkey, "signature": p.Signature,
		"salt": base64.RawURLEncoding.EncodeToString(got.Control.Salt)}); code == http.StatusOK {
		t.Fatal("a statement already used was taken again")
	}
	if r, _ := w.org.OwnerControlAskResultFor(second.Session, second.Collector); !strings.Contains(r.LastRefusal, "already used") {
		t.Fatalf("the refusal does not say the statement was used: %+v", r)
	}
	// It was recorded by what the owner signed, not by the signature's text.
	if used, err := w.org.rememberPersonStatement(p.Statement, "another-signature", time.Now().UTC()); !used || err != nil {
		t.Fatalf("the statement is not known by what was signed: %v %v", used, err)
	}
}

// An Ask the Identity Agent made, re-signed by whoever serves it from the same
// address with a key of its own, is refused before any screen: the device asks
// for the Identity Agent's own signature.
func TestAnAskNotSignedByTheIdentityAgentItNamesIsRefused(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := w.org.ownerControlAskBytes(ask.Session)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["signer_oobi"] = w.orgAt + "/public/oobi/ESomebodyElsesKey0000000000000000000000000000"
	m["parties"] = "Words the Identity Agent did not write"
	edited, _ := json.Marshal(m)
	if _, err := w.phone.readConversationControl(AskContext{Base: w.orgAt, Token: ask.Session,
		AskBytes: edited, T: ActionSignConversationControl}); err == nil || !strings.Contains(err.Error(), "not signed by the Identity Agent") {
		t.Fatalf("an Ask signed by another key was taken: %v", err)
	}
}

// A close is not taken back by the owner here: reopen is not an owner's to
// sign by this Ask, on either side.
func TestReopenIsNotAskedOfTheOwner(t *testing.T) {
	w := anOwnerControlWorldFor(t)
	if _, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindReopen, "", "", w.orgAt); err == nil {
		t.Fatal("the owner was asked to reopen a conversation")
	}
	ask, err := w.org.StartOwnerControlAsk(w.owner, "c_stale", agentmessage.PersonKindClose, "", "", w.orgAt)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := w.org.ownerControlAskBytes(ask.Session)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["statement"].(map[string]any)["kind"] = agentmessage.PersonKindReopen
	edited, _ := json.Marshal(m)
	if _, err := w.phone.readConversationControl(AskContext{Base: w.orgAt, Token: ask.Session,
		AskBytes: edited, T: ActionSignConversationControl}); err == nil {
		t.Fatal("the phone offered to sign a reopen")
	}
}
