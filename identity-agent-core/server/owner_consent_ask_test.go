package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// A person's tablet founds an organisation, and so holds the owner identity
// its key log names. The organisation's Identity Agent serves an Ask of action
// 10 carrying a request a controller was refused; the tablet scans it, checks
// it against its own record, shows it, and signs. The organisation here is a
// real Identity Agent with a real key log; what it serves at /i/{token} and
// what it does with an answer are the test's, so every way an Ask can be
// wrong can be served.

type anOwnerConsentWorld struct {
	phone *CoreServer
	org   *foundingMachine
	orgAt string
	owner string
	agent string

	mu       sync.Mutex
	served   map[string][]byte
	answers  [][]byte
	declines []*http.Request
	// answerWith is what the callback answers; 200 with a done outcome when
	// unset.
	answerStatus int
	answerBody   string
	// declineStatus is what the decline route answers, 200 when unset;
	// declineDropped drops the connection instead of answering.
	declineStatus  int
	declineDropped bool
	// listWith answers what waits for the owner; unset, the organisation's own
	// Identity Agent does, through its gate. lists counts how often it is asked.
	listWith  http.HandlerFunc
	lists     int
	elsewhere int
	// proveWith answers the question of whose keys are there; unset, the
	// organisation's own Identity Agent does. sealed counts what is sealed to it.
	proveWith http.HandlerFunc
	sealed    int
	// dropAt is the token of an Ask at whose read the connection is dropped.
	dropAt string
}

func anOwnerConsentWorldFor(t *testing.T) *anOwnerConsentWorld {
	t.Helper()
	phone, org, _, a, _, _ := aPhoneThatFoundsAnOrganisation(t)
	w := &anOwnerConsentWorld{phone: phone, org: org, owner: a.OwnerAID,
		agent: org.thisIdentityAgentsIdentifier(), served: map[string][]byte{}}
	r := chi.NewRouter()
	r.Get("/public/oobi/{aid}", org.handleOobiServe)
	r.Get("/i/{token}", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		b, ok := w.served[chi.URLParam(req, "token")]
		drops := w.dropAt != "" && w.dropAt == chi.URLParam(req, "token")
		w.mu.Unlock()
		if drops {
			panic(http.ErrAbortHandler)
		}
		if !ok {
			http.NotFound(rw, req)
			return
		}
		_, _ = rw.Write(b)
	})
	r.Post("/api/owner-consents/callback", func(rw http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		w.mu.Lock()
		w.answers = append(w.answers, b)
		status, body := w.answerStatus, w.answerBody
		w.mu.Unlock()
		if status == 0 {
			status, body = http.StatusOK, `{"outcome":"done","status":200,"body":{"confirmed":true}}`
		}
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
	})
	r.Post("/api/owner-consents/{id}/decline", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.declines = append(w.declines, req)
		status, dropped := w.declineStatus, w.declineDropped
		w.mu.Unlock()
		if dropped {
			if conn, _, err := rw.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		if status == 0 {
			status = http.StatusOK
		}
		rw.WriteHeader(status)
	})
	// The same organisation's key log under another address, where a forged Ask
	// says it is served; elsewhere counts what is read there.
	r.Get("/elsewhere/public/oobi/{aid}", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.elsewhere++
		w.mu.Unlock()
		org.handleOobiServe(rw, req)
	})
	r.Get("/elsewhere/i/{token}", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.elsewhere++
		w.mu.Unlock()
		http.NotFound(rw, req)
	})
	rebuildRouter(org.CoreServer)
	itsOwn := org.router
	r.Get("/api/identity/proof", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		prove := w.proveWith
		w.mu.Unlock()
		if prove == nil {
			prove = itsOwn.ServeHTTP
		}
		prove(rw, req)
	})
	r.Get("/api/owner-consents", func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.lists++
		list := w.listWith
		w.mu.Unlock()
		if list == nil {
			list = itsOwn.ServeHTTP
		}
		list(rw, req)
	})
	r.Post(sealedTransportPath, func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.sealed++
		w.mu.Unlock()
		itsOwn.ServeHTTP(rw, req)
	})
	// What is sealed is opened by its own transport and reaches these too.
	org.router = r
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	w.orgAt = srv.URL
	org.EndpointService.SetServedOrigin(srv.URL)
	if err := phone.DataStore.SaveContact(store.ContactRecord{AID: a.MachineAID, OobiURL: srv.URL, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	// The owner's own name for the organisation, on this device.
	w.setLabel(t, "Riverside Bakery")
	w.foundedAt(t, srv.URL)
	return w
}

func (w *anOwnerConsentWorld) phoneDB(t *testing.T) *store.SQLiteStore {
	t.Helper()
	sq, ok := w.phone.DataStore.(*store.SQLiteStore)
	if !ok {
		t.Skip("the device's store is not SQLite")
	}
	return sq
}

// foundedAt is where this device's record says the organisation is reached.
func (w *anOwnerConsentWorld) foundedAt(t *testing.T, url string) {
	t.Helper()
	if _, err := w.phoneDB(t).DB().Exec(`UPDATE adopted_agents SET url = ? WHERE signs_as_aid = ?`, url, w.agent); err != nil {
		t.Fatal(err)
	}
}

func (w *anOwnerConsentWorld) setLabel(t *testing.T, label string) {
	t.Helper()
	if _, err := w.phoneDB(t).DB().Exec(`UPDATE adopted_agents SET label = ? WHERE signs_as_aid = ?`, label, w.agent); err != nil {
		t.Fatal(err)
	}
}

// anAsk is an Ask of action 10 the organisation would make, as a map so a
// test can change any field before it is signed.
func (w *anOwnerConsentWorld) anAsk(t *testing.T) map[string]any {
	t.Helper()
	tb := make([]byte, 16)
	if _, err := rand.Read(tb); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(tb)
	body := []byte(`{"confirm":true}`)
	now := time.Now().UTC()
	oobi := w.orgAt + "/public/oobi/" + w.agent
	return map[string]any{
		"v": "ASK1", "t": ActionOwnerConsent,
		"agent": w.agent, "agent_oobi": oobi, "signer_oobi": oobi,
		"nonce": "n_" + token, "dt": now.Format(time.RFC3339),
		"expiry":        now.Add(time.Hour).Format(time.RFC3339),
		"session_token": token,
		"to":            []string{w.owner},
		"params": map[string]any{
			"act": "POST /api/mcp/agents/{id}/bodies/{bid}/confirm",
			"request": map[string]any{
				"method": "POST", "path": "/api/mcp/agents/ag_1/bodies/b_7/confirm",
				"body_b64":    base64.StdEncoding.EncodeToString(body),
				"body_digest": iacrypto.Blake3QB64Must(body),
			},
			"precondition": map[string]any{"none": "Confirming a held machine changes nothing it could have changed since."},
			"shown": []string{
				"Confirm the machine “Kitchen tablet” for the AI agent “Orders”.",
				"It may then act for the AI agent from that machine.",
			},
			"asked_by":  map[string]any{"kind": "controller", "label": "Front desk Mac"},
			"key_state": "EKeyStateKeyStateKeyStateKeyStateKeyState000",
		},
	}
}

// consentAskSignedBy signs ask with seed as the base layer expects (sig over the bytes
// without it) and returns the exact bytes.
func consentAskSignedBy(t *testing.T, ask map[string]any, seed []byte) []byte {
	t.Helper()
	unsigned, err := json.Marshal(ask)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAsk(unsigned, seed)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// serve signs ask with the organisation's own key, serves it at its session
// token, and returns the pointer and the exact bytes.
func (w *anOwnerConsentWorld) serve(t *testing.T, ask map[string]any) (string, []byte) {
	t.Helper()
	seed, err := w.org.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	return w.serveBytes(ask["session_token"].(string), consentAskSignedBy(t, ask, seed))
}

func (w *anOwnerConsentWorld) serveBytes(token string, b []byte) (string, []byte) {
	w.mu.Lock()
	w.served[token] = b
	w.mu.Unlock()
	return w.orgAt + "/i/" + token, b
}

func (w *anOwnerConsentWorld) scan(t *testing.T, path string, body map[string]any) (int, []byte) {
	t.Helper()
	js, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r := chi.NewRouter()
	w.phone.mountScanRoutes(r)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(js)))
	return rec.Code, rec.Body.Bytes()
}

func (w *anOwnerConsentWorld) decode(t *testing.T, pointer string) (int, GenericPreview, string) {
	t.Helper()
	code, raw := w.scan(t, "/api/scan/decode", map[string]any{"url": pointer})
	var pv GenericPreview
	_ = json.Unmarshal(raw, &pv)
	return code, pv, string(raw)
}

func (w *anOwnerConsentWorld) execute(t *testing.T, pointer, digest string, approved bool) (int, string) {
	t.Helper()
	code, raw := w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": approved, "ask_digest": digest})
	return code, string(raw)
}

func (w *anOwnerConsentWorld) ownerKey(t *testing.T) []byte {
	t.Helper()
	id, known, err := w.phone.DataStore.MachineOwnerIdentity(w.owner)
	if err != nil || !known {
		t.Fatalf("the owner identity is not this device's: %v", err)
	}
	pub, err := w.phone.ownerIdentityPublicKey(id)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := login.DecodeVerkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (w *anOwnerConsentWorld) ownerSeed(t *testing.T) []byte {
	t.Helper()
	id, _, _ := w.phone.DataStore.MachineOwnerIdentity(w.owner)
	seed, err := w.phone.ownerIdentitySigningSeed(id)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func TestTheOwnersTabletApprovesARequestItsOrganisationFroze(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	ask := w.anAsk(t)
	// A name the Ask gives the organisation is the asker's word and is not
	// shown: the device names it by its own record.
	ask["org_name"] = "Somebody Else Ltd"
	pointer, served := w.serve(t, ask)

	code, pv, raw := w.decode(t, pointer)
	if code != http.StatusOK {
		t.Fatalf("the owner's tablet refused its own organisation's request: %d %s", code, raw)
	}
	if pv.T != ActionOwnerConsent || pv.Action != "owner_consent" || pv.Title != "Approve for “Riverside Bakery”" ||
		pv.CounterpartyName != "Riverside Bakery" || pv.Counterparty != w.agent {
		t.Fatalf("the screen does not name the organisation by this device's record: %+v", pv)
	}
	if strings.Contains(raw, "Somebody Else") {
		t.Fatalf("a name the Ask chose was shown: %s", raw)
	}
	want := []string{
		"Confirm the machine “Kitchen tablet” for the AI agent “Orders”.",
		"It may then act for the AI agent from that machine.",
	}
	if len(pv.Details) != len(want)+2 {
		t.Fatalf("expected one row per line, then who asked and when it ends: %+v", pv.Details)
	}
	for i, line := range want {
		if pv.Details[i].Value != line {
			t.Fatalf("line %d is not word for word: %q", i, pv.Details[i].Value)
		}
	}
	if d := pv.Details[2]; d.Label != "Asked by" || d.Value != "“Front desk Mac”" {
		t.Fatalf("who asked is not said, quoted: %+v", d)
	}
	if d := pv.Details[3]; d.Label != "Ends" || !strings.Contains(d.Value, " at ") {
		t.Fatalf("when it ends is not a date a person reads: %+v", d)
	}
	if !strings.Contains(pv.Warning, "owner key for “Riverside Bakery”") || !strings.Contains(pv.Warning, "carried out at once") {
		t.Fatalf("the warning does not say what approving does: %q", pv.Warning)
	}
	if pv.AskDigest != askDigest(served) {
		t.Fatal("the preview is not bound to the bytes served")
	}

	code, body := w.execute(t, pointer, pv.AskDigest, true)
	if code != http.StatusOK {
		t.Fatalf("approved, and not sent: %d %s", code, body)
	}
	var result map[string]any
	_ = json.Unmarshal([]byte(body), &result)
	if result["ok"] != true || result["outcome"] != "done" || result["status"] != float64(200) {
		t.Fatalf("the organisation's answer was not handed back: %s", body)
	}

	if len(w.answers) != 1 {
		t.Fatalf("expected one answer at the callback, got %d", len(w.answers))
	}
	posted := w.answers[0]
	var answer ownerConsentAnswer
	if err := json.Unmarshal(posted, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Owner != w.owner || answer.Nonce != ask["nonce"] || answer.SignaturePQ != "" {
		t.Fatalf("the answer is not the owner's for this Ask: %+v", answer)
	}
	// The organisation's check, built from what it froze and the exact bytes
	// it served, verifies under the owner identity's key.
	req := ask["params"].(map[string]any)["request"].(map[string]any)
	signed := canonicalOwnerConsentOver(w.agent, req["method"].(string), req["path"].(string), answer.Timestamp,
		req["body_digest"].(string), askDigest(served))
	if ok, err := login.VerifyString(signed, answer.Signature, w.ownerKey(t)); err != nil || !ok {
		t.Fatalf("the organisation would refuse this consent: %v %v", ok, err)
	}
	// And over nothing else: another Ask's digest does not verify.
	other := canonicalOwnerConsentOver(w.agent, "POST", req["path"].(string), answer.Timestamp, req["body_digest"].(string), askDigest(append(served, ' ')))
	if ok, _ := login.VerifyString(other, answer.Signature, w.ownerKey(t)); ok {
		t.Fatal("the consent verifies for an Ask the owner never saw")
	}
	// The key never leaves the core.
	seed := w.ownerSeed(t)
	defer clear(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	for _, secret := range [][]byte{seed, priv} {
		for _, enc := range []string{base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret), hex.EncodeToString(secret)} {
			if strings.Contains(string(posted), enc) {
				t.Fatal("the owner's key was sent to the organisation")
			}
		}
	}
}

func TestADeclineIsTheOwnersOwnSignedRequestAndConsentsToNothing(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	pointer, served := w.serve(t, w.anAsk(t))
	_, pv, _ := w.decode(t, pointer)
	code, body := w.execute(t, pointer, pv.AskDigest, false)
	if code != http.StatusOK || !strings.Contains(body, `"declined":true`) || !strings.Contains(body, `"declined_recorded":true`) {
		t.Fatalf("the decline was not taken: %d %s", code, body)
	}
	if len(w.answers) != 0 {
		t.Fatal("a decline sent a consent")
	}
	if len(w.declines) != 1 {
		t.Fatalf("the organisation was not told: %d", len(w.declines))
	}
	r := w.declines[0]
	path := "/api/owner-consents/" + askDigest(served) + "/decline"
	if r.URL.Path != path {
		t.Fatalf("declined at %s, want %s", r.URL.Path, path)
	}
	if r.Header.Get(headerOwnerAID) != w.owner || r.Header.Get(headerOwnerFor) != w.agent ||
		r.Header.Get(headerBodyDigest) != iacrypto.Blake3QB64Must(nil) {
		t.Fatalf("the decline does not say whose and for whom: %v", r.Header)
	}
	signed := canonicalOwnerRequest(w.agent, http.MethodPost, path, r.Header.Get(headerOwnerTimestamp), nil)
	if ok, err := login.VerifyString(signed, r.Header.Get(headerOwnerSig), w.ownerKey(t)); err != nil || !ok {
		t.Fatalf("the decline is not an owner request the organisation's gate accepts: %v %v", ok, err)
	}
}

// Every way an Ask can be wrong is refused before anything is shown, with a
// sentence a person can act on.
func TestAnAskThatIsNotTheOrganisationsOwnRequestShowsNothing(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	params := func(a map[string]any) map[string]any { return a["params"].(map[string]any) }
	request := func(a map[string]any) map[string]any { return params(a)["request"].(map[string]any) }
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Seed()

	cases := []struct {
		name string
		// make returns the pointer to scan.
		make func(t *testing.T) string
		says string
	}{
		{"unsigned", func(t *testing.T) string {
			a := w.anAsk(t)
			b, _ := json.Marshal(a)
			p, _ := w.serveBytes(a["session_token"].(string), b)
			return p
		}, "not signed"},
		{"signed by another key than the organisation's", func(t *testing.T) string {
			a := w.anAsk(t)
			p, _ := w.serveBytes(a["session_token"].(string), consentAskSignedBy(t, a, stranger))
			return p
		}, "invalid Ask signature"},
		{"for an organisation this device did not found", func(t *testing.T) string {
			kept, err := w.phone.DataStore.ListAdoptedAgents()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.phoneDB(t).DB().Exec(`DELETE FROM adopted_agents WHERE signs_as_aid = ?`, w.agent); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				for _, a := range kept {
					if err := w.phone.DataStore.SaveAdoptedAgent(a); err != nil {
						t.Fatal(err)
					}
				}
			})
			p, _ := w.serve(t, w.anAsk(t))
			return p
		}, notAnOrganisationThisDeviceOwns},
		{"not addressed to this device's owner identity", func(t *testing.T) string {
			a := w.anAsk(t)
			a["to"] = []string{"ESomebodyElsesOwnerIdentity00000000000000000"}
			p, _ := w.serve(t, a)
			return p
		}, "not addressed to the owner identity"},
		{"a path that is not the act", func(t *testing.T) string {
			a := w.anAsk(t)
			request(a)["path"] = "/api/mcp/agents/ag_1/capabilities"
			p, _ := w.serve(t, a)
			return p
		}, "not the one it describes"},
		{"a path that only looks like the act", func(t *testing.T) string {
			a := w.anAsk(t)
			request(a)["path"] = "/api/mcp/agents/ag_1/bodies/../confirm"
			p, _ := w.serve(t, a)
			return p
		}, "not the one it describes"},
		{"a body that is not the one digested", func(t *testing.T) string {
			a := w.anAsk(t)
			request(a)["body_b64"] = base64.StdEncoding.EncodeToString([]byte(`{"confirm":true,"also":"admin"}`))
			p, _ := w.serve(t, a)
			return p
		}, "does not carry the content it describes"},
		{"more than eight lines to read", func(t *testing.T) string {
			a := w.anAsk(t)
			params(a)["shown"] = strings.Split("1 2 3 4 5 6 7 8 9", " ")
			p, _ := w.serve(t, a)
			return p
		}, "more than 8 lines"},
		{"a line that reads backwards", func(t *testing.T) string {
			a := w.anAsk(t)
			params(a)["shown"] = []string{"Confirm ‮nimda‬"}
			p, _ := w.serve(t, a)
			return p
		}, "cannot be shown as it is"},
		{"expired", func(t *testing.T) string {
			a := w.anAsk(t)
			a["expiry"] = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
			p, _ := w.serve(t, a)
			return p
		}, "expired"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, pv, raw := w.decode(t, c.make(t))
			if code == http.StatusOK || pv.Title != "" {
				t.Fatalf("shown: %d %s", code, raw)
			}
			if !strings.Contains(raw, c.says) {
				t.Fatalf("refused without saying why (%q): %s", c.says, raw)
			}
		})
	}
}

func TestAnOwnerIdentityTheSignRouteRefusesApprovesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		mark func(t *testing.T, w *anOwnerConsentWorld)
		says string
	}{
		{"given up", func(t *testing.T, w *anOwnerConsentWorld) {
			if _, err := w.phoneDB(t).DB().Exec(`UPDATE machine_owner_identities SET given_up_for = ? WHERE aid = ?`,
				"EAnotherOrganisationAnotherOrganisation0000", w.owner); err != nil {
				t.Fatal(err)
			}
		}, "that identity was given up"},
		{"its log holds two events at one place", func(t *testing.T, w *anOwnerConsentWorld) {
			if err := w.phoneDB(t).MarkMachineOwnerIdentityDuplicitous(w.owner, 0); err != nil {
				t.Fatal(err)
			}
		}, "two events at one place"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := anOwnerConsentWorldFor(t)
			pointer, _ := w.serve(t, w.anAsk(t))
			_, pv, _ := w.decode(t, pointer)
			c.mark(t, w)
			code, _, raw := w.decode(t, pointer)
			if code == http.StatusOK || !strings.Contains(raw, notAnOrganisationThisDeviceOwns) || !strings.Contains(raw, c.says) {
				t.Fatalf("shown, or refused without the sign route's reason: %d %s", code, raw)
			}
			// Nor is an approval made under a preview taken before.
			if code, body := w.execute(t, pointer, pv.AskDigest, true); code == http.StatusOK || len(w.answers) != 0 {
				t.Fatalf("signed as an identity the sign route refuses: %d %s", code, body)
			}
			// The sign route refuses it with the same words.
			rec := askToSignAs(t, w.phone, `{"owner_aid":"`+w.owner+`","method":"GET","path":"/api/identity","for":"`+w.agent+`"}`)
			if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), c.says) {
				t.Fatalf("the sign route says otherwise: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// A genuine Ask served again from another host collects nothing: the
// signature would be posted to whoever served the copy.
func TestAnAskServedFromAnotherHostShowsNothing(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	a := w.anAsk(t)
	_, b := w.serve(t, a)
	copyAt := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(b) }))
	t.Cleanup(copyAt.Close)
	code, _, raw := w.decode(t, copyAt.URL+"/i/"+a["session_token"].(string))
	if code == http.StatusOK || !strings.Contains(raw, "not served by the organisation it names") {
		t.Fatalf("a copy served elsewhere was shown: %d %s", code, raw)
	}
}

// The consent is bound to the bytes previewed: an organisation that serves
// other bytes at execute, however validly signed, has nothing signed.
func TestAnApprovalIsNotTakenForOtherBytesThanThoseShown(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	a := w.anAsk(t)
	pointer, _ := w.serve(t, a)
	_, pv, _ := w.decode(t, pointer)
	a["params"].(map[string]any)["shown"] = []string{"Confirm the machine “Kitchen tablet” for every AI agent."}
	w.serve(t, a)
	code, body := w.execute(t, pointer, pv.AskDigest, true)
	if code != http.StatusConflict || !strings.Contains(body, "differs from the one you approved") {
		t.Fatalf("an approval of other bytes was taken: %d %s", code, body)
	}
	if len(w.answers) != 0 {
		t.Fatal("something was signed for bytes nobody saw")
	}
}

// What the organisation says when it does not carry the request out, or when
// its answer is lost, is said in plain words.
func TestTheOrganisationsRefusalIsSaid(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	pointer, _ := w.serve(t, w.anAsk(t))
	_, pv, _ := w.decode(t, pointer)
	w.answerStatus, w.answerBody = http.StatusConflict, "this changed since you were asked"
	code, body := w.execute(t, pointer, pv.AskDigest, true)
	if code == http.StatusOK || !strings.Contains(body, "did not carry this out: this changed since you were asked") {
		t.Fatalf("the refusal was not said: %d %s", code, body)
	}
	w.answerStatus, w.answerBody = http.StatusOK, "{not json"
	code, body = w.execute(t, pointer, pv.AskDigest, true)
	if code == http.StatusOK || !strings.Contains(body, ownerConsentAnswerLost) {
		t.Fatalf("a lost answer was not said: %d %s", code, body)
	}
}

// No route but this handler's Execute makes an owner's consent: the only code
// in this package that builds the IA-CONSENT-V1 string is the device's
// Execute, which signs it, and the organisation's callback and replay, which
// check it; and of those only the device's file signs anything over it.
func TestOnlyTheOwnersDeviceExecuteSignsAConsent(t *testing.T) {
	builders := map[string]bool{
		"owner_consent_types.go":    true, // where the string is built
		"owner_consent_ask.go":      true, // the owner's device signs it
		"owner_consent_callback.go": true, // the organisation checks it
		"owner_consent_replay.go":   true, // and carries it on the request it runs
		"api_auth.go":               true, // the gate checks it again on the request it admits
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	signers := 0
	for _, pkg := range pkgs {
		for path, f := range pkg.Files {
			name := filepath.Base(path)
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				builds, signs := false, false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch f := call.Fun.(type) {
					case *ast.Ident:
						builds = builds || f.Name == "canonicalOwnerConsentOver"
					case *ast.SelectorExpr:
						signs = signs || f.Sel.Name == "SignString" || f.Sel.Name == "Sign" || f.Sel.Name == "SignIndexed"
					}
					return true
				})
				if !builds {
					continue
				}
				if !builders[name] {
					t.Errorf("%s: %s builds an owner's consent, and only the files named here may", name, fn.Name.Name)
				}
				if signs {
					if name != "owner_consent_ask.go" || fn.Name.Name != "Execute" {
						t.Errorf("%s: %s signs an owner's consent; only the owner's device's Execute may", name, fn.Name.Name)
					}
					signers++
				}
			}
		}
	}
	if signers != 1 {
		t.Fatalf("expected exactly one place that signs an owner's consent, found %d", signers)
	}
}

// A decline the organisation did not take (it answered with an error, or the
// connection was lost) is still a decline on the device, and the person is
// told the organisation has not been told, never that it has; or, where it
// answered that the request no longer waits, that.
func TestADeclineTheOrganisationDidNotTakeIsNotSaidToHaveReachedIt(t *testing.T) {
	for name, c := range map[string]struct {
		fail func(w *anOwnerConsentWorld)
		says string
	}{
		"refused":         {func(w *anOwnerConsentWorld) { w.declineStatus = http.StatusServiceUnavailable }, "has not been told"},
		"connection lost": {func(w *anOwnerConsentWorld) { w.declineDropped = true }, "has not been told"},
		// The organisation was told, and nothing waits there any more.
		"no longer waiting": {func(w *anOwnerConsentWorld) { w.declineStatus = http.StatusConflict }, "was no longer waiting for you"},
	} {
		t.Run(name, func(t *testing.T) {
			w := anOwnerConsentWorldFor(t)
			c.fail(w)
			pointer, _ := w.serve(t, w.anAsk(t))
			_, pv, _ := w.decode(t, pointer)
			code, body := w.execute(t, pointer, pv.AskDigest, false)
			if code != http.StatusOK || !strings.Contains(body, `"declined":true`) {
				t.Fatalf("the decline was not kept on the device: %d %s", code, body)
			}
			if !strings.Contains(body, `"declined_recorded":false`) || !strings.Contains(body, c.says) {
				t.Fatalf("the device says the organisation was told of a decline it did not take: %s", body)
			}
			if len(w.answers) != 0 {
				t.Fatal("a decline sent a consent")
			}
		})
	}
}

// A request that ended between being shown and being answered is served no more.
// The owner is told that, whichever they tapped, and nothing is sent.
func TestAnAnswerToARequestThatEndedSinceItWasShownSaysSo(t *testing.T) {
	for name, approved := range map[string]bool{"approved": true, "declined": false} {
		t.Run(name, func(t *testing.T) {
			w := anOwnerConsentWorldFor(t)
			ask := w.anAsk(t)
			pointer, _ := w.serve(t, ask)
			_, pv, _ := w.decode(t, pointer)
			w.mu.Lock()
			delete(w.served, ask["session_token"].(string))
			w.mu.Unlock()
			code, body := w.execute(t, pointer, pv.AskDigest, approved)
			if code != http.StatusGone || strings.TrimSpace(body) != askNotThereAtTheTap {
				t.Fatalf("the owner is told: %d %s", code, body)
			}
			if len(w.answers) != 0 || len(w.declines) != 0 {
				t.Fatalf("something was sent: %d answers, %d declines", len(w.answers), len(w.declines))
			}
		})
	}
}
