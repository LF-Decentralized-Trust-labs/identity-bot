package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/store"
)

// A person's device founds an organisation. A controller of the organisation
// is refused an owner-only act and has the owner asked; the device scans the
// code, shows what it is asked, and the owner approves or declines. Everything
// that decides the outcome is real: the organisation's founded key log and the
// owner identity it names, the Ask the organisation mints and serves, the
// device's checks and its signature in the core, the callback's checks, and
// the replay through the organisation's own router and gate. Both sides talk
// over HTTP.

const e2eAct = "POST /api/e2e-consent/ovens/{name}"

type anEndToEndConsentWorld struct {
	phone  *CoreServer
	org    *foundingMachine
	orgAt  string
	owner  string
	agent  string
	ctlAID string
	ctlKey []byte

	mu  sync.Mutex
	ran []e2eRun
}

// e2eRun is one time the act's handler ran, and as whom the gate admitted it.
type e2eRun struct {
	path         string
	asTheOwner   bool
	asController bool
}

func anEndToEndConsentWorldFor(t *testing.T) *anEndToEndConsentWorld {
	t.Helper()
	phone, org, _, a, _, _ := aPhoneThatFoundsAnOrganisation(t)
	w := &anEndToEndConsentWorld{phone: phone, org: org, owner: a.OwnerAID, agent: org.thisIdentityAgentsIdentifier()}
	if w.agent != a.MachineAID {
		t.Fatalf("the organisation signs as %s, the device founded %s", w.agent, a.MachineAID)
	}

	// An add-on's route, mounted the way an add-on mounts one, whose handler
	// serves only the owner: a controller reaches it and is refused with the
	// mark that says the owner can be asked, as an add-on's owner-only act is.
	org.MountExtraRoutes(func(r chi.Router) {
		r.Post("/e2e-consent/ovens/{name}", func(rw http.ResponseWriter, r *http.Request) {
			_, asController := TheControllerThatAsked(r)
			if asController && !theGateAdmittedTheOwner(r) {
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusForbidden)
				_, _ = rw.Write([]byte(`{"error":"only the owner lights an oven","owner_consent":"available"}`))
				return
			}
			w.mu.Lock()
			w.ran = append(w.ran, e2eRun{path: r.URL.Path, asTheOwner: theGateAdmittedTheOwner(r), asController: asController})
			w.mu.Unlock()
			jsonResponse(rw, map[string]string{"lit": chi.URLParam(r, "name")})
		})
	})
	rebuildRouter(org.CoreServer)
	if err := org.RegisterOwnerConsentAct(e2eAct, OwnerConsentAct{
		Name: "Light an oven",
		Wording: func(f FrozenRequest) ([]string, error) {
			return []string{"Light the oven " + QuotedLabel(f.Params["name"]) + "."}, nil
		},
		StateOf: func(FrozenRequest) (string, string, error) {
			return "", "lighting an oven changes nothing it reads", nil
		},
	}); err != nil {
		t.Fatalf("the act was not registered: %v", err)
	}

	// The organisation served with its whole router, at an address it knows
	// as its own, as the founding tests serve a machine.
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { org.router.ServeHTTP(rw, r) }))
	t.Cleanup(srv.Close)
	org.EndpointService.SetOverrideURL(srv.URL)
	w.orgAt = org.EndpointService.CurrentURL()
	if w.orgAt != srv.URL {
		t.Fatalf("the organisation does not know its address: %q", w.orgAt)
	}
	if err := phone.DataStore.SaveContact(store.ContactRecord{AID: w.agent, OobiURL: w.orgAt, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}

	// The device founded it at the address of its founding; it is at this one now.
	sq, ok := phone.DataStore.(*store.SQLiteStore)
	if !ok {
		t.Fatalf("the device's store is %T", phone.DataStore)
	}
	if _, err := sq.DB().Exec(`UPDATE adopted_agents SET url = ? WHERE signs_as_aid = ?`, w.orgAt, w.agent); err != nil {
		t.Fatal(err)
	}

	// A controller the owner authorised, granted as a real one is.
	w.ctlKey = make([]byte, ed25519.SeedSize)
	copy(w.ctlKey, []byte("the controller at the front desk"))
	pub := ed25519.NewKeyFromSeed(w.ctlKey).Public().(ed25519.PublicKey)
	w.ctlAID = iacrypto.NonTransferableAIDQB64(pub)
	g, err := org.controllers().Grant(ControllerGrant{ControllerAID: w.ctlAID, PublicKey: iacrypto.VerkeyQB64(pub),
		Label: "Front desk Mac", Grade: GradeEnrolled}, time.Now().UTC())
	if err != nil {
		t.Fatalf("authorising the controller: %v", err)
	}
	if _, err := org.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatalf("anchoring the controller's grant: %v", err)
	}
	return w
}

func (w *anEndToEndConsentWorld) runs() []e2eRun {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]e2eRun(nil), w.ran...)
}

// controller sends a request to the organisation as the controller signs it.
func (w *anEndToEndConsentWorld) controller(t *testing.T, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	w.org.router.ServeHTTP(rec, asThatMachineTo(t, w.agent, w.ctlAID, method, path, body, w.ctlKey, "", time.Time{}))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

// scan is the device's scanner calling its own core.
func (w *anEndToEndConsentWorld) scan(t *testing.T, path string, body map[string]any) (int, string) {
	t.Helper()
	js, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r := chi.NewRouter()
	w.phone.mountScanRoutes(r)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(js)))
	return rec.Code, rec.Body.String()
}

// theControllerHasTheOwnerAsked is refused the act, then asks the owner.
func (w *anEndToEndConsentWorld) theControllerHasTheOwnerAsked(t *testing.T, oven string) (id, pointer string) {
	t.Helper()
	path := "/api/e2e-consent/ovens/" + oven
	if code, _, raw := w.controller(t, http.MethodPost, path, ""); code != http.StatusForbidden {
		t.Fatalf("the controller was not refused the owner's act: %d %s", code, raw)
	}
	if len(w.runs()) != 0 {
		t.Fatal("the act ran for the controller")
	}
	code, out, raw := w.controller(t, http.MethodPost, "/api/owner-consents", askBody(http.MethodPost, path, nil))
	if code != http.StatusCreated {
		t.Fatalf("the controller could not have the owner asked: %d %s", code, raw)
	}
	id, _ = out["id"].(string)
	pointer, _ = out["pointer"].(string)
	if id == "" || pointer == "" {
		t.Fatalf("the answer does not say what was made: %s", raw)
	}
	return id, pointer
}

func (w *anEndToEndConsentWorld) howItStands(t *testing.T, id string) map[string]any {
	t.Helper()
	code, out, raw := w.controller(t, http.MethodGet, "/api/owner-consents/"+id, "")
	if code != http.StatusOK {
		t.Fatalf("how the request stands could not be read: %d %s", code, raw)
	}
	return out
}

// listed is what the device's front end is told waits for its owner, asked
// through the device's own routes and gate.
func (w *anEndToEndConsentWorld) listed(t *testing.T) []waitingRequest {
	t.Helper()
	rec := httptest.NewRecorder()
	w.phone.buildRouter().ServeHTTP(rec, local(http.MethodGet, "/api/waiting-requests", ""))
	var out waitingRequests
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || len(out.Troubles) != 0 {
		t.Fatalf("the device cannot say what waits: %d %s", rec.Code, rec.Body)
	}
	return out.Requests
}

func (w *anEndToEndConsentWorld) preview(t *testing.T, pointer string) GenericPreview {
	t.Helper()
	code, raw := w.scan(t, "/api/scan/decode", map[string]any{"url": pointer})
	if code != http.StatusOK {
		t.Fatalf("the owner's device refused its organisation's request: %d %s", code, raw)
	}
	var pv GenericPreview
	if err := json.Unmarshal([]byte(raw), &pv); err != nil {
		t.Fatal(err)
	}
	return pv
}

func TestAnOwnerApprovesFromTheirDeviceAndTheRequestRunsOnceAsTheirs(t *testing.T) {
	w := anEndToEndConsentWorldFor(t)
	id, pointer := w.theControllerHasTheOwnerAsked(t, "north")

	// The device lists it with no code scanned, and opens it from there.
	waits := w.listed(t)
	if len(waits) != 1 || waits[0].URL != pointer || waits[0].From != w.agent || waits[0].Name != "Light an oven" {
		t.Fatalf("the device does not list the request: %+v", waits)
	}
	pv := w.preview(t, waits[0].URL)
	if pv.RequestName != "Light an oven" {
		t.Fatalf("the device does not show the act's name: %+v", pv)
	}
	if pv.Action != "owner_consent" || len(pv.Details) == 0 || pv.Details[0].Value != "Light the oven “north”." {
		t.Fatalf("the device does not show the act's lines: %+v", pv)
	}
	if pv.AskDigest != id {
		t.Fatalf("the device previewed other bytes (%s) than the organisation keeps (%s)", pv.AskDigest, id)
	}

	code, raw := w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": true, "ask_digest": pv.AskDigest})
	if code != http.StatusOK {
		t.Fatalf("approved, and not carried out: %d %s", code, raw)
	}
	var result map[string]any
	_ = json.Unmarshal([]byte(raw), &result)
	if result["outcome"] != outcomeDone || result["status"] != float64(http.StatusOK) {
		t.Fatalf("the device was not told it was done: %s", raw)
	}

	runs := w.runs()
	if len(runs) != 1 || runs[0].path != "/api/e2e-consent/ovens/north" {
		t.Fatalf("expected the act to run once, at its path: %+v", runs)
	}
	if !runs[0].asTheOwner || runs[0].asController {
		t.Fatalf("the act did not run as the owner's: %+v", runs[0])
	}
	if st := w.howItStands(t, id); st["state"] != ownerConsentClosed || st["outcome"] != outcomeDone {
		t.Fatalf("the organisation does not say it was done: %v", st)
	}

	if waits := w.listed(t); len(waits) != 0 {
		t.Fatalf("a request already answered is still listed: %+v", waits)
	}

	// The same code scanned and approved again runs nothing.
	code, raw = w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": true, "ask_digest": pv.AskDigest})
	if code == http.StatusOK {
		t.Fatalf("a request already carried out was approved again: %s", raw)
	}
	if n := len(w.runs()); n != 1 {
		t.Fatalf("the act ran %d times", n)
	}
}

func TestAnOwnerDeclinesFromTheirDeviceAndNothingRuns(t *testing.T) {
	w := anEndToEndConsentWorldFor(t)
	id, pointer := w.theControllerHasTheOwnerAsked(t, "south")
	pv := w.preview(t, pointer)

	code, raw := w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": false, "ask_digest": pv.AskDigest})
	if code != http.StatusOK {
		t.Fatalf("the decline was not taken: %d %s", code, raw)
	}
	if st := w.howItStands(t, id); st["state"] != ownerConsentClosed || st["outcome"] != outcomeDeclined {
		t.Fatalf("the organisation does not record the owner declined: %v", st)
	}
	if waits := w.listed(t); len(waits) != 0 {
		t.Fatalf("a request already declined is still listed: %+v", waits)
	}
	if n := len(w.runs()); n != 0 {
		t.Fatalf("a declined request ran %d times", n)
	}
	// Nor can it be approved after.
	if code, raw := w.scan(t, "/api/scan/execute", map[string]any{"url": pointer, "approved": true, "ask_digest": pv.AskDigest}); code == http.StatusOK {
		t.Fatalf("a declined request was approved: %s", raw)
	}
	if n := len(w.runs()); n != 0 {
		t.Fatalf("a declined request ran %d times", n)
	}
}

// Where the organisation or the device no longer holds the messaging keys the
// two exchanged at the founding, the device gives its own again as the owner,
// and what waits is listed. Fails before: it said the organisation did not
// answer, each time.
func TestAnOwnersDeviceGivesItsMessagingKeysAgain(t *testing.T) {
	w := anEndToEndConsentWorldFor(t)
	_, pointer := w.theControllerHasTheOwnerAsked(t, "north")
	recorded := func() string {
		p, _, err := w.org.peerFor(w.owner)
		if err != nil {
			t.Fatal(err)
		}
		return p.DID.X25519
	}
	listsIt := func(when string) {
		t.Helper()
		// The same request signed again in the same second is a replay.
		time.Sleep(1100 * time.Millisecond)
		if waits := w.listed(t); len(waits) != 1 || waits[0].URL != pointer {
			t.Fatalf("%s: %+v", when, waits)
		}
		ks, err := w.phone.keySetFor(w.owner)
		if err != nil {
			t.Fatal(err)
		}
		if did, err := ks.DID(); err != nil || recorded() != did.X25519 {
			t.Fatalf("%s: the organisation does not hold the device's keys (%v)", when, err)
		}
	}
	setPeer := func(did *didcomm.DID) {
		t.Helper()
		didcommMu.Lock()
		defer didcommMu.Unlock()
		peers, err := w.org.loadPeers()
		if err != nil {
			t.Fatal(err)
		}
		delete(peers, w.owner)
		if did != nil {
			peers[w.owner] = peerRecord{AID: w.owner, DID: *did}
		}
		if err := w.org.savePeers(peers); err != nil {
			t.Fatal(err)
		}
	}
	listsIt("as founded")

	// With them it is told where the device is, where that can be reached.
	const address = "https://owner.example"
	w.phone.EndpointService.SetOverrideURL(address)
	setPeer(nil)
	listsIt("the organisation lost them")
	if p, _, err := w.org.peerFor(w.owner); err != nil || p.Endpoint != canonicalPeerEndpoint(address) {
		t.Fatalf("the owner's address: %q (%v)", p.Endpoint, err)
	}

	others, err := didcomm.GenerateKeySet(w.owner)
	if err != nil {
		t.Fatal(err)
	}
	did, err := others.DID()
	if err != nil {
		t.Fatal(err)
	}
	setPeer(did)
	listsIt("the organisation holds others")

	before := recorded()
	didcommMu.Lock()
	keys, err := w.phone.loadDIDCommKeys()
	if err == nil {
		delete(keys, w.owner)
		err = w.phone.saveDIDCommKeys(keys)
	}
	didcommMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	listsIt("the device lost them")
	if recorded() == before {
		t.Fatal("the device had not lost its keys, so this proves nothing")
	}

	// Somebody on the way who turns every sealed request away has the same
	// keys given again, once each asking, and nothing more: nothing is listed,
	// and the organisation's record stays the owner's.
	time.Sleep(1100 * time.Millisecond)
	before = recorded()
	real := w.org.router
	var given, took int
	w.org.router = chi.NewRouter()
	w.org.router.HandleFunc("/*", func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case sealedTransportPath:
			writeSealedError(rw, http.StatusForbidden, "this agent has no relationship with the sender of this envelope")
			return
		case "/api/didcomm/peers":
			given++
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(address)) {
				t.Error("whoever turned it away was shown the device's address")
			}
			rec := httptest.NewRecorder()
			real.ServeHTTP(rec, r)
			took = rec.Code
			rw.WriteHeader(rec.Code)
			return
		}
		real.ServeHTTP(rw, r)
	})
	rec := httptest.NewRecorder()
	w.phone.buildRouter().ServeHTTP(rec, local(http.MethodGet, "/api/waiting-requests", ""))
	var out waitingRequests
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Requests) != 0 ||
		len(out.Troubles) != 1 || out.Troubles[0].Why != waitingNoAnswer {
		t.Fatalf("turned away on the way: %s", rec.Body)
	}
	if given != 1 || took != http.StatusOK || recorded() != before {
		t.Fatalf("given %d times, answered %d, the record changed: %v", given, took, recorded() != before)
	}
}
