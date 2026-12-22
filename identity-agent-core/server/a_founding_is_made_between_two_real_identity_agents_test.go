package server

import (
	"encoding/json"
	"identity-agent-core/devicekind"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/endpoint"
	"identity-agent-core/keriengine"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// The fixtures every founding test runs on: a real machine and a real owner's
// device, each an Identity Agent with its own store and KERI engine, talking
// over HTTP through the routes a running core mounts. A stand-in that returns
// whatever it is asked for would pass every check below while proving
// nothing, because what is checked is signatures over real key logs.

// foundingMachine is a machine being founded and the address it is reached at.
type foundingMachine struct {
	*CoreServer
	srv *httptest.Server
}

// machineRoutes mounts the machine's founding routes, as the core does.
func machineRoutes(machine *CoreServer) http.Handler {
	r := chi.NewRouter()
	r.Post("/api/provisioning/expect", machine.handleProvisioningExpect)
	r.Get("/api/provisioning/pairing", machine.handleProvisioningPairing)
	r.Post("/api/pairing/begin", machine.handlePairingBegin)
	r.Post("/api/pairing/prepare", machine.handlePairingPrepare)
	r.Post("/api/pairing/replace", machine.handleReplaceAMachine)
	r.Post("/api/pairing/complete", machine.handlePairingComplete)
	r.Get("/api/pairing/exchanges/{id}", machine.handleFoundingStatus)
	r.Post("/api/pairing/cancel", machine.handleCancelFounding)
	r.Get("/api/identity/proof", machine.handleIdentityProof)
	return r
}

// aFoundingMachine is a freshly installed machine with a real KERI engine: no
// identity, nothing told to it, a sealed report for the keys it offers, and
// reached at an address it knows as its own.
func aFoundingMachine(t *testing.T) *foundingMachine {
	t.Helper()
	return servedAsAFoundingMachine(t, agentWithNoIdentity(t))
}

// servedAsAFoundingMachine makes machine, which holds no identity, a machine
// that waits to be owned and is founded by the exchange: started, so it holds
// a seed (its own, unless the test gave it one), wired as a running core
// wires it, and reached at an address it knows as its own.
func servedAsAFoundingMachine(t *testing.T, machine *CoreServer) *foundingMachine {
	t.Helper()
	resetLocalPairingOfferForTest()
	resetExpectedClaimForTest()
	resetPairingOfferForTest()
	t.Cleanup(func() {
		resetLocalPairingOfferForTest()
		resetExpectedClaimForTest()
		resetPairingOfferForTest()
	})
	aMachineThatCanAttest(t)
	machine.kind = devicekind.Machine
	if err := machine.aMachineMakesItsOwnSeedAtItsFirstStart(); err != nil {
		t.Fatal(err)
	}
	wireAFoundingMachine(t, machine)
	m := &foundingMachine{CoreServer: machine}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		machineRoutes(m.CoreServer).ServeHTTP(w, r)
	}))
	t.Cleanup(m.srv.Close)
	m.knowsItsAddress(t)
	return m
}

// wireAFoundingMachine gives a machine what a running core wires at start: a
// KERI engine whose signer it holds, and the witness service the identity it
// founds designates its witnesses through.
func wireAFoundingMachine(t *testing.T, machine *CoreServer) {
	t.Helper()
	eng := startedEngine(t)
	machine.KeriDriver = eng
	machine.engineSigns()
	if sq, ok := machine.DataStore.(*store.SQLiteStore); ok {
		machine.WitnessService = witness.NewService(witness.NewSQLiteStore(sq.DB()), sq, eng, "desktop")
	}
}

// knowsItsAddress makes the machine's own address one of its origins, as
// PUBLIC_URL or its listener does in a running core, so it proves it holds its
// key for the address it was dialled at.
func (m *foundingMachine) knowsItsAddress(t *testing.T) {
	t.Helper()
	u, err := url.Parse(m.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	m.EndpointService = endpoint.New(nil, port)
}

// restart stands in for the machine stopping and starting again: a new core
// on the same data directory, with nothing held in memory, that resumes what
// it kept.
func (m *foundingMachine) restart(t *testing.T) {
	t.Helper()
	resetExpectedClaimForTest()
	resetLocalPairingOfferForTest()
	ds, err := store.NewSQLiteStore(m.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ds.Close() })
	next := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: m.DataDir, DataStore: ds, EventHub: NewEventHub()}
	endsItsBackgroundWork(t, next)
	wireAFoundingMachine(t, next)
	next.EndpointService = m.EndpointService
	next.reloadKeyLogs()
	next.resumeFoundingExchange()
	m.CoreServer = next
}

// offeredFromItsScreen has the machine show a pairing code on its own screen,
// as a computer in front of somebody does, and returns the code.
func (m *foundingMachine) offeredFromItsScreen(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/pairing/offer-this-computer", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	m.handleOfferThisComputer(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("could not offer the computer: %d %s", rec.Code, rec.Body.String())
	}
	var offered struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&offered)
	return offered.Code
}

// adoptingOwner is an owner's device: an Identity Agent with an identity of
// its own derived from its seed, a KERI engine, and acceptance of what the
// stand-in machine's report proves.
func adoptingOwner(t *testing.T) *CoreServer {
	t.Helper()
	return adoptingOwnerFrom(t, nil)
}

// adoptingOwnerFrom is adoptingOwner whose root seed is the one phraseSeed
// gives: the seed of the owner's recovery words.
func adoptingOwnerFrom(t *testing.T, phraseSeed []byte) *CoreServer {
	t.Helper()
	s := agentWithIdentityDerivedFrom(t, phraseSeed)
	eng := keriengine.New()
	if err := eng.Start(); err != nil {
		t.Skipf("KERI engine unavailable: %v", err)
	}
	s.KeriDriver = eng
	s.engineSigns()
	// Minting an identity composes an OOBI from the public URL, so the
	// service has to exist even though nothing here is reachable.
	s.EndpointService = endpoint.New(nil, 0)
	if sq, ok := s.DataStore.(*store.SQLiteStore); ok {
		s.WitnessService = witness.NewService(witness.NewSQLiteStore(sq.DB()), sq, eng, "desktop")
		// As the core wires it: a read of a log this device keeps presents its
		// inception, so a witness answers what it holds of an owner identity.
		s.WitnessService.KeyLogOf = s.keyLogOf
	}
	acceptsThatBox(s)
	// An owner identity is founded only with a witness that receipts it, so
	// an owner's device has one, unless the test named its own. A pool an
	// earlier test left behind, whose witnesses have closed, is not one.
	if !aWitnessInThePoolAnswers() {
		aBootstrapWitness(t)
	}
	return s
}

// aWitnessInThePoolAnswers is whether the bootstrap pool is one a test set up:
// every witness it names is on this computer and answers. A pool a core started
// earlier left behind names the operators' public witnesses, which a test must
// never send anything to.
func aWitnessInThePoolAnswers() bool {
	if witness.BootstrapWitnesses == nil {
		return false
	}
	pool := witness.BootstrapWitnesses()
	if len(pool) == 0 {
		return false
	}
	client := &http.Client{Timeout: time.Second}
	for _, w := range pool {
		u, err := url.Parse(w.URL)
		if err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") {
			return false
		}
		resp, err := client.Get(strings.TrimRight(w.URL, "/") + "/health")
		if err != nil {
			return false
		}
		resp.Body.Close()
	}
	return true
}

// adopt asks the owner's device to found the machine at url, as a person
// does, and returns the answer and the attempt it describes. The machines in
// these tests name no witnesses, so the person accepts a machine that can
// never be confirmed; adoptWith asks without that.
func adopt(t *testing.T, owner *CoreServer, url, code, ownerAID string) (*httptest.ResponseRecorder, store.FoundingAttempt) {
	t.Helper()
	body := map[string]interface{}{"box_url": url, "adoption_code": code, "accept_never_confirmed": true}
	if ownerAID != "" {
		body["owner_aid"] = ownerAID
	}
	return adoptWith(t, owner, body)
}

// adoptWith asks the owner's device to found a machine with exactly body.
func adoptWith(t *testing.T, owner *CoreServer, body map[string]interface{}) (*httptest.ResponseRecorder, store.FoundingAttempt) {
	t.Helper()
	return ownerCall(t, owner, http.MethodPost, "/api/pairing/adopt", mustJSON(t, body), owner.handlePairingAdopt)
}

// ownerCall makes a request of the owner's device as the owner, and reads
// the attempt it answers with.
func ownerCall(t *testing.T, owner *CoreServer, method, path string, body []byte,
	h http.HandlerFunc) (*httptest.ResponseRecorder, store.FoundingAttempt) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	h(rec, req)
	var a store.FoundingAttempt
	_ = json.Unmarshal(rec.Body.Bytes(), &a)
	return rec, a
}

// resume asks the owner's device to resume an attempt.
func resume(t *testing.T, owner *CoreServer, id string) (*httptest.ResponseRecorder, store.FoundingAttempt) {
	t.Helper()
	r := chi.NewRouter()
	r.Post("/api/pairing/attempts/{id}/resume", owner.handleResumeFoundingAttempt)
	r.Post("/api/pairing/attempts/{id}/abandon", owner.handleAbandonFoundingAttempt)
	return ownerCall(t, owner, http.MethodPost, "/api/pairing/attempts/"+id+"/resume", nil, r.ServeHTTP)
}

// abandon asks the owner's device to give an attempt up.
func abandon(t *testing.T, owner *CoreServer, id string) (*httptest.ResponseRecorder, store.FoundingAttempt) {
	t.Helper()
	r := chi.NewRouter()
	r.Post("/api/pairing/attempts/{id}/abandon", owner.handleAbandonFoundingAttempt)
	return ownerCall(t, owner, http.MethodPost, "/api/pairing/attempts/"+id+"/abandon", nil, r.ServeHTTP)
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
