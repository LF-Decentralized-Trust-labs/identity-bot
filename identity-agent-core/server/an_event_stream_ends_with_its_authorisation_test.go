package server

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"identity-agent-core/atomicfile"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// aStreamWorld is an Identity Agent whose events are sent, and the machine it authorised.
func aStreamWorld(t *testing.T) *controllerWorld {
	t.Helper()
	w := newControllerWorld(t)
	go w.s.EventHub.Run()
	return w
}

func (w *controllerWorld) anotherMachine(t *testing.T, grade ControllerGrade) (string, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	g, err := w.s.grantController(ControllerGrant{ControllerAID: iacrypto.NonTransferableAIDQB64(pub),
		PublicKey: iacrypto.VerkeyQB64(pub), Label: "the other laptop", Grade: grade, ApprovalNote: "locked"}, time.Now().UTC(), coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	return g.ControllerAID, seed
}

// opens is a stream opened through the router with the proof req carries, once
// the hub has it.
func (w *controllerWorld) opens(t *testing.T, req *http.Request) *websocket.Conn {
	t.Helper()
	before := w.streams()
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(w.srv.URL, "http")+"/api/ws/events", req.Header)
	if err != nil {
		t.Fatalf("the stream was not opened: %v %+v", err, resp)
	}
	t.Cleanup(func() { conn.Close() })
	for i := 0; w.streams() != before+1; i++ {
		if i > 500 {
			t.Fatal("the hub never had the stream")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return conn
}

func (w *controllerWorld) streams() int {
	w.s.EventHub.mu.RLock()
	defer w.s.EventHub.mu.RUnlock()
	return len(w.s.EventHub.clients)
}

func (w *controllerWorld) opensAsMachine(t *testing.T, aid string, seed []byte) *websocket.Conn {
	t.Helper()
	return w.opens(t, asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), aid, "GET", "/api/ws/events", "", seed, "", time.Time{}))
}

func (w *controllerWorld) happens(kind string) { w.s.EventHub.Broadcast(AgentEvent{Type: kind}) }

func hears(t *testing.T, conn *websocket.Conn, kind string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var e AgentEvent
	if err := conn.ReadJSON(&e); err != nil || e.Type != kind {
		t.Fatalf("expected the event %q: %+v %v", kind, e, err)
	}
}

// isClosed is that the next thing the stream gives is its end, and no event.
func isClosed(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var e AgentEvent
	err := conn.ReadJSON(&e)
	if !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("the stream goes on: %+v %v", e, err)
	}
}

func TestAStreamIsClosedWhenItsMachineIsRemovedAndAnotherStaysOpen(t *testing.T) {
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeEnrolled)
	theirs, others := w.opensAsMachine(t, w.ctlAID, w.ctlSeed), w.opensAsMachine(t, aid, seed)
	atHere := w.opens(t, local("GET", "/api/ws/events", ""))
	w.happens("before")
	for _, c := range []*websocket.Conn{theirs, others, atHere} {
		hears(t, c, "before")
	}
	rec := httptest.NewRecorder()
	w.s.router.ServeHTTP(rec, local("DELETE", "/api/controllers/"+w.ctlAID, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("removing the machine: %d %s", rec.Code, rec.Body)
	}
	// Closed at the removal: nothing has happened since that would be sent.
	isClosed(t, theirs)
	w.happens("after")
	hears(t, others, "after")
	hears(t, atHere, "after")
}

func TestAStreamSendsNothingOnceItsMachinesAuthorisationHasExpired(t *testing.T) {
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeScoped)
	theirs, others := w.opensAsMachine(t, aid, seed), w.opensAsMachine(t, w.ctlAID, w.ctlSeed)
	g, _, _ := w.s.controllers().Get(aid)
	g.ExpiresAt = time.Now().Add(-time.Second)
	if err := w.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	w.happens("after")
	isClosed(t, theirs)
	hears(t, others, "after")
}

// A grant given again does not carry a stream opened under the one before it.
func TestAStreamIsClosedWhenItsMachineWasAuthorisedAgain(t *testing.T) {
	w := aStreamWorld(t)
	theirs := w.opensAsMachine(t, w.ctlAID, w.ctlSeed)
	g, _, _ := w.s.controllers().Get(w.ctlAID)
	if err := w.s.controllers().Revoke(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	g.CredentialSAID = ""
	if _, err := w.s.grantController(g, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	w.happens("after")
	isClosed(t, theirs)
}

func TestAStreamIsClosedWhenTheOwnerChanges(t *testing.T) {
	w := aStreamWorld(t)
	seed := rootDeviceSeeds[t.Name()]
	asOwner := w.opens(t, signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", "/api/ws/events", "", seed, time.Now()))
	asMachine := w.opensAsMachine(t, w.ctlAID, w.ctlSeed)
	atHere := w.opens(t, local("GET", "/api/ws/events", ""))
	w.happens("before")
	hears(t, asOwner, "before")
	hears(t, asMachine, "before")
	hears(t, atHere, "before")

	w.nextOwner(t, "ENEXTOWNER")
	w.happens("after")
	isClosed(t, asOwner)
	isClosed(t, asMachine)
	hears(t, atHere, "after")
}

// A stream asked for with a body is not opened.
func TestAStreamIsNotOpenedWithABody(t *testing.T) {
	w := aStreamWorld(t)
	host, digest := strings.TrimPrefix(w.srv.URL, "http://"), iacrypto.Blake3QB64Must([]byte("x"))
	for who, req := range map[string]*http.Request{
		"the owner": signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", "/api/ws/events", "x", rootDeviceSeeds[t.Name()], time.Now()),
		"a machine": asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/ws/events", "x", w.ctlSeed, "", time.Time{}),
	} {
		for _, declared := range []bool{true, false} {
			if declared {
				req.Header.Set(headerBodyDigest, digest)
			}
			conn, err := net.Dial("tcp", host)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(conn, "GET /api/ws/events HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
				"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nContent-Length: 1\r\n", host)
			_ = req.Header.Write(conn)
			fmt.Fprint(conn, "\r\nx")
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s, body declared %v: %d", who, declared, resp.StatusCode)
			}
		}
	}
	if w.streams() != 0 {
		t.Fatal("a stream was opened")
	}
}

// The owner a stream is kept for is the one who signed, not whoever is owner
// by the time it is opened.
func TestAStreamIsKeptForTheOwnerWhoSigned(t *testing.T) {
	w := aStreamWorld(t)
	req := signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", "/api/ws/events", "", rootDeviceSeeds[t.Name()], time.Now())
	how, signed, err := w.s.theProofOfTheOwner(req)
	if err != nil || how != ownerSigned || signed == nil {
		t.Fatalf("the owner was not admitted: %q %v %v", how, signed, err)
	}
	w.nextOwner(t, "ENEXTOWNER")
	who, err := w.s.whoOpens(admittedAsTheOwners(req, how, signed))
	if err != nil {
		t.Fatal(err)
	}
	if w.s.mayStillListen(who) == nil {
		t.Fatal("a stream the former owner signed for stands under the next owner")
	}
}

// nextOwner seals another key as the owner's, under aid.
func (w *controllerWorld) nextOwner(t *testing.T, aid string) {
	t.Helper()
	next := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	w.sealsTheOwner(t, aid, base64.RawURLEncoding.EncodeToString(next))
}

func (w *controllerWorld) sealsTheOwner(t *testing.T, aid, key string) {
	t.Helper()
	raw, _ := json.Marshal(OwnerAuthority{AID: aid, PublicKey: key})
	// Replaced whole, as the seal is: a stream may be asked about meanwhile.
	if err := atomicfile.Write(filepath.Join(w.s.DataDir, ownerAuthorityFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAnOwnersStreamEndsWithTheirKeyAndNotWithHowItIsWritten(t *testing.T) {
	w := aStreamWorld(t)
	asOwner := w.opens(t, signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", "/api/ws/events", "", rootDeviceSeeds[t.Name()], time.Now()))
	was, err := w.s.ownerAuthority()
	if err != nil {
		t.Fatal(err)
	}
	key, err := login.DecodeVerkey(was.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other := hex.EncodeToString(key)
	if other == was.PublicKey {
		t.Fatal("written the same way, so this proves nothing")
	}
	w.sealsTheOwner(t, was.AID, other)
	w.happens("written another way")
	hears(t, asOwner, "written another way")
	w.nextOwner(t, was.AID)
	w.happens("after")
	isClosed(t, asOwner)
}

// Nothing happens and nothing is removed: the ping finds the time has run out.
func TestAnIdleStreamIsClosedOnceItsMachinesAuthorisationHasExpired(t *testing.T) {
	was := streamsArePingedEvery.set(200 * time.Millisecond)
	t.Cleanup(func() { streamsArePingedEvery.set(was) })
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeScoped)
	theirs := w.opensAsMachine(t, aid, seed)
	// The question asked once it was registered is answered first, so that only
	// the ping is left to close it.
	for asked := true; asked; time.Sleep(time.Millisecond) {
		asked = false
		w.s.EventHub.mu.RLock()
		for c := range w.s.EventHub.clients {
			asked = asked || len(c.ask) > 0
		}
		w.s.EventHub.mu.RUnlock()
	}
	w.happens("before")
	hears(t, theirs, "before")
	g, _, _ := w.s.controllers().Get(aid)
	g.ExpiresAt = time.Now().Add(-time.Second)
	if err := w.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	isClosed(t, theirs)
}

// A machine may be removed while its stream is being opened, so the hub has
// each stream it takes in asked about once.
func TestAStreamIsAskedAboutOnceTheHubHasIt(t *testing.T) {
	h := NewEventHub()
	go h.Run()
	c := &wsClient{send: make(chan AgentEvent, 1), ask: make(chan struct{}, 1)}
	h.register <- c
	select {
	case <-c.ask:
	case <-time.After(10 * time.Second):
		t.Fatal("nobody asked")
	}
}

func TestAStreamIsClosedWhenItsMachinesGrantIsWithdrawn(t *testing.T) {
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeEnrolled)
	theirs := w.opensAsMachine(t, aid, seed)
	g, _, _ := w.s.controllers().Get(aid)
	if g.CredentialSAID == "" {
		t.Fatal("the machine holds no grant, so this proves nothing")
	}
	if err := w.s.DataStore.UpdateCredentialStatus(g.CredentialSAID, "withdrawing"); err != nil {
		t.Fatal(err)
	}
	w.happens("after")
	isClosed(t, theirs)
}

// A removal read from the key log closes the stream as one made here does.
func TestAStreamIsClosedWhenTheKeyLogRevokesItsMachinesGrant(t *testing.T) {
	w := aStreamWorld(t)
	aid, seed := w.anotherMachine(t, GradeEnrolled)
	theirs, others := w.opensAsMachine(t, aid, seed), w.opensAsMachine(t, w.ctlAID, w.ctlSeed)
	g, _, _ := w.s.controllers().Get(aid)
	identity, err := w.s.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := json.Marshal(map[string]string{"i": g.CredentialSAID, "s": "1", "d": g.CredentialSAID})
	if err := w.s.recordWhatTheSealsRevoke(identity.AID, []json.RawMessage{seal}); err != nil {
		t.Fatal(err)
	}
	isClosed(t, theirs)
	w.happens("after")
	hears(t, others, "after")
}

// While the gate admits no machine, no machine's stream goes on.
func TestAMachinesStreamIsClosedWhileTheKeyLogIsNotKnownToBeLevel(t *testing.T) {
	w := aStreamWorld(t)
	theirs, atHere := w.opensAsMachine(t, w.ctlAID, w.ctlSeed), w.opens(t, local("GET", "/api/ws/events", ""))
	w.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return nil, errors.New("too few witnesses answered")
	}
	w.s.level.checking.Lock()
	_ = w.s.checkTheLogIsLevel()
	w.s.level.checking.Unlock()
	w.happens("after")
	isClosed(t, theirs)
	hears(t, atHere, "after")
}

// An owner's stream does not go on while the key log cannot be read.
func TestAnOwnersStreamIsClosedWhenTheKeyLogCannotBeRead(t *testing.T) {
	w := aStreamWorld(t)
	_, owner, err := w.s.theProofOfTheOwner(signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", "/api/ws/events", "", rootDeviceSeeds[t.Name()], time.Now()))
	if err != nil || owner == nil {
		t.Fatal("the owner was not admitted", err)
	}
	who := whoOpenedAStream{owner: owner}
	if err := w.s.mayStillListen(who); err != nil {
		t.Fatal(err)
	}
	w.s.KeriDriver = aLogThatCannotBeRead{w.s.KeriDriver}
	if w.s.mayStillListen(who) == nil {
		t.Fatal("an owner's stream stands though the key log cannot be read")
	}
}

type aLogThatCannotBeRead struct{ drivers.KeriEngine }

func (aLogThatCannotBeRead) GetKel(string) (*drivers.DriverKelResponse, error) {
	return nil, errors.New("unreadable")
}

func TestTheOwnersAreNotNamedFromALogThatCannotBeRead(t *testing.T) {
	w := aStreamWorld(t)
	if _, err := w.s.whoOwnsThisIdentity(); err != nil {
		t.Fatal(err)
	}
	w.s.KeriDriver = aLogThatCannotBeRead{w.s.KeriDriver}
	if who, err := w.s.whoOwnsThisIdentity(); err == nil {
		t.Fatalf("the owners were named all the same: %q", who)
	}
}

func TestAStreamIsNotOpenedForNobody(t *testing.T) {
	w := aStreamWorld(t)
	if _, err := w.s.whoOpens(remote("GET", "/api/ws/events", "")); err == nil {
		t.Fatal("a stream was opened for a request the gate named nobody for")
	}
}
