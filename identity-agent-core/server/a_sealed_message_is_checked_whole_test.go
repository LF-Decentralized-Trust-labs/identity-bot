package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/didcomm"
)

// carryInTest runs what a sealed request carries as one from senderAID, as
// handleSealedTransport does once the envelope is opened and checked.
func carryInTest(s *CoreServer, outer *http.Request, inner sealedRequest, senderAID string) (*httptest.ResponseRecorder, error) {
	req, err := carriedRequest(inner, senderAID)
	if err != nil {
		return nil, err
	}
	return s.replaySealed(outer, req), nil
}

// inAMinute is an expiry an honest message could have.
func inAMinute() string { return time.Now().Add(time.Minute).UTC().Format(time.RFC3339) }

// doors is one receiver with one registered sender, and what its router saw.
type doors struct {
	*messaging
	ks  *didcomm.KeySet
	did *didcomm.DID
	ran []*http.Request
}

func newDoors(t *testing.T) *doors {
	t.Helper()
	d := &doors{messaging: newMessaging(t)}
	var err error
	if d.ks, err = d.sender.keySetFor(d.senderAID); err != nil {
		t.Fatal(err)
	}
	rk, err := d.receiver.keySetFor(d.receiverAID)
	if err != nil {
		t.Fatal(err)
	}
	if d.did, err = rk.DID(); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.HandleFunc("/*", func(_ http.ResponseWriter, req *http.Request) { d.ran = append(d.ran, req) })
	d.receiver.router = r
	return d
}

// envelope seals a message that is right in every way but what change changes.
func (d *doors) envelope(t *testing.T, typ string, body []byte, change func(*didcomm.JWM)) []byte {
	t.Helper()
	now := time.Now().UTC()
	jwm := &didcomm.JWM{ID: newMessageID(), Type: typ, From: "did:keri:" + d.senderAID,
		To: []string{"did:keri:" + d.receiverAID}, CreatedTime: now.Format(time.RFC3339),
		ExpiresTime: now.Add(2 * time.Minute).Format(time.RFC3339), Body: body}
	if change != nil {
		change(jwm)
	}
	env, err := didcomm.PackAuthcrypt(d.ks, d.did, jwm)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func givenTo(door http.HandlerFunc, raw []byte) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	door(rec, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw)))
	return rec
}

func aRequestFor(method, path string) []byte {
	raw, _ := json.Marshal(sealedRequest{Method: method, Path: path, BodyB64: base64.StdEncoding.EncodeToString([]byte(`{}`))})
	return raw
}

func (d *doors) keptNothing(t *testing.T) {
	t.Helper()
	if n := len(d.ran); n != 0 {
		t.Errorf("a refused envelope ran %d requests", n)
	}
	if n := len(d.receiver.seen.m); n != 0 {
		t.Errorf("a refused envelope is remembered as taken (%d)", n)
	}
	if kept, err := d.receiver.DataStore.GetNotifications("", 0); err != nil || len(kept) != 0 {
		t.Errorf("a refused envelope left %d messages (%v)", len(kept), err)
	}
}

// Both doors hold an opened envelope to the same things, and one that fails any
// of them is answered, and nothing of it is kept or run.
func TestBothDoorsRefuseTheSameEnvelopes(t *testing.T) {
	d := newDoors(t)
	for name, c := range map[string]struct {
		change func(*didcomm.JWM)
		status int
	}{
		"no id":                 {func(j *didcomm.JWM) { j.ID = "" }, 400},
		"an id too long":        {func(j *didcomm.JWM) { j.ID = strings.Repeat("a", maxMessageID+1) }, 400},
		"an id with a new line": {func(j *didcomm.JWM) { j.ID = "a\nb" }, 400},
		"no recipient":          {func(j *didcomm.JWM) { j.To = nil }, 403},
		"another recipient":     {func(j *didcomm.JWM) { j.To = []string{"did:keri:ESOMEBODY"} }, 403},
		"another sender":        {func(j *didcomm.JWM) { j.From = "did:keri:ESOMEBODY" }, 403},
		"no expiry":             {func(j *didcomm.JWM) { j.ExpiresTime = "" }, 403},
		"expired":               {func(j *didcomm.JWM) { j.ExpiresTime = "2020-01-01T00:00:00Z" }, 403},
		"valid for a long time": {func(j *didcomm.JWM) { j.ExpiresTime = "2099-01-01T00:00:00Z" }, 403},
	} {
		t.Run(name, func(t *testing.T) {
			if rec := givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, aRequestFor("GET", "/api/x"), c.change)); rec.Code != c.status {
				t.Errorf("the sealed transport answered %d %s, want %d", rec.Code, rec.Body, c.status)
			}
			if rec := givenTo(d.receiver.handleDIDCommInbound, d.envelope(t, didcomm.TypeNotification, []byte(`{}`), c.change)); rec.Code != c.status {
				t.Errorf("the inbox answered %d %s, want %d", rec.Code, rec.Body, c.status)
			}
			d.keptNothing(t)
		})
	}
}

// An envelope is taken at its own door only, and the wrong one does not use it
// up: whoever carries it cannot have it refused where it belongs.
func TestAnEnvelopeLeftAtTheWrongDoorIsStillTakenAtItsOwn(t *testing.T) {
	d := newDoors(t)
	request := d.envelope(t, sealedRequestType, aRequestFor("POST", "/api/x"), nil)
	message := d.envelope(t, didcomm.TypeNotification, []byte(`{"title":"hello"}`), nil)
	for _, typ := range []string{didcomm.TypeSealedResponse, didcomm.TypeBodyEnrolment} {
		if rec := givenTo(d.receiver.handleDIDCommInbound, d.envelope(t, typ, []byte(`{}`), nil)); rec.Code != 400 {
			t.Errorf("the inbox answered a %s with %d", typ, rec.Code)
		}
	}
	if rec := givenTo(d.receiver.handleDIDCommInbound, request); rec.Code != 400 {
		t.Errorf("the inbox answered a sealed request with %d", rec.Code)
	}
	if rec := givenTo(d.receiver.handleSealedTransport, message); rec.Code != 400 {
		t.Errorf("the sealed transport answered a message with %d", rec.Code)
	}
	d.keptNothing(t)

	if rec := givenTo(d.receiver.handleSealedTransport, request); rec.Code != 200 || len(d.ran) != 1 {
		t.Errorf("at its own door the request was answered %d and ran %d times", rec.Code, len(d.ran))
	}
	if rec := givenTo(d.receiver.handleSealedTransport, request); rec.Code != 409 || len(d.ran) != 1 {
		t.Errorf("sent again it was answered %d and had run %d times", rec.Code, len(d.ran))
	}
	if rec := givenTo(d.receiver.handleDIDCommInbound, message); rec.Code != 202 {
		t.Errorf("at its own door the message was answered %d", rec.Code)
	}
	if rec := givenTo(d.receiver.handleDIDCommInbound, message); rec.Code != 409 {
		t.Errorf("sent again the message was answered %d", rec.Code)
	}
}

// A request that cannot be run is refused before its envelope is remembered,
// and what a path or method says never becomes a header.
func TestARequestThatCannotBeRunIsRefusedAndNotRemembered(t *testing.T) {
	d := newDoors(t)
	for name, body := range map[string][]byte{
		"no path":                     aRequestFor("GET", ""),
		"no leading slash":            aRequestFor("GET", "api/x"),
		"headers in the path":         aRequestFor("GET", "/api/x HTTP/1.0\r\nAuthorization: Bearer x\r\nX-Rest:"),
		"headers in the method":       aRequestFor("GET /api/x HTTP/1.0\r\nCookie: a=b\r\n", "/api/x"),
		"a bad escape":                aRequestFor("GET", "/%zz"),
		"a control character":         aRequestFor("GET", "/api/\x01"),
		"itself":                      aRequestFor("POST", sealedTransportPath),
		"itself, with a query":        aRequestFor("POST", sealedTransportPath+"?a=b"),
		"itself, escaped":             aRequestFor("POST", "/api/seale%64"),
		"a path beyond a header's":    aRequestFor("GET", "/"+strings.Repeat("a", http.DefaultMaxHeaderBytes)),
		"a body that is not base64":   []byte(`{"method":"GET","path":"/api/x","body_b64":"***"}`),
		"a control character queried": []byte(`{"method":"GET","path":"/api/x","query":"a=\r\n"}`),
		"a new line in a header":      []byte(`{"method":"GET","path":"/api/x","header":{"X-A":"a\r\nb"}}`),
		"a header with no name":       []byte(`{"method":"GET","path":"/api/x","header":{"":"a"}}`),
		"a header of two words":       []byte(`{"method":"GET","path":"/api/x","header":{"X A":"a"}}`),
		"not a request":               []byte(`[]`),
	} {
		rec := givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, body, nil))
		if rec.Code != 400 || rec.Body.Len() > 1024 {
			t.Errorf("%s: answered %d with %d bytes, want a short 400", name, rec.Code, rec.Body.Len())
		}
	}
	d.keptNothing(t)
}

// The path arrives as it was sent, escapes and all, so a signature over the
// target holds and an escaped slash does not reach another route.
func TestASealedPathArrivesAsItWasSent(t *testing.T) {
	d := newDoors(t)
	for _, target := range []string{"/api/a%2Cb/c", "/api/a%3Bb", "/api/a%2Fb/c", "/api/a%20b", "/api/caf%C3%A9",
		"/api/a,b;c", "//api/x", "/api/x?q=a%2Fb&r=%2C"} {
		d.ran = nil
		path, query, _ := strings.Cut(target, "?")
		inner, _ := json.Marshal(sealedRequest{Method: "GET", Path: path, Query: query})
		if rec := givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, inner, nil)); rec.Code != 200 || len(d.ran) != 1 {
			t.Errorf("%s: answered %d, ran %d times", target, rec.Code, len(d.ran))
			continue
		}
		direct := httptest.NewRequest("GET", target, nil)
		got := d.ran[0]
		if got.URL.RequestURI() != target || got.RequestURI != target || got.URL.Host != "" || chiRoutesOn(got) != chiRoutesOn(direct) {
			t.Errorf("%s arrived as %s, routed on %s", target, got.URL.RequestURI(), chiRoutesOn(got))
		}
	}
}

// What is remembered of a message is one size, whatever its sender put in it.
func TestLargeMessageIDsLeaveMemoryFlat(t *testing.T) {
	d := newDoors(t)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	for i := range 40 {
		id := fmt.Sprint(i) + strings.Repeat("a", 4<<20)
		givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, aRequestFor("GET", "/api/x"),
			func(j *didcomm.JWM) { j.ID = id }))
	}
	grew := heap() - before
	t.Logf("40 requests with 4 MiB ids: %+d KiB", grew>>10)
	if grew > 4<<20 {
		t.Errorf("40 requests with large ids left %d MiB behind", grew>>20)
	}
	runtime.KeepAlive(d)
}

// One sender's messages never use up another's place or id.
func TestOneSenderCannotFillTheReplayCache(t *testing.T) {
	var c seenMessages
	until := time.Now().Add(time.Hour)
	c.m = map[seenKey]seenEntry{}
	for i := range maxSeenFromOne - 1 {
		c.m[seenKey{byte(i), byte(i >> 8), byte(i >> 16)}] = seenEntry{from: "EBUSY", until: until}
	}
	if no := c.take("EBUSY", "last", until); no != nil {
		t.Fatalf("a sender within its share was refused: %+v", no)
	}
	if no := c.take("EBUSY", "one more", until); no == nil || no.status != http.StatusTooManyRequests {
		t.Errorf("a sender beyond its share got %+v", no)
	}
	if no := c.take("EBUSY", "last", until); no == nil || no.status != http.StatusConflict {
		t.Errorf("a repeat from it got %+v", no)
	}
	if no := c.take("EOTHER", "last", until); no != nil {
		t.Errorf("another sender's message with the same id was refused: %+v", no)
	}
	if no := c.take("EOTHER", "last", until); no == nil {
		t.Error("another sender's repeat was taken")
	}
}

// A sealed request says what it asks for. Who asks is the envelope's to say,
// and how a request travelled is a proxy's.
func TestASealedRequestDoesNotSayWhoAsksOrHowItCame(t *testing.T) {
	d := newDoors(t)
	header := map[string]string{"X-Asked": "yes", "Content-Type": "application/json"}
	for _, k := range []string{"Authorization", "cookie", "Host", LocalOwnerSecretHeader, headerSealedFrom, "Connection",
		"Transfer-Encoding", "Proxy-Authorization", "Forwarded", "X-Forwarded-For", "x-forwarded-host", "X-Forwarded-Proto",
		"X-Forwarded-Prefix", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "X-IA-Via-Ingress"} {
		header[k] = "evil.example"
	}
	inner, _ := json.Marshal(sealedRequest{Method: "GET", Path: "/api/x", Header: header})
	if rec := givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, inner, nil)); rec.Code != 200 || len(d.ran) != 1 {
		t.Fatalf("answered %d %s, ran %d times", rec.Code, rec.Body, len(d.ran))
	}
	want := http.Header{"X-Asked": {"yes"}, "Content-Type": {"application/json"}, http.CanonicalHeaderKey(headerSealedFrom): {d.senderAID}}
	if got := d.ran[0]; !reflect.DeepEqual(got.Header, want) || got.Host != "sealed.invalid" {
		t.Errorf("it arrived with %v at %s, want %v", got.Header, got.Host, want)
	}
}

// A request to connect is taken once, also from somebody unknown.
func TestARequestToConnectIsTakenOnce(t *testing.T) {
	d := newDoors(t)
	s := d.receiver
	s.KeriDriver = acceptingKELDriver(t)
	d.isUnknown(t)
	ask := d.asksToConnect(t, nil)
	if rec := givenTo(s.handleDIDCommInbound, ask); rec.Code != http.StatusAccepted {
		t.Fatalf("a request to connect was answered %d %s", rec.Code, rec.Body)
	}
	if err := s.DataStore.DeleteContact(d.senderAID); err != nil {
		t.Fatal(err)
	}
	if rec := givenTo(s.handleDIDCommInbound, ask); rec.Code != http.StatusConflict {
		t.Errorf("a copy of it was answered %d", rec.Code)
	}
	if c, _ := s.DataStore.GetContact(d.senderAID); c != nil {
		t.Errorf("a copy of it left a contact that is %s", c.Status)
	}
}

// isUnknown leaves the receiver with nothing about the sender.
func (d *doors) isUnknown(t *testing.T) {
	t.Helper()
	if err := d.receiver.DataStore.DeleteContact(d.senderAID); err != nil {
		t.Fatal(err)
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	if err := d.receiver.savePeers(map[string]peerRecord{}); err != nil {
		t.Fatal(err)
	}
}

// asksToConnect is a sender's request to connect, with the key log that shows
// who they are.
func (d *doors) asksToConnect(t *testing.T, change func(*didcomm.JWM)) []byte {
	t.Helper()
	var env didcomm.Envelope
	if err := json.Unmarshal(d.envelope(t, didcomm.TypeContactRequest, []byte(`{"alias":"Bob"}`), change), &env); err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = inceptionCommittingTo(t, d.senderAID, d.ks)
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
