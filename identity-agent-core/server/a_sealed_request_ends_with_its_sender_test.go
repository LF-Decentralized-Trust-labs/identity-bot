package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/permission"
)

// A sealed request is held no longer than the same request made directly. The
// sender hangs up on a handler that is waiting for something to happen, over a
// real connection and through the router the envelope itself arrived by, and
// the handler's wait ends.
func TestASealedRequestEndsWhenItsSenderHangsUp(t *testing.T) {
	caller, callerAID, responder, responderAID := twoAgents(t)
	waiting, ended := make(chan struct{}), make(chan error, 1)
	r := chi.NewRouter()
	r.Post(sealedTransportPath, responder.handleSealedTransport)
	r.Get("/api/wait", func(w http.ResponseWriter, req *http.Request) {
		close(waiting)
		select {
		case <-req.Context().Done():
			ended <- req.Context().Err()
		case <-time.After(10 * time.Second):
			ended <- nil
		}
	})
	responder.router = r
	front := httptest.NewServer(r)
	defer front.Close()
	didcommMu.Lock()
	peers := caller.peersInTest()
	p := peers[responderAID]
	p.Endpoint = front.URL + "/didcomm" // as rememberPeerAt stores it
	peers[responderAID] = p
	err := caller.savePeers(peers)
	didcommMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	ownerRecordsContactAt(t, caller, responderAID, front.URL)

	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	answered := make(chan error, 1)
	go func() {
		_, err := caller.SealedRequest(ctx, callerAID, responderAID, http.MethodGet, "/api/wait", nil, nil)
		answered <- err
	}()
	select {
	case <-waiting:
	case err := <-answered:
		t.Fatalf("the request never reached its handler: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the request never reached its handler")
	}
	hangUp()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the handler waited its full length after its sender hung up")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler was still waiting five seconds after its sender hung up")
	}
}

// What was decided about the envelope's own request is not decided about the
// request inside it. A router that marked the outer request as the owner's, or
// resolved its caller, has said nothing of who sealed the inner one.
func TestASealedRequestCarriesNothingDecidedAboutTheOneAroundIt(t *testing.T) {
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
	var inner context.Context
	r := chi.NewRouter()
	r.Get("/api/probe", func(_ http.ResponseWriter, req *http.Request) { inner = req.Context() })
	s.router = r

	outer := httptest.NewRequest(http.MethodPost, sealedTransportPath, nil)
	keys := []any{theGateAdmittedTheOwnerKey{}, resolvedCallerKey{}, directCtxKey{}}
	ctx := context.WithValue(outer.Context(), theGateAdmittedTheOwnerKey{}, ownerConsented)
	ctx = context.WithValue(ctx, resolvedCallerKey{}, permission.CallerContext{})
	ctx = context.WithValue(ctx, directCtxKey{}, true)
	if _, err := s.replaySealed(outer.WithContext(ctx), sealedRequest{Method: "GET", Path: "/api/probe"}, "EPEER"); err != nil {
		t.Fatal(err)
	}
	if inner == nil {
		t.Fatal("the request inside never reached its handler")
	}
	for _, key := range keys {
		if v := inner.Value(key); v != nil {
			t.Errorf("the request inside carries %T from the one around it: %v", key, v)
		}
	}
	if inner.Err() == nil {
		t.Error("the request inside outlived its answer")
	}
}
