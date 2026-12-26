package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/permission"
)

// Only the owner reads what waits for the owner, once per signature, and it is
// tokens and nothing else. Fails before: there was no such list.
func TestOnlyTheOwnerListsWhatWaitsForTheOwner(t *testing.T) {
	cw := aConsentWorld(t)
	open := cw.askForAThing(t, "kettle")
	gone := cw.askForAThing(t, "toaster")
	if code, _, raw := cw.controllerSends(t, "POST", "/api/owner-consents/"+gone["id"].(string)+"/withdraw"); code != http.StatusOK {
		t.Fatalf("withdraw: %d %s", code, raw)
	}
	ours := signedFor(t, cw.s.thisIdentityAgentsIdentifier(), "GET", "/api/owner-consents", "", cw.ownerSeed, time.Now())
	again := ours.Clone(ours.Context())
	code, _, raw := cw.serve(ours)
	token := open["pointer"].(string)
	token = token[strings.LastIndex(token, "/")+1:]
	if code != http.StatusOK || strings.TrimSpace(raw) != fmt.Sprintf(`{"waiting":[%q]}`, token) {
		t.Fatalf("the owner's list: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(again); code != http.StatusForbidden {
		t.Fatalf("the owner's signature sent twice: %d %s", code, raw)
	}
	if code, _, raw := cw.controllerSends(t, "GET", "/api/owner-consents"); code != http.StatusForbidden {
		t.Fatalf("a controller: %d %s", code, raw)
	}
	if code, _, raw := cw.serve(remote("GET", "/api/owner-consents", "")); code != http.StatusForbidden {
		t.Fatalf("a stranger: %d %s", code, raw)
	}
	bearer := remote("GET", "/api/owner-consents", "")
	bearer.Header.Set("Authorization", "Bearer an-ai-agents-token")
	if code, _, raw := cw.serve(bearer); code != http.StatusForbidden {
		t.Fatalf("a bearer token: %d %s", code, raw)
	}
	rec := httptest.NewRecorder()
	cw.s.handleWhatWaitsForTheOwner(rec, withResolvedCaller(remote("GET", "/api/owner-consents", ""),
		permission.CallerContext{CallerAID: "an-ai-agent", Scopes: []string{"vault.read"}, Remote: true}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a scoped caller past the gate: %d %s", rec.Code, rec.Body)
	}
	if code, _, raw := cw.controllerSends(t, "GET", "/api/waiting-requests"); code != http.StatusForbidden {
		t.Fatalf("a controller asking what waits for the person: %d %s", code, raw)
	}
}

// What has expired, or was asked before the keys changed, is not listed, and a
// long list is cut at its newest.
func TestWhatWaitsForTheOwnerLeavesOutWhatHasEnded(t *testing.T) {
	cw := aConsentWorld(t)
	cw.keepAsks(t, maxOwnerConsentsListed+3, func(int) ownerConsentAskedBy { return ownerConsentAskedBy{Kind: "owner"} }, true)
	if err := cw.s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for id, rec := range q.records {
			rec.Token = "token-" + id
		}
		q.records["EOPEN00052"].Expires = time.Now().Add(-time.Minute)
		q.records["EOPEN00051"].KeyState = "EAnEarlierKeyState"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	code, out, raw := cw.ownerSends(t, "GET", "/api/owner-consents", "")
	got, _ := out["waiting"].([]any)
	if code != http.StatusOK || len(got) != maxOwnerConsentsListed || got[0] != "token-EOPEN00050" {
		t.Fatalf("%d, %d listed, %s", code, len(got), raw)
	}
}

// waiting asks as the front end does, through the routes the core serves.
func (w *anOwnerConsentWorld) waiting(t *testing.T) waitingRequests {
	t.Helper()
	rec := httptest.NewRecorder()
	w.phone.buildRouter().ServeHTTP(rec, local("GET", "/api/waiting-requests", ""))
	var out waitingRequests
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return out
}

// listing has the organisation list tokens.
func (w *anOwnerConsentWorld) listing(tokens ...string) {
	b, _ := json.Marshal(map[string]any{"waiting": append([]string{}, tokens...)})
	w.mu.Lock()
	defer w.mu.Unlock()
	w.listWith = func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write(b) }
}

func tokenInPointer(pointer string) string { return pointer[strings.LastIndex(pointer, "/")+1:] }

// A request made at the organisation is listed on the owner's device with no
// code scanned, through the organisation's own gate, and is approved by the
// scan's own route. Fails before: nothing listed it.
func TestARequestIsListedOnTheOwnersDeviceAndApprovedFromThere(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	ask := w.anAsk(t)
	ask["params"].(map[string]any)["name"] = "Create AI agent"
	pointer, raw := w.serve(t, ask)
	keyState, err := w.org.ownKeyState()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.org.withOwnerConsents(func(q *ownerConsentQueue) error {
		q.records["E1"] = &ownerConsentRecord{ID: "E1", Token: tokenInPointer(pointer), Ask: raw, KeyState: keyState, AskedBy: ownerConsentAskedBy{Kind: "owner"},
			State: ownerConsentPending, Created: time.Now(), Expires: time.Now().Add(time.Hour)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := w.waiting(t)
	if len(got.Troubles) != 0 || len(got.Requests) != 1 {
		t.Fatalf("%+v", got)
	}
	r := got.Requests[0]
	if r.URL != pointer || r.From != w.agent || r.FromName != "Riverside Bakery" || r.Name != "Create AI agent" ||
		r.Action != "owner_consent" || r.Expires != ask["expiry"] {
		t.Fatalf("%+v", r)
	}
	code, shown, body := w.decode(t, r.URL)
	if code != http.StatusOK || shown.RequestName != "Create AI agent" {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := w.execute(t, r.URL, shown.AskDigest, true); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
}

// What this device does with each answer, on one founded organisation: founding
// is the slow part.
func TestWhatTheOwnersDeviceMakesOfEachAnswer(t *testing.T) {
	w := anOwnerConsentWorldFor(t)
	t.Run("named when it does not list", w.isNamedWhenItDoesNotList)
	t.Run("a request that fails its checks", w.showsNoRequestThatFailsItsChecks)
	t.Run("reached through somebody who passes everything on", w.isReachedThroughAnybody)
	t.Run("keys it did not prove", w.isAskedOnlyUnderKeysItProved)
	t.Run("one that never finishes answering", w.isNotWaitedForWithoutEnd)
	t.Run("somebody who is not its owner", w.listsForItsOwnerAlone)
}

// An organisation founded at its host's address publishes another in its
// requests, and they are listed there. Whoever answers at the address this
// device has passes things on, and that is all they can do: they read no
// token and nothing signed, and an answer they make, or keep and give again,
// is no answer.
func (w *anOwnerConsentWorld) isReachedThroughAnybody(t *testing.T) {
	good, raw := w.serve(t, w.anAsk(t))
	w.listing(tokenInPointer(good))
	var mu sync.Mutex
	var paths []string
	var sent, kept []byte
	var answers func() []byte
	host := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		paths = append(paths, r.URL.Path)
		sent = append(append(sent, r.URL.String()...), body...)
		for _, v := range r.Header {
			sent = append(sent, strings.Join(v, ",")...)
		}
		if r.URL.Path == sealedTransportPath && answers != nil {
			_, _ = rw.Write(answers())
			return
		}
		rec := httptest.NewRecorder()
		w.org.router.ServeHTTP(rec, r)
		if r.URL.Path == sealedTransportPath && kept == nil {
			kept = rec.Body.Bytes()
		}
		rw.WriteHeader(rec.Code)
		_, _ = rw.Write(rec.Body.Bytes())
	}))
	defer host.Close()
	w.foundedAt(t, host.URL)
	w.org.EndpointService.SetServedOrigin(host.URL)
	defer func() {
		w.foundedAt(t, w.orgAt)
		w.org.EndpointService.SetServedOrigin(w.orgAt)
	}()
	if got := w.waiting(t); len(got.Requests) != 1 || got.Requests[0].URL != good || len(got.Troubles) != 0 {
		t.Fatalf("%+v", got)
	}
	want := []string{"/public/oobi/" + w.agent, "/api/identity/proof", sealedTransportPath, sealedTransportPath}
	if !slices.Equal(paths, want) || bytes.Contains(sent, []byte(tokenInPointer(good))) {
		t.Fatalf("who passed it on saw %v", paths)
	}
	for what, with := range map[string]func() []byte{
		"their own answer":    func() []byte { return []byte(`{"waiting":[]}`) },
		"an earlier answer":   func() []byte { return kept },
		"the Ask, not sealed": func() []byte { return raw },
	} {
		mu.Lock()
		answers = with
		mu.Unlock()
		if got := w.waiting(t); len(got.Requests) != 0 || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
			t.Errorf("%s: %+v", what, got)
		}
	}
}

// Nothing is sealed to keys the organisation did not prove, and one whose
// clock is far off, either way, is said to be.
func (w *anOwnerConsentWorld) isAskedOnlyUnderKeysItProved(t *testing.T) {
	w.listing()
	defer func() {
		w.mu.Lock()
		w.proveWith = nil
		w.mu.Unlock()
	}()
	own, err := w.org.keySetFor(w.agent)
	if err != nil {
		t.Fatal(err)
	}
	others, err := didcomm.GenerateKeySet(w.agent)
	if err != nil {
		t.Fatal(err)
	}
	provenBy := func(ks *didcomm.KeySet, off time.Duration) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			did, err := own.DID()
			if err != nil {
				t.Error(err)
				return
			}
			w.org.vouchForKeys(did)
			p, err := didcomm.ProveKeysInForce(ks, did.KelSig, r.URL.Query().Get("origin"), r.URL.Query().Get("challenge"), time.Now().Add(off))
			if err != nil {
				t.Error(err)
				return
			}
			_ = json.NewEncoder(rw).Encode(p)
		}
	}
	for what, c := range map[string]struct {
		with http.HandlerFunc
		why  string
	}{
		"no proof":                     {http.NotFound, waitingNoAnswer},
		"somebody else's keys":         {provenBy(others, 0), waitingNoAnswer},
		"a clock three minutes behind": {provenBy(own, -3*time.Minute), waitingClocksDiffer},
		"a clock ninety seconds ahead": {provenBy(own, 90*time.Second), waitingClocksDiffer},
	} {
		w.mu.Lock()
		w.proveWith, w.sealed = c.with, 0
		w.mu.Unlock()
		if got := w.waiting(t); len(got.Troubles) != 1 || got.Troubles[0].Why != c.why || w.sealed != 0 {
			t.Errorf("%s: sealed %d times, %+v", what, w.sealed, got)
		}
	}
	w.mu.Lock()
	w.proveWith = provenBy(own, 0)
	w.mu.Unlock()
	if got := w.waiting(t); len(got.Troubles) != 0 {
		t.Errorf("its own proof: %+v", got)
	}
}

// The organisation lists for its owner alone. Another peer it knows is
// refused through the same sealed channel, whatever its request says of
// itself, and a device whose owner's keys it does not know is told that what
// waits is not known.
func (w *anOwnerConsentWorld) listsForItsOwnerAlone(t *testing.T) {
	w.mu.Lock()
	w.listWith = nil // its own gate answers
	w.mu.Unlock()
	if got := w.waiting(t); len(got.Troubles) != 0 {
		t.Fatalf("its owner: %+v", got)
	}
	own, err := w.org.keySetFor(w.agent)
	if err != nil {
		t.Fatal(err)
	}
	to, err := own.DID()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := didcomm.GenerateKeySet("EAnotherPeerOfTheOrganisation")
	if err != nil {
		t.Fatal(err)
	}
	did, err := peer.DID()
	if err != nil {
		t.Fatal(err)
	}
	peers, err := w.org.loadPeers()
	if err != nil {
		t.Fatal(err)
	}
	peers[did.AID] = peerRecord{AID: did.AID, DID: *did, AddedByOwner: true}
	owners := peers[w.owner]
	if err := w.org.savePeers(peers); err != nil {
		t.Fatal(err)
	}
	res, err := didcomm.SendSealed(context.Background(), http.DefaultClient, peer, to, w.orgAt, didcomm.SealedRequest{
		Method: http.MethodGet, Path: "/api/owner-consents",
		Header: map[string]string{headerSealedFrom: w.owner, headerOwnerAID: w.owner}}, newMessageID())
	if err != nil || res.Status == http.StatusOK {
		t.Fatalf("another peer: %+v, %v", res, err)
	}
	delete(peers, w.owner)
	if err := w.org.savePeers(peers); err != nil {
		t.Fatal(err)
	}
	if got := w.waiting(t); len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
		t.Fatalf("an owner whose keys it does not know: %+v", got)
	}
	peers[w.owner] = owners
	if err := w.org.savePeers(peers); err != nil {
		t.Fatal(err)
	}
}

// Three askings at once of an organisation that never finishes share one, and
// end when its time does; one whose caller leaves ends then. One that stops
// answering part way is named, beside what was read.
func (w *anOwnerConsentWorld) isNotWaitedForWithoutEnd(t *testing.T) {
	const within = 3 * time.Second // time enough for all but the one that hangs, on a busy computer
	kept := setFor(t, waitingAskTimeout, within)
	hangs := make(chan struct{})
	defer close(hangs)
	w.mu.Lock()
	w.lists = 0
	w.listWith = func(rw http.ResponseWriter, _ *http.Request) { <-hangs }
	w.mu.Unlock()
	began := time.Now()
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := w.waiting(t); len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
				t.Errorf("%+v", got)
			}
		}()
	}
	wg.Wait()
	w.mu.Lock()
	lists := w.lists
	w.mu.Unlock()
	if took := time.Since(began); lists != 1 || took > 2*within {
		t.Fatalf("asked %d times, in %s", lists, took)
	}

	ctx, leaves := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, leaves)
	began = time.Now()
	w.phone.buildRouter().ServeHTTP(httptest.NewRecorder(), local("GET", "/api/waiting-requests", "").WithContext(ctx))
	if took := time.Since(began); took > within/2 {
		t.Fatalf("held for %s after its caller left", took)
	}
	w.waiting(t) // the asking it left behind ends
	setFor(t, waitingAskTimeout, kept)

	good, _ := w.serve(t, w.anAsk(t))
	slow := strings.Repeat("3", 32)
	w.mu.Lock()
	w.dropAt = slow
	w.mu.Unlock()
	w.listing(tokenInPointer(good), slow)
	if got := w.waiting(t); len(got.Requests) != 1 || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
		t.Fatalf("one that stopped part way: %+v", got)
	}
	// Nor does one that is never answered hide one already read, listed twice
	// or not.
	w.listing(slow, tokenInPointer(good), tokenInPointer(good))
	for range 2 {
		if got := w.waiting(t); len(got.Requests) != 1 || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
			t.Fatalf("one never answered, before one already read: %+v", got)
		}
	}
}

// What waits is never said to be nothing when it is not known.
func (w *anOwnerConsentWorld) isNamedWhenItDoesNotList(t *testing.T) {
	for what, c := range map[string]struct {
		answer http.HandlerFunc
		why    string
	}{
		"it has no such list":            {func(rw http.ResponseWriter, _ *http.Request) { denyAuthorization(rw, "no such route") }, waitingNoAnswer},
		"it answers with something else": {func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write([]byte(`{}`)) }, waitingNoAnswer},
		"it answers without end": {func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte(`{"waiting":["` + strings.Repeat("a", maxWaitingListBytes) + `"]}`))
		}, waitingNoAnswer},
	} {
		w.mu.Lock()
		w.listWith = c.answer
		w.mu.Unlock()
		got := w.waiting(t)
		if len(got.Requests) != 0 || len(got.Troubles) != 1 || got.Troubles[0] != (waitingTrouble{w.agent, "Riverside Bakery", c.why}) {
			t.Errorf("%s: %+v", what, got)
		}
	}
}

// A listed request is shown only if it passes the checks a scanned one does,
// and one that does not is said, never silently left out.
func (w *anOwnerConsentWorld) showsNoRequestThatFailsItsChecks(t *testing.T) {
	good, _ := w.serve(t, w.anAsk(t))
	elsewhere := w.anAsk(t)
	elsewhere["agent_oobi"] = "https://elsewhere.example/public/oobi/" + w.agent
	bad, _ := w.serve(t, elsewhere)
	badName := w.anAsk(t)
	badName["params"].(map[string]any)["name"] = "Create\u202eAI agent"
	named, _ := w.serve(t, badName)
	for what, listed := range map[string][]string{
		"served from another address": {tokenInPointer(bad), tokenInPointer(good)},
		"a name with a hidden mark":   {tokenInPointer(named), tokenInPointer(good)},
	} {
		w.listing(listed...)
		got := w.waiting(t)
		if len(got.Requests) != 1 || got.Requests[0].URL != good || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNotChecked {
			t.Errorf("%s: %+v", what, got)
		}
	}
	// Nothing its key did not sign is followed anywhere, not even for a key.
	forged, raw := w.serve(t, w.anAsk(t))
	token := tokenInPointer(forged)
	w.serveBytes(token, []byte(strings.ReplaceAll(string(raw), w.orgAt, w.orgAt+"/elsewhere")))
	w.listing(token)
	if got := w.waiting(t); len(got.Requests) != 0 || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNotChecked || w.elsewhere != 0 {
		t.Errorf("an address the organisation did not sign: %d reads elsewhere, %+v", w.elsewhere, got)
	}
	// One that ended since it was listed is simply gone.
	w.listing(strings.Repeat("0", 32), tokenInPointer(good))
	if got := w.waiting(t); len(got.Requests) != 1 || len(got.Troubles) != 0 {
		t.Errorf("one that ended: %+v", got)
	}
	// One already read that has since ended by its own time is not listed.
	w.listing(tokenInPointer(good))
	before := w.waiting(t)
	v, _ := w.phone.addonStates.m.Load(waitingAtKey{w.agent})
	at := v.(*waitingAt)
	kept := at.verified[tokenInPointer(good)]
	kept.Expires = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	at.verified[tokenInPointer(good)] = kept
	if got := w.waiting(t); len(before.Requests) != 1 || len(got.Requests) != 0 || len(got.Troubles) != 0 {
		t.Errorf("one past its time: %+v, then %+v", before, got)
	}
	// What is not a token is never made into an address.
	for _, no := range []string{"../../api/x", "https://elsewhere.example/i/" + tokenInPointer(good)} {
		w.listing(tokenInPointer(good), no)
		if got := w.waiting(t); len(got.Requests) != 0 || len(got.Troubles) != 1 || got.Troubles[0].Why != waitingNoAnswer {
			t.Errorf("%q: %+v", no, got)
		}
	}
}

// An act's name reaches the owner's device, and one that cannot be shown is
// refused when the act is registered.
func TestAnActsNameIsInTheAskAndHeldToWhatCanBeRead(t *testing.T) {
	cw := aConsentWorld(t)
	act := OwnerConsentAct{Name: "Make a thing",
		Wording: func(FrozenRequest) ([]string, error) { return []string{"Make it."}, nil },
		StateOf: func(FrozenRequest) (string, string, error) { return "", "nothing can have moved", nil }}
	for _, bad := range []string{" Make", strings.Repeat("x", maxOwnerConsentNameLen+1), "Make\na thing", "Make\u200b"} {
		wrong := act
		wrong.Name = bad
		if err := cw.s.RegisterOwnerConsentAct(notOfferedAct, wrong); err == nil {
			t.Fatalf("%q was taken as a name", bad)
		}
	}
	if err := cw.s.RegisterOwnerConsentAct(notOfferedAct, act); err != nil {
		t.Fatal(err)
	}
	code, out, raw := cw.controllerAsks(t, "POST", "/api/test-consent/not-offered", nil)
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, raw)
	}
	var ask ownerConsentAsk
	if err := json.Unmarshal(cw.record(t, out["id"].(string)).Ask, &ask); err != nil || ask.Params.Name != "Make a thing" {
		t.Fatalf("%v %q", err, ask.Params.Name)
	}
}
