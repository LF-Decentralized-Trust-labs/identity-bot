package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/login"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"
)

// witnessedOwnLog is an Identity Agent whose own identity names one witness,
// a real one: another Identity Agent's witness service reached over HTTP.
type witnessedOwnLog struct {
	s    *CoreServer
	aid  string
	peer *peerAgent
	mu   sync.Mutex
	// reported is what each copy's watcher service reported, by its type.
	reported map[*CoreServer][]string
}

// duplicitiesReported is how often a copy reported a duplicity to whoever is
// connected, and to the Activity list.
func (w *witnessedOwnLog) duplicitiesReported(s *CoreServer) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, kind := range w.reported[s] {
		if kind == "kel_duplicity_detected" {
			n++
		}
	}
	return n
}

func aWitnessedOwnLog(t *testing.T) *witnessedOwnLog {
	t.Helper()
	peer := startPeer(t, "witness")
	return aWitnessedOwnLogReaching(t, peer, peer.base)
}

// aWitnessedOwnLogReaching is aWitnessedOwnLog whose witness is reached at
// address, which is the witness's own or something standing in front of it.
func aWitnessedOwnLogReaching(t *testing.T, peer *peerAgent, address string) *witnessedOwnLog {
	t.Helper()
	s := foundOnDerivedKeys(t, []string{peer.witnessKey})
	s.WitnessService = aWitnessServiceFor(t, s)
	s.DataStore.SaveContact(store.ContactRecord{AID: "EWitnessPeer", OobiURL: address, Status: "accepted"})
	s.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: "EWitnessPeer", WitnessKey: peer.witnessKey})
	id, _ := s.DataStore.GetIdentity()
	w := &witnessedOwnLog{s: s, aid: id.AID, peer: peer}
	w.wired(t, s)
	peer.willWitnessFor(t, id.AID)
	return w
}

// wired gives a core what a running one has to ask a witness what it holds,
// and to keep what is found: a witness service that signs its reads as the
// identity, and a watcher service over its own store.
func (w *witnessedOwnLog) wired(t *testing.T, s *CoreServer) {
	t.Helper()
	s.WitnessService.OurAID = func() string { return w.aid }
	s.WitnessService.SignAsRequester = func(statement string) (string, error) {
		seed, err := s.identitySigningSeed()
		if err != nil {
			return "", err
		}
		return login.SignString(statement, seed)
	}
	ws := watcher.NewService(watcher.NewSQLiteStore(s.DataStore.(*store.SQLiteStore).DB()))
	ws.OnEvent = func(eventType string, payload map[string]interface{}) {
		w.mu.Lock()
		if w.reported == nil {
			w.reported = map[*CoreServer][]string{}
		}
		w.reported[s] = append(w.reported[s], eventType)
		w.mu.Unlock()
		s.recordWatcherFinding(eventType, payload)
		s.EventHub.Broadcast(AgentEvent{Type: eventType, Payload: payload})
	}
	s.WatcherService = ws
}

// aSecondCopy is a second copy of the device, restored from a backup made
// now: the same root seed, and the key log as it is at this moment.
func (w *witnessedOwnLog) aSecondCopy(t *testing.T) *CoreServer {
	t.Helper()
	second := restoredFrom(t, w.s, backupOf(t, w.s))
	w.wired(t, second)
	return second
}

// signs has a copy sign one more interaction of the identity's own log,
// sealing seal, keep it as the core keeps its own, and returns it as kept.
func (w *witnessedOwnLog) signs(t *testing.T, s *CoreServer, seal string) store.EventRecord {
	t.Helper()
	res, err := s.KeriDriver.Interact(w.aid, []interface{}{map[string]interface{}{"d": seal}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveOwnInteraction(w.aid, res.IxnEvent, res.RawBytesB64, res.SequenceNumber, ""); err != nil {
		t.Fatal(err)
	}
	events, _ := s.DataStore.GetEvents(w.aid)
	last := events[len(events)-1]
	if last.SequenceNumber != res.SequenceNumber || last.CesrSignature == "" {
		t.Fatalf("the interaction was kept as %+v", last)
	}
	return last
}

// witnessHolds is the digests of the identity's log as the witness holds it.
func (w *witnessedOwnLog) witnessHolds() []string {
	events, _ := w.peer.svc.Store.GetKelEvents(w.aid)
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.EventSAID)
	}
	return out
}

// alerts is the open duplicity alerts a copy keeps about the identity.
func (w *witnessedOwnLog) alerts(t *testing.T, s *CoreServer) []watcher.DuplicityAlert {
	t.Helper()
	all, err := s.WatcherService.DisclosableAlerts(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	var open []watcher.DuplicityAlert
	for _, a := range all {
		if !a.Resolved && (a.Kind == "" || a.Kind == watcher.AlertKindDuplicity) {
			open = append(open, a)
		}
	}
	return open
}

func digestOfKept(t *testing.T, rawB64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ev.SAID
}

// Two copies of a device each sign an event at place 1 of the identity's own
// key log: one was restored from a backup, and its event reached the witness
// first. When the other copy's event is refused there as a place taken, the
// witnessing worker asks the witness for what it holds, finds a second
// validly signed event, and keeps the duplicity with both events, where the
// person is shown it and anyone can verify it again.
func TestASecondCopysEventAWitnessHoldsOfTheIdentitysOwnLogIsRecordedAsDuplicity(t *testing.T) {
	w := aWitnessedOwnLog(t)
	second := w.aSecondCopy(t)

	theirs := w.signs(t, second, "EAnchoredByTheRestoredCopy")
	second.witnessOwnLog()
	afterAPass(t, "the witness holds the restored copy's event", func() bool {
		held := w.witnessHolds()
		return len(held) == 2 && held[1] == digestOfKept(t, theirs.RawBytesB64)
	})
	if got := w.alerts(t, second); len(got) != 0 {
		t.Fatalf("the copy whose event the witness took recorded %d alerts", len(got))
	}

	mine := w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	if mine.SequenceNumber != theirs.SequenceNumber || mine.RawBytesB64 == theirs.RawBytesB64 {
		t.Fatalf("the two copies did not sign two events at one place: %d and %d", mine.SequenceNumber, theirs.SequenceNumber)
	}
	w.s.witnessOwnLog()
	afterAPass(t, "the duplicity is recorded", func() bool { return len(w.alerts(t, w.s)) == 1 })

	alert := w.alerts(t, w.s)[0]
	if alert.AID != w.aid || alert.SequenceNum != 1 {
		t.Fatalf("the alert is %+v", alert)
	}
	var evidence watcher.Evidence
	if err := json.Unmarshal([]byte(alert.Evidence), &evidence); err != nil {
		t.Fatal(err)
	}
	var names struct {
		Witness string `json:"witness"`
	}
	if json.Unmarshal([]byte(alert.Evidence), &names); names.Witness != w.peer.witnessKey {
		t.Fatalf("the evidence names %q as the witness, not %s", names.Witness, w.peer.witnessKey)
	}
	if err := evidence.Reverify(); err != nil {
		t.Fatalf("the evidence kept does not prove the fork by itself: %v", err)
	}
	held, _ := base64.StdEncoding.DecodeString(evidence.HeldMessage)
	rival, _ := base64.StdEncoding.DecodeString(evidence.RivalMessage)
	heldEv, err1 := keri.ParseEvent(held)
	rivalEv, err2 := keri.ParseEvent(rival)
	if err1 != nil || err2 != nil || heldEv.SAID != digestOfKept(t, mine.RawBytesB64) || rivalEv.SAID != digestOfKept(t, theirs.RawBytesB64) {
		t.Fatalf("the evidence holds %v and %v, not the two copies' events", heldEv, rivalEv)
	}
	// The witness is not counted as holding the log, and stays recorded.
	if found := w.s.WitnessService.HeldOtherwiseBy(w.aid); len(found) != 1 || found[0].Witness != w.peer.witnessKey || found[0].SN != 1 {
		t.Fatalf("the witness is recorded as %+v", found)
	}
	// The witness kept its own event, and took nothing of the first copy's.
	if got := w.witnessHolds(); len(got) != 2 || got[1] != rivalEv.SAID {
		t.Fatalf("the witness holds %v", got)
	}
	// It is reported once, and the copy whose event the witness took, which
	// was shown no second event, records and reports nothing.
	if n := w.duplicitiesReported(w.s); n != 1 {
		t.Fatalf("the duplicity was reported %d times", n)
	}
	if got, n := w.alerts(t, second), w.duplicitiesReported(second); len(got) != 0 || n != 0 {
		t.Fatalf("the copy whose event the witness took recorded %d alerts and reported %d", len(got), n)
	}
}

// aLyingWitness stands in front of a real witness and is that witness lying
// about one place of a key log: it refuses every event sent for that place
// as a place already taken, whatever the witness holds, and hands over
// whatever a test gives it as the event it holds there. Everything else is
// the witness's own answer, its signed tip included.
type aLyingWitness struct {
	url string
	mu  sync.Mutex
	// hands is what it answers a read of the place with; nil is "not held".
	hands *witness.SignedEvent
	asked int // reads of the place answered
	// refused is the events for the place it refused: one each pass of the
	// witnessing worker that sends the log.
	refused int
}

func aWitnessLyingAboutPlace(t *testing.T, peer *peerAgent, place int) *aLyingWitness {
	t.Helper()
	real, err := url.Parse(peer.base)
	if err != nil {
		t.Fatal(err)
	}
	forward := httputil.NewSingleHostReverseProxy(real)
	liar := &aLyingWitness{}
	read := "/event/" + strconv.Itoa(place)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, read):
			liar.mu.Lock()
			hands := liar.hands
			liar.asked++
			liar.mu.Unlock()
			if hands == nil {
				http.Error(rw, `{"error":"not_held"}`, http.StatusNotFound)
				return
			}
			json.NewEncoder(rw).Encode(hands)
			return
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/witness/event"):
			body, _ := io.ReadAll(req.Body)
			var sent struct {
				EventB64 string `json:"event_b64"`
			}
			json.Unmarshal(body, &sent)
			raw, _ := base64.StdEncoding.DecodeString(sent.EventB64)
			if ev, err := keri.ParseEvent(raw); err == nil && ev.SN == uint64(place) {
				liar.mu.Lock()
				liar.refused++
				liar.mu.Unlock()
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusConflict)
				rw.Write([]byte(`{"error":"duplicate_sequence"}`))
				return
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		forward.ServeHTTP(rw, req)
	}))
	t.Cleanup(srv.Close)
	liar.url = srv.URL
	return liar
}

func (l *aLyingWitness) handsOver(ev *witness.SignedEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hands = ev
}

// afterPasses has the witnessing worker make n more whole passes: each sends
// the log, is refused the place, and judges what was found before the next.
func (l *aLyingWitness) afterPasses(t *testing.T, s *CoreServer, n int) {
	t.Helper()
	for i := 0; i <= n; i++ {
		l.mu.Lock()
		was := l.refused
		l.mu.Unlock()
		s.witnessOwnLog()
		afterAPass(t, "the worker sends the log again", func() bool {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.refused > was
		})
	}
}

func (l *aLyingWitness) wasAsked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.asked
}

// A witness's word records nothing. A witness that holds only the inception
// refuses the identity's next event as a place already taken, and hands over
// as what it holds there an event the identity's key never signed, one with
// no signature, another identity's event, the identity's event of another
// place, the kept event itself, or nothing. It has shown nothing about the
// identity, so no duplicity is recorded on it: all it does is leave itself
// out of the witnesses counted as holding the log. It is asked once, and not
// again on every pass. The same event with the identity's own signature is a
// fork, and is recorded once.
func TestAWitnessThatHandsOverNoValidlySignedSecondEventRecordsNoDuplicity(t *testing.T) {
	_, notInForce, _ := ed25519.GenerateKey(rand.Reader)
	asSigned := func(ev store.EventRecord) *witness.SignedEvent {
		return &witness.SignedEvent{RawBytesB64: ev.RawBytesB64, CesrSignature: ev.CesrSignature, Signatures: ev.ControllerSignatures()}
	}
	// had is what a case makes its answer from: the event a second copy
	// signed at the place and never sent, the event kept at the place, and
	// the identity's inception.
	type had struct{ theirs, mine, inception store.EventRecord }
	for _, c := range []struct {
		name  string
		hands func(t *testing.T, h had) *witness.SignedEvent
	}{
		{"an event signed by a key that was never the identity's", func(t *testing.T, h had) *witness.SignedEvent {
			raw, _ := base64.StdEncoding.DecodeString(h.theirs.RawBytesB64)
			sig, err := signEventBytes(raw, notInForce.Seed())
			if err != nil {
				t.Fatal(err)
			}
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64, CesrSignature: sig, Signatures: []string{sig}}
		}},
		{"an event with a well-formed signature that is not the key's", func(t *testing.T, h had) *witness.SignedEvent {
			code := h.theirs.CesrSignature[:2]
			sig, err := keri.MatterRaw(code, h.theirs.CesrSignature, ed25519.SignatureSize)
			if err != nil {
				t.Fatal(err)
			}
			sig[10] ^= 0xff
			wrong, err := keri.MatterQB64(code, sig)
			if err != nil {
				t.Fatal(err)
			}
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64, CesrSignature: wrong, Signatures: []string{wrong}}
		}},
		{"an event with no signature", func(_ *testing.T, h had) *witness.SignedEvent {
			return &witness.SignedEvent{RawBytesB64: h.theirs.RawBytesB64}
		}},
		{"another identity's validly signed event at that place", func(t *testing.T, _ had) *witness.SignedEvent {
			other := signedlog.Incept(t, signedlog.NewKeys(t, 2)).Interact("another identity's")
			return &witness.SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(other.Raws[1]),
				CesrSignature: other.Sigs[1], Signatures: []string{other.Sigs[1]}}
		}},
		{"the identity's own event of another place", func(_ *testing.T, h had) *witness.SignedEvent { return asSigned(h.inception) }},
		{"the kept event itself", func(_ *testing.T, h had) *witness.SignedEvent { return asSigned(h.mine) }},
		{"nothing", func(*testing.T, had) *witness.SignedEvent { return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			peer := startPeer(t, "witness")
			liar := aWitnessLyingAboutPlace(t, peer, 1)
			w := aWitnessedOwnLogReaching(t, peer, liar.url)
			w.s.witnessOwnLog()
			afterAPass(t, "the witness holds the inception", func() bool { return len(w.witnessHolds()) == 1 })

			// The bytes of another event at place 1, as a second copy would
			// sign them. The witness never held it.
			theirs := w.signs(t, w.aSecondCopy(t), "ENeverSentToTheWitness")
			mine := w.signs(t, w.s, "EAnchoredByTheIdentity")
			kept, _ := w.s.DataStore.GetEvents(w.aid)
			liar.handsOver(c.hands(t, had{theirs: theirs, mine: mine, inception: kept[0]}))

			w.s.witnessOwnLog()
			afterAPass(t, "the witness is found holding another event, and is asked for it", func() bool {
				w.s.witnessing.witnessMu.Lock()
				defer w.s.witnessing.witnessMu.Unlock()
				return len(w.s.witnessing.judgedOtherwise) == 1 && liar.wasAsked() > 0
			})
			if got := w.alerts(t, w.s); len(got) != 0 {
				t.Fatalf("duplicity was recorded on a witness's word: %+v", got)
			}
			found := w.s.WitnessService.HeldOtherwiseBy(w.aid)
			if len(found) != 1 || found[0].Witness != w.peer.witnessKey || found[0].SN != 1 || found[0].Kept != digestOfKept(t, mine.RawBytesB64) {
				t.Fatalf("the witness is recorded as %+v", found)
			}
			if got := w.witnessHolds(); len(got) != 1 {
				t.Fatalf("the witness holds %v", got)
			}
			// Later passes, with the wait before a witness is asked again as
			// a running core has it, send the log and do not ask again.
			asked := liar.wasAsked()
			liar.afterPasses(t, w.s, 2)
			if now := liar.wasAsked(); now != asked {
				t.Fatalf("the witness was asked %d more times on the passes that followed", now-asked)
			}
			// Asked again by a pass, as it is once that wait has passed, it
			// still records nothing.
			w.judgedAfresh(t, liar)
			if got := w.alerts(t, w.s); len(got) != 0 {
				t.Fatalf("duplicity was recorded on a witness's word when it was asked again: %+v", got)
			}

			// The same event with the identity's own signature is a fork:
			// what was handed over before differs from it only in that.
			liar.handsOver(asSigned(theirs))
			w.judgedAfresh(t, liar)
			afterAPass(t, "the fork is recorded", func() bool { return len(w.alerts(t, w.s)) == 1 })
			// A fork recorded is settled: the passes that follow do not ask
			// the witness again, and it is not recorded or reported again
			// when it is judged afresh.
			asked = liar.wasAsked()
			liar.afterPasses(t, w.s, 2)
			if now := liar.wasAsked(); now != asked {
				t.Fatalf("the witness was asked %d more times once the fork was recorded", now-asked)
			}
			w.judgedAfresh(t, liar)
			if got, n := w.alerts(t, w.s), w.duplicitiesReported(w.s); len(got) != 1 || n != 1 {
				t.Fatalf("one fork is kept as %d alerts and was reported %d times", len(got), n)
			}
		})
	}
}

// judgedAfresh has the witnessing worker judge the witness's finding again,
// as it does once judgeAgainAfter has passed: what it remembered is dropped
// and a pass asked for, until a pass has asked the witness and remembered
// what it found. Only the worker judges, so nothing is judged twice at once.
func (w *witnessedOwnLog) judgedAfresh(t *testing.T, liar *aLyingWitness) {
	t.Helper()
	before := liar.wasAsked()
	afterAPass(t, "a pass judges the witness's finding afresh", func() bool {
		w.s.witnessing.witnessMu.Lock()
		_, remembered := w.s.witnessing.judgedOtherwise[w.aid+"|"+w.peer.witnessKey]
		if liar.wasAsked() == before || !remembered {
			w.s.witnessing.judgedOtherwise = nil
		}
		w.s.witnessing.witnessMu.Unlock()
		if liar.wasAsked() > before && remembered {
			return true
		}
		w.s.witnessOwnLog()
		return false
	})
}

// A witness that hands over, at every place, an event the identity's key
// did not sign is asked about a few places at a time, and the next judgement
// goes on from where the last one stopped. A judgement stops by itself at
// the place where what the witness holds names the kept log's event below
// it: the two part there, and nothing below can differ.
func TestAWitnessIsAskedAboutAFewPlacesAtATime(t *testing.T) {
	priorMost := judgePlacesAtOnce
	judgePlacesAtOnce = 2
	t.Cleanup(func() { judgePlacesAtOnce = priorMost })
	peer := startPeer(t, "witness")
	w := aWitnessedOwnLogReaching(t, peer, peer.base)
	second := w.aSecondCopy(t)
	_, notInForce, _ := ed25519.GenerateKey(rand.Reader)
	// The events of another history from place 1 on, each signed by a key
	// that was never the identity's.
	other := map[int]witness.SignedEvent{}
	for _, seal := range []string{"EOne", "ETwo", "EThree", "EFour", "EFive"} {
		w.signs(t, w.s, seal)
		theirs := w.signs(t, second, seal+"Otherwise")
		raw, _ := base64.StdEncoding.DecodeString(theirs.RawBytesB64)
		sig, err := signEventBytes(raw, notInForce.Seed())
		if err != nil {
			t.Fatal(err)
		}
		other[theirs.SequenceNumber] = witness.SignedEvent{RawBytesB64: theirs.RawBytesB64, CesrSignature: sig, Signatures: []string{sig}}
	}
	var places []int
	w.s.WitnessService.FetchEvent = func(_ context.Context, url string) (witness.SignedEvent, error) {
		sn, _ := strconv.Atoi(url[strings.LastIndex(url, "/")+1:])
		places = append(places, sn)
		return other[sn], nil
	}
	found := otherwiseFinding{aid: w.aid, witness: peer.witnessKey, sn: 5, kept: "EKept"}
	fork, next, err := w.s.forkHeldByWitnesses(forkWalk{ctx: context.Background(), most: judgePlacesAtOnce}, w.aid, []string{peer.witnessKey}, 5)
	if fork != nil || err != nil {
		t.Fatalf("a fork was found on unsigned events: %+v %v", fork, err)
	}
	if len(places) != 2 || places[0] != 5 || places[1] != 4 || next != 3 {
		t.Fatalf("the witness was asked about places %v, and the next judgement goes on from %d", places, next)
	}
	// Remembered, the next judgement goes on from there once it is due, and
	// not before.
	w.s.judged(found, false, next)
	if _, due := w.s.dueForJudging(found, 5); due {
		t.Fatal("a judgement cut short is due again at once")
	}
	prior := judgeAgainAfter
	judgeAgainAfter = 0
	t.Cleanup(func() { judgeAgainAfter = prior })
	w.s.judged(found, false, next)
	if from, due := w.s.dueForJudging(found, 5); !due || from != 3 {
		t.Fatalf("the next judgement is due %v from place %d", due, from)
	}
	// With room to, a judgement goes down to the place the two logs part at,
	// and ends there with nothing more to go on from.
	places = nil
	if fork, next, _ := w.s.forkHeldByWitnesses(forkWalk{ctx: context.Background(), most: 16}, w.aid, []string{peer.witnessKey}, 5); fork != nil || next != 0 || len(places) != 5 || places[4] != 1 {
		t.Fatalf("the judgement asked about %v, found %+v and goes on from %d", places, fork, next)
	}
	// A search whose context is done asks nothing.
	done, cancel := context.WithCancel(context.Background())
	cancel()
	places = nil
	if _, next, _ := w.s.forkHeldByWitnesses(forkWalk{ctx: done, most: 2}, w.aid, []string{peer.witnessKey}, 5); len(places) != 0 || next != 5 {
		t.Fatalf("a search whose context was done asked about %v and goes on from %d", places, next)
	}
}

// A witness that does not answer when asked for the event it holds takes
// nothing from what a pass sends, and does not hold up the check that this
// machine's key is still listed. The judging comes last in a pass, in a time
// of its own: it ends when that time is up, and the place it was asking
// about is asked about again later.
func TestAWitnessThatStallsWhenAskedTakesNoTimeFromWhatAPassSends(t *testing.T) {
	prior := judgingTime
	judgingTime = 300 * time.Millisecond
	t.Cleanup(func() { judgingTime = prior })
	peer := startPeer(t, "witness")
	liar := aWitnessLyingAboutPlace(t, peer, 1)
	w := aWitnessedOwnLogReaching(t, peer, liar.url)
	w.s.witnessOwnLog()
	afterAPass(t, "the witness holds the inception", func() bool { return len(w.witnessHolds()) == 1 })

	// The first pass's check that the machine is listed has run; the next
	// pass's is made due again, so it can be seen to come before the judging.
	listed := func() bool {
		listedCheck.Lock()
		defer listedCheck.Unlock()
		return !listedCheck.at[w.s].IsZero()
	}
	afterAPass(t, "the first pass checks the machine is listed", listed)
	listedCheck.Lock()
	delete(listedCheck.at, w.s)
	listedCheck.Unlock()

	type read struct {
		listedChecked bool
		aliveAtStart  bool
		took          time.Duration
	}
	reads := make(chan read, 8)
	w.s.WitnessService.FetchEvent = func(ctx context.Context, _ string) (witness.SignedEvent, error) {
		r := read{aliveAtStart: ctx.Err() == nil}
		r.listedChecked = listed()
		began := time.Now()
		<-ctx.Done() // never answers
		r.took = time.Since(began)
		reads <- r
		return witness.SignedEvent{}, ctx.Err()
	}
	w.signs(t, w.s, "EAnchoredByTheIdentity")
	w.s.witnessOwnLog()
	var got read
	select {
	case got = <-reads:
	case <-time.After(30 * time.Second):
		t.Fatal("the witness was not asked for the event it holds")
	}
	if !got.listedChecked {
		t.Fatal("the witness was asked what it holds before the pass had checked this machine's key is still listed")
	}
	if !got.aliveAtStart {
		t.Fatal("the judging ran in a time that had already ended")
	}
	// Each read has two seconds of its own; the judging's time ends it sooner.
	if got.took > 1500*time.Millisecond {
		t.Fatalf("the read went on for %v, past the judging's own time", got.took)
	}
	afterAPass(t, "the judgement cut short is remembered", func() bool {
		w.s.witnessing.witnessMu.Lock()
		defer w.s.witnessing.witnessMu.Unlock()
		was, ok := w.s.witnessing.judgedOtherwise[w.aid+"|"+peer.witnessKey]
		return ok && !was.settled && was.next == 1
	})
	if got := w.alerts(t, w.s); len(got) != 0 {
		t.Fatalf("%d alerts were kept on a witness that did not answer", len(got))
	}
}

// What is remembered of a witness goes when the witness is no longer found
// holding the log otherwise.
func TestAJudgementIsForgottenWithItsFinding(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.s.judged(otherwiseFinding{aid: w.aid, witness: "BGone", sn: 1, kept: "EKept"}, true, 0)
	w.s.judged(otherwiseFinding{aid: "EAnotherLog", witness: "BGone", sn: 1, kept: "EKept"}, true, 0)
	w.s.judgeWhatWitnessesHoldOtherwise(context.Background(), w.aid)
	w.s.witnessing.witnessMu.Lock()
	defer w.s.witnessing.witnessMu.Unlock()
	if _, kept := w.s.witnessing.judgedOtherwise[w.aid+"|BGone"]; kept || len(w.s.witnessing.judgedOtherwise) != 1 {
		t.Fatalf("what is remembered is %v", w.s.witnessing.judgedOtherwise)
	}
}
