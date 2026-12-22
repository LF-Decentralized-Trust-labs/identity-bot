package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// aWayTo is an address a witness is read at. It passes every read on to the
// witness, until it is set to give what the witness answered it before
// (earlier), to leave the witness's tip or its log unanswered (noTip, noLog), or
// to serve another witness's log as its copy (logOf). It loses the next losesTips
// tips, and calls beforeATip, where set, with the number of each tip asked.
type aWayTo struct {
	url                      string
	earlier, noTip, noLog    atomic.Bool
	logOf                    *peerAgent
	beforeATip               func(n int32)
	tips, notices, losesTips atomic.Int32
	mu                       sync.Mutex
	answered                 map[string]*httptest.ResponseRecorder
}

func aWayToThe(t *testing.T, w *peerAgent) *aWayTo {
	t.Helper()
	target, err := url.Parse(w.base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	a := &aWayTo{answered: map[string]*httptest.ResponseRecorder{}}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if !strings.HasPrefix(req.URL.Path, "/api/") {
			req.URL.Path = "/api" + req.URL.Path
		}
		if a.noTip.Load() && strings.HasSuffix(req.URL.Path, "/tip") {
			http.Error(rw, "not answered", http.StatusServiceUnavailable)
			return
		}
		if strings.Contains(req.URL.Path, "/witness/ksn/") {
			a.notices.Add(1)
		}
		if strings.HasSuffix(req.URL.Path, "/tip") {
			n := a.tips.Add(1)
			if a.beforeATip != nil {
				a.beforeATip(n)
			}
			if a.losesTips.Add(-1) >= 0 {
				http.Error(rw, "lost", http.StatusServiceUnavailable)
				return
			}
		}
		if parts := strings.Split(req.URL.Path, "/"); len(parts) > 2 && parts[len(parts)-2] == "kel" {
			if a.noLog.Load() {
				http.Error(rw, "not answered", http.StatusServiceUnavailable)
				return
			}
			if a.logOf != nil {
				other, _ := url.Parse(a.logOf.base)
				httputil.NewSingleHostReverseProxy(other).ServeHTTP(rw, req)
				return
			}
		}
		body, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(strings.NewReader(string(body)))
		read := req.Method == http.MethodGet
		a.mu.Lock()
		answer := a.answered[req.URL.Path]
		a.mu.Unlock()
		if !read || !a.earlier.Load() || answer == nil {
			answer = httptest.NewRecorder()
			proxy.ServeHTTP(answer, req)
			if read && !a.earlier.Load() {
				a.mu.Lock()
				a.answered[req.URL.Path] = answer
				a.mu.Unlock()
			}
		}
		for k, v := range answer.Header() {
			rw.Header()[k] = v
		}
		rw.WriteHeader(answer.Code)
		_, _ = rw.Write(answer.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	a.url = srv.URL
	return a
}

// aBackedUpPerson is a person's identity naming three witnesses, two of which
// must receipt, and an archive of it made at its founding. Two witnesses hold
// any event signed after the archive (signsAfterTheBackup), and the third does
// not.
type aBackedUpPerson struct {
	*CoreServer
	aid       string
	witnesses [3]*peerAgent
	archive   []byte
}

func aPersonBackedUpAtTheirFounding(t *testing.T) *aBackedUpPerson {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	p := &aBackedUpPerson{}
	for i := range p.witnesses {
		p.witnesses[i] = startPeer(t, fmt.Sprintf("witness %d", i))
	}
	p.CoreServer = aPersonNaming(t, 2, nil, p.witnesses[0], p.witnesses[1], p.witnesses[2])
	p.aid = p.thisIdentityAgentsIdentifier()
	p.archive = aPersonsArchive(t, p.CoreServer)
	return p
}

// signsAfterTheBackup makes one more event, which the first two witnesses take,
// and returns its digest.
func (p *aBackedUpPerson) signsAfterTheBackup(t *testing.T, rotation bool) string {
	t.Helper()
	if rotation {
		rotatesAndBobTakesIt(t, p.CoreServer, p.witnesses[0])
	} else {
		raw, sig := interacts(t, p.CoreServer, "made after the backup")
		if err := p.witnesses[0].takes(t, p.aid, raw, sig); err != nil {
			t.Fatal(err)
		}
	}
	events, _ := p.DataStore.GetEvents(p.aid)
	last := events[len(events)-1]
	raw, _ := base64.StdEncoding.DecodeString(last.RawBytesB64)
	if err := p.witnesses[1].takes(t, p.aid, raw, last.ControllerSignatures()[0]); err != nil {
		t.Fatal(err)
	}
	return witnessDigest(last)
}

// readBefore has a reader read the log through way, so that way has an earlier
// answer to give.
func (p *aBackedUpPerson) readBefore(t *testing.T, w *peerAgent, way *aWayTo) {
	t.Helper()
	pointThePoolAt(t, map[*peerAgent]string{w: way.url})
	events, _ := p.DataStore.GetEvents(p.aid)
	witness.ReadWitnessCopies(nil, witness.BootstrapPool(), p.aid, ownLogForVerification(events), []string{w.witnessKey})
	if len(way.answered) < 3 {
		t.Fatalf("the witness answered %d reads before, so there is no earlier answer to give", len(way.answered))
	}
}

// waitsForTheHistory is whether an activation's answer is that too few
// witnesses answered holding the log.
func waitsForTheHistory(w *httptest.ResponseRecorder) bool {
	var body struct {
		Waiting recovery.WaitingForWitnesses `json:"waiting_for"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code == http.StatusServiceUnavailable && body.Waiting.For == "history"
}

// An answer a witness gave before the identity's newest event is not its answer
// now. A restore given one waits and writes nothing, and once the witness
// itself is read, the same restore takes up the event.
func TestARestoreDoesNotCountAnEarlierAnswerOfAWitness(t *testing.T) {
	for name, rotation := range map[string]bool{"before an interaction": false, "before a rotation": true} {
		t.Run(name, func(t *testing.T) {
			p := aPersonBackedUpAtTheirFounding(t)
			takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
			way := aWayToThe(t, p.witnesses[0])
			p.readBefore(t, p.witnesses[0], way)
			newest := p.signsAfterTheBackup(t, rotation)

			way.earlier.Store(true)
			restored := aFreshPersonsDevice(t)
			pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: unreachable(t),
				p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
			if w := restoreThrough(t, restored, p.archive, sealTestMnemonic); !waitsForTheHistory(w) {
				t.Fatalf("an earlier answer was counted: %d %s", w.Code, w.Body)
			}
			theStoreIsEmpty(t, restored)

			way.earlier.Store(false)
			pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: frontOf(t, p.witnesses[1]).url,
				p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
			if w := activateAgain(t, restored, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("with every witness read, the restore does not finish: %d %s", w.Code, w.Body)
			}
			events, _ := restored.DataStore.GetEvents(p.aid)
			if len(events) < 2 || witnessDigest(events[1]) != newest {
				t.Fatal("the restore did not take up the event made after the backup")
			}
		})
	}
}

// A witness that said it held nothing, before it took the founding, is not one
// that says so now: the founding is not taken for one no witness holds.
func TestARestoreDoesNotCountAnEarlierAnswerThatNothingWasHeld(t *testing.T) {
	p := aPersonBackedUpAtTheirFounding(t)
	pool := map[*peerAgent]string{p.witnesses[2]: unreachable(t)}
	var ways []*aWayTo
	for _, w := range p.witnesses[:2] {
		way := aWayToThe(t, w)
		p.readBefore(t, w, way)
		ways, pool[w] = append(ways, way), way.url
	}
	takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
	p.signsAfterTheBackup(t, false)
	for _, way := range ways {
		way.earlier.Store(true)
	}
	restored := aFreshPersonsDevice(t)
	pointThePoolAt(t, pool)
	if w := restoreThrough(t, restored, p.archive, sealTestMnemonic); !waitsForTheHistory(w) {
		t.Fatalf("earlier answers that nothing was held were counted: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}

// Which of an identity's three witnesses are out of reach decides whether a
// restore reads its history, and nothing else does: with any one of them out of
// reach it goes on, and with two it waits. That is so where the witnesses hold
// the founding alone, where two of them hold more, and where none has taken the
// founding yet.
func TestARestoreGoesOnWithAWitnessOutOfReach(t *testing.T) {
	for name, holding := range map[string]func(t *testing.T, p *aBackedUpPerson) int{
		"holding the founding": func(t *testing.T, p *aBackedUpPerson) int {
			takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
			return 0
		},
		"holding an interaction more": func(t *testing.T, p *aBackedUpPerson) int {
			takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
			p.signsAfterTheBackup(t, false)
			return 1
		},
		"holding nothing yet": func(t *testing.T, p *aBackedUpPerson) int { return 0 },
	} {
		t.Run(name, func(t *testing.T) {
			p := aPersonBackedUpAtTheirFounding(t)
			archived, _ := p.DataStore.GetEvents(p.aid)
			more := holding(t, p)
			for out := 0; out < 1<<len(p.witnesses); out++ {
				pool, away := map[*peerAgent]string{}, 0
				for i, w := range p.witnesses {
					if pool[w] = frontOf(t, w).url; out&(1<<i) != 0 {
						pool[w], away = unreachable(t), away+1
					}
				}
				pointThePoolAt(t, pool)
				reader := &CoreServer{}
				got, err := reader.takeTheWitnessedLog(p.aid, archived, nil, nil)
				var waiting *recovery.ErrWaitingForWitnesses
				switch {
				case away <= 1 && err != nil:
					t.Errorf("with witnesses %03b out of reach, the restore does not go on: %v", out, err)
				case away <= 1 && len(got.beyond) != more:
					t.Errorf("with witnesses %03b out of reach, %d events were found beyond the backup, want %d", out, len(got.beyond), more)
				case away > 1 && !errors.As(err, &waiting):
					t.Errorf("with witnesses %03b out of reach, the restore does not wait: %v", out, err)
				}
			}
		})
	}
}

// What a witness did not confirm still shows what the identity signed. Of two
// witnesses, one of which is enough, the one that holds the newest event
// answers everything but its tip: the restore takes up the event it shows, and
// does not go on as if nothing more were held.
func TestAnUnconfirmedCopyStillShowsWhatTheIdentitySigned(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob, carol := startPeer(t, "bob"), startPeer(t, "carol")
	person := aPersonNaming(t, 2, nil, bob, carol)
	takesTheFounding(t, person, bob, carol)
	aid := person.thisIdentityAgentsIdentifier()
	founding, _ := person.DataStore.GetEvents(aid)
	way := aWayToThe(t, bob)
	way.noTip.Store(true)
	pointThePoolAt(t, map[*peerAgent]string{bob: way.url, carol: frontOf(t, carol).url})

	raw, sig := interacts(t, person, "made after the backup")
	if err := bob.takes(t, aid, raw, sig); err != nil {
		t.Fatal(err)
	}
	reader := &CoreServer{}
	if got, err := reader.takeTheWitnessedLog(aid, founding, nil, nil); err != nil || len(got.beyond) != 1 {
		t.Fatalf("the event only an unconfirmed copy holds was passed over: %+v %v", got, err)
	}
}

// twoWitnessesAndARotation is an identity naming two witnesses, both of which
// must receipt, its founding held by both and a rotation held by the first, and
// also by the second where both is set.
func twoWitnessesAndARotation(t *testing.T, both bool) (person *CoreServer, bob, carol *peerAgent, events []store.EventRecord) {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob, carol = startPeer(t, "bob"), startPeer(t, "carol")
	person = aPersonNaming(t, 2, nil, bob, carol)
	takesTheFounding(t, person, bob, carol)
	rotatesAndBobTakesIt(t, person, bob)
	aid := person.thisIdentityAgentsIdentifier()
	events, _ = person.DataStore.GetEvents(aid)
	if both {
		raw, _ := base64.StdEncoding.DecodeString(events[1].RawBytesB64)
		if err := carol.takes(t, aid, raw, events[1].ControllerSignatures()[0]); err != nil {
			t.Fatal(err)
		}
	}
	return person, bob, carol, events
}

// A witness is counted as holding a rotation only where it confirms it: not by
// a copy it did not confirm at all, and not by one that goes beyond the event
// it did confirm. The restore waits, and goes on once it does.
func TestARotationIsCountedOnlyForTheWitnessesThatConfirmIt(t *testing.T) {
	for name, set := range map[string]struct {
		both bool
		way  func(w *aWayTo, bob *peerAgent)
	}{
		"a copy it did not confirm":              {true, func(w *aWayTo, _ *peerAgent) { w.noTip.Store(true) }},
		"a copy that goes beyond what it stated": {false, func(w *aWayTo, bob *peerAgent) { w.logOf = bob }},
	} {
		t.Run(name, func(t *testing.T) {
			person, bob, carol, events := twoWitnessesAndARotation(t, set.both)
			aid := person.thisIdentityAgentsIdentifier()
			way := aWayToThe(t, carol)
			set.way(way, bob)
			pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url, carol: way.url})
			reader := &CoreServer{}
			var waiting *recovery.ErrWaitingForWitnesses
			if got, err := reader.takeTheWitnessedLog(aid, events[:1], nil, nil); !errors.As(err, &waiting) {
				t.Fatalf("the rotation was taken as held by both: %+v %v", got, err)
			}
			if !set.both {
				raw, _ := base64.StdEncoding.DecodeString(events[1].RawBytesB64)
				if err := carol.takes(t, aid, raw, events[1].ControllerSignatures()[0]); err != nil {
					t.Fatal(err)
				}
			}
			pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url, carol: frontOf(t, carol).url})
			if got, err := reader.takeTheWitnessedLog(aid, events[:1], nil, nil); err != nil || len(got.beyond) != 1 {
				t.Fatalf("confirmed by both, the rotation was not taken up: %+v %v", got, err)
			}
		})
	}
}

// Abandoning an earlier rotation counts a witness only where the copy it serves
// holds the event it confirmed, and that event is not before the one the earlier
// rotation follows.
func TestAbandoningCountsOnlyACopyThatIsTheOneConfirmed(t *testing.T) {
	person, bob, carol, events := twoWitnessesAndARotation(t, false)
	aid := person.thisIdentityAgentsIdentifier()
	at := func(n int) anEstablishmentEvent {
		raw, _ := base64.StdEncoding.DecodeString(events[n].RawBytesB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		return establishmentOf(ev)
	}
	for name, c := range map[string]struct {
		asked, served, away *peerAgent
		from                int
	}{
		"stops short of its newest event": {bob, carol, carol, 0},
		"goes beyond its newest event":    {carol, bob, bob, 1},
	} {
		way := aWayToThe(t, c.asked)
		way.logOf = c.served
		pointThePoolAt(t, map[*peerAgent]string{c.asked: way.url, c.away: unreachable(t)})
		if why, _ := (&CoreServer{}).noLaterEstablishmentWitnessed(aid, ownLogForVerification(events[:c.from+1]), at(c.from)); !strings.Contains(why, "too few") {
			t.Errorf("a copy that %s was answered %q, want too few", name, why)
		}
	}
}

// A witness is asked once where its first answer is whole, whether it holds the
// log or holds nothing, so that restoring again soon stays within what it
// answers one caller.
func TestAWitnessWhoseAnswerIsWholeIsAskedOnce(t *testing.T) {
	p := aPersonBackedUpAtTheirFounding(t)
	founding, _ := p.DataStore.GetEvents(p.aid)
	for _, holding := range []string{"nothing", "the founding"} {
		if holding != "nothing" {
			takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
		}
		way := aWayToThe(t, p.witnesses[0])
		pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: frontOf(t, p.witnesses[1]).url,
			p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
		if _, err := (&CoreServer{}).takeTheWitnessedLog(p.aid, founding, nil, nil); err != nil {
			t.Fatal(err)
		}
		if notices, tips := way.notices.Load(), way.tips.Load(); notices != 1 || tips != 1 {
			t.Errorf("a witness holding %s was asked for its notice %d times and its tip %d times, want once each", holding, notices, tips)
		}
	}
}

// A founding is taken for one no witness has yet only where no witness states
// that it holds it, and never to admit a machine.
func TestAFoundingIsTakenForUntakenOnlyWhereNoWitnessHoldsIt(t *testing.T) {
	p := aPersonBackedUpAtTheirFounding(t)
	founding, _ := p.DataStore.GetEvents(p.aid)
	way := aWayToThe(t, p.witnesses[0])
	way.noLog.Store(true)
	pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: frontOf(t, p.witnesses[1]).url,
		p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
	reader := &CoreServer{}
	if _, err := reader.takeTheWitnessedLog(p.aid, founding, nil, nil); err != nil {
		t.Fatalf("a founding no witness has taken is not restored: %v", err)
	}
	if _, err := reader.witnessedBeyondForAdmission(p.aid, founding); err == nil {
		t.Fatal("a machine was admitted on witnesses that hold nothing")
	}
	// It states an event the reader does not hold, and its log does not come.
	takesTheFounding(t, p.CoreServer, p.witnesses[0])
	raw, sig := interacts(t, p.CoreServer, "made after the backup")
	if err := p.witnesses[0].takes(t, p.aid, raw, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.takeTheWitnessedLog(p.aid, founding, nil, nil); err == nil {
		t.Fatal("a founding a witness states it holds was taken for one no witness has")
	}
}

// One answer lost on the way does not keep a witness from counting: its tip is
// asked for again, and where its log does not come at all, a tip that confirms
// an event of the log presented says as much.
func TestALostAnswerDoesNotKeepAWitnessFromCounting(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonNaming(t, 1, nil, bob)
	takesTheFounding(t, person, bob)
	aid := person.thisIdentityAgentsIdentifier()
	founding, _ := person.DataStore.GetEvents(aid)
	way := aWayToThe(t, bob)
	pointThePoolAt(t, map[*peerAgent]string{bob: way.url})
	reader := &CoreServer{}
	way.losesTips.Store(2) // at both paths a witness may be mounted at
	if _, err := reader.takeTheWitnessedLog(aid, founding, nil, nil); err != nil || way.losesTips.Load() >= 0 {
		t.Fatalf("one lost tip kept the witness from counting: %v", err)
	}
	way.noLog.Store(true)
	if _, err := reader.takeTheWitnessedLog(aid, founding, nil, nil); err != nil {
		t.Fatalf("a witness that confirmed the log presented did not count without its copy: %v", err)
	}
}

// An earlier copy of a witness, passed on by somebody else, stops no machine
// being admitted: the log kept here holds the rotation that superseded what the
// copy holds, and the other witnesses confirm it.
func TestAnEarlierCopyStopsNoAdmission(t *testing.T) {
	p := aPersonBackedUpAtTheirFounding(t)
	takesTheFounding(t, p.CoreServer, p.witnesses[:]...)
	founding, _ := p.DataStore.GetEvents(p.aid)
	raw, sig := interacts(t, p.CoreServer, "superseded")
	for _, w := range p.witnesses {
		if err := w.takes(t, p.aid, raw, sig); err != nil {
			t.Fatal(err)
		}
	}
	way := aWayToThe(t, p.witnesses[0])
	p.readBefore(t, p.witnesses[0], way)
	way.earlier.Store(true)
	// The same identity, rotated from its founding.
	twin := aPersonNaming(t, 2, nil, p.witnesses[0], p.witnesses[1], p.witnesses[2])
	if twin.thisIdentityAgentsIdentifier() != p.aid {
		t.Fatal("the twin is another identity, so this proves nothing")
	}
	rotatesAndBobTakesIt(t, twin, p.witnesses[1])
	kept, _ := twin.DataStore.GetEvents(p.aid)
	rotation, _ := base64.StdEncoding.DecodeString(kept[1].RawBytesB64)
	if err := p.witnesses[2].takes(t, p.aid, rotation, kept[1].ControllerSignatures()[0]); err != nil {
		t.Fatal(err)
	}
	pointThePoolAt(t, map[*peerAgent]string{p.witnesses[0]: way.url, p.witnesses[1]: frontOf(t, p.witnesses[1]).url,
		p.witnesses[2]: frontOf(t, p.witnesses[2]).url})
	if _, err := (&CoreServer{}).witnessedBeyondForAdmission(p.aid, kept); err != nil {
		t.Fatalf("an earlier copy of one witness stopped a machine being admitted (%d events at founding): %v", len(founding), err)
	}
}

// A witness that takes events while it is being read is asked again, so it
// counts, and with those events.
func TestAWitnessThatTakesEventsWhileItIsReadStillCounts(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonNaming(t, 1, nil, bob)
	takesTheFounding(t, person, bob)
	aid := person.thisIdentityAgentsIdentifier()
	founding, _ := person.DataStore.GetEvents(aid)
	way := aWayToThe(t, bob)
	way.beforeATip = func(n int32) {
		if n <= 2 {
			raw, sig := interacts(t, person, fmt.Sprint("made while it is read ", n))
			if err := bob.takes(t, aid, raw, sig); err != nil {
				t.Error(err)
			}
		}
	}
	pointThePoolAt(t, map[*peerAgent]string{bob: way.url})
	if got, err := (&CoreServer{}).takeTheWitnessedLog(aid, founding, nil, nil); err != nil || len(got.beyond) != 2 {
		t.Fatalf("a witness that took events while it was read did not count: %+v %v", got, err)
	}
}

// Every reader of a witnessed log that decides what an identity's owner, its
// device or its machine does next counts only what a witness confirms now: each
// refuses where the one witness answers everything but its tip, and goes on
// where it answers that too.
func TestEveryReaderOfTheWitnessedLogCountsOnlyWhatAWitnessConfirmsNow(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonNaming(t, 1, nil, bob)
	takesTheFounding(t, person, bob)
	aid := person.thisIdentityAgentsIdentifier()
	held, _ := person.DataStore.GetEvents(aid)
	records := ownLogForVerification(held)
	raw, _ := base64.StdEncoding.DecodeString(held[0].RawBytesB64)
	icp, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	way := aWayToThe(t, bob)
	pointThePoolAt(t, map[*peerAgent]string{bob: way.url})
	reader := &CoreServer{}
	for name, read := range map[string]func() error{
		"an owner's device approving or signing a restore": func() error {
			_, err := reader.readTheWitnessedLog(aid, records, 1, len(records))
			return err
		},
		"a restore": func() error {
			_, err := reader.takeTheWitnessedLog(aid, held, nil, nil)
			return err
		},
		"a machine that takes another's place": func() error {
			if _, why, _, _ := reader.theWholeLogOf(aid, records); why != "" {
				return errors.New(why)
			}
			return nil
		},
		"a machine asking whether its key is still listed": func() error {
			_, err := reader.witnessedBeyond(aid, held)
			return err
		},
		"a machine admitting another": func() error {
			_, err := reader.witnessedBeyondForAdmission(aid, held)
			return err
		},
		"an owner's device abandoning an earlier rotation": func() error {
			if why, _ := reader.noLaterEstablishmentWitnessed(aid, records, establishmentOf(icp)); why != "" {
				return errors.New(why)
			}
			return nil
		},
	} {
		way.noTip.Store(false)
		if err := read(); err != nil {
			t.Errorf("%s does not go on where the witness confirms what it holds: %v", name, err)
		}
		way.noTip.Store(true)
		if err := read(); err == nil {
			t.Errorf("%s counts a witness that did not confirm what it holds", name)
		}
	}
}
