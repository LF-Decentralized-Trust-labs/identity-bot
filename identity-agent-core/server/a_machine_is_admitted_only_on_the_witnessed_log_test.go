package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/keriengine"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// anEarlierCopy is the data w's Identity Agent holds now, copied to a
// directory of its own.
func anEarlierCopy(t *testing.T, w *controllerWorld) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(w.s.DataDir)); err != nil {
		t.Fatalf("copying the data: %v", err)
	}
	return dir
}

// startedOn is an Identity Agent started over the data in dir, the way a
// start loads it, whose witnesses hold the key log witnessed.
func startedOn(t *testing.T, w *controllerWorld, dir string, witnessed func() ([]store.EventRecord, error)) *CoreServer {
	t.Helper()
	ds, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ds.Close() })
	s := &CoreServer{kind: w.s.kind, localOwnerSecret: testOwnerSecret, DataDir: dir, DataStore: ds, EventHub: NewEventHub()}
	endsItsBackgroundWork(t, s)
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatalf("loading the key log: %v", err)
	}
	s.witnessedBeyondFor = func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		all, err := witnessed()
		if err != nil {
			return nil, err
		}
		if len(all) <= len(held) {
			return nil, nil
		}
		return ownLogForVerification(all[len(held):]), nil
	}
	return s
}

// askedOf is whether s admits a request w's machine signs now.
func (w *controllerWorld) askedOf(t *testing.T, s *CoreServer) error {
	t.Helper()
	resetSeenSignatures(t)
	r := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/people/me/conversations", "", w.ctlSeed, "", time.Time{})
	_, _, err := s.theControllerBehind(r)
	return err
}

// A machine that was removed stays removed where this Identity Agent starts
// on a copy of its data made before the removal: its witnesses hold the
// interaction that anchors the revocation of the machine's grant, the start
// takes it in, and the machine is refused and no longer listed.
func TestAMachineRemovedStaysRemovedOnAnEarlierCopyOfTheData(t *testing.T) {
	w := newControllerWorld(t)
	if err := w.askedOf(t, w.s); err != nil {
		t.Fatalf("a machine whose grant stands is not admitted: %v", err)
	}
	g, _, _ := w.s.controllers().Get(w.ctlAID)
	earlier := anEarlierCopy(t, w)

	if err := w.s.revokeController(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(t, w.s, g.CredentialSAID); got != "revoked" {
		t.Fatalf("removing the machine left its grant %q in the registry", got)
	}
	if err := w.askedOf(t, w.s); err == nil {
		t.Fatal("a removed machine is admitted")
	}
	aid := w.s.thisIdentityAgentsIdentifier()
	witnessed := func() ([]store.EventRecord, error) { return w.s.DataStore.GetEvents(aid) }

	old := startedOn(t, w, earlier, witnessed)
	if _, had, _ := old.controllers().Get(w.ctlAID); !had {
		t.Fatal("the earlier copy does not list the machine, so this proves nothing")
	}
	before, _ := old.DataStore.GetEvents(aid)
	err := w.askedOf(t, old)
	if err == nil {
		t.Fatal("a removed machine is admitted by an Identity Agent started on data from before it was removed")
	}
	if !strings.Contains(err.Error(), "not authorised") {
		t.Fatalf("refused, but not as a machine that is not authorised: %v", err)
	}
	if _, had, _ := old.controllers().Get(w.ctlAID); had {
		t.Fatal("the removed machine is still listed")
	}
	if rec, _ := old.DataStore.GetCredential(g.CredentialSAID); rec == nil || rec.Status != "revoked" {
		t.Fatalf("the grant the witnessed log revokes is not recorded as revoked: %+v", rec)
	}
	after, _ := old.DataStore.GetEvents(aid)
	all, _ := witnessed()
	if len(after) != len(all) || len(after) <= len(before) {
		t.Fatalf("the key log kept holds %d events, was %d, and its witnesses hold %d", len(after), len(before), len(all))
	}
	// Its record put back in the file authorises nothing: the grant it names
	// is revoked in the registry kept here.
	if err := old.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	if err := old.thisMachinesGrantStands(g); err == nil || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("a machine whose record was put back after its grant was revoked: %v", err)
	}
}

// Where the identity's witnesses cannot be read, no machine is admitted, and
// one is again once they can be and hold nothing more.
func TestNoMachineIsAdmittedUntilTheWitnessedLogIsRead(t *testing.T) {
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	unreachable := errors.New("too few witnesses answered")
	fail := true
	s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		if fail {
			return nil, unreachable
		}
		return w.s.DataStore.GetEvents(aid)
	})
	now := time.Now()
	setFor(t, witnessClock, func() time.Time { return now })

	if err := w.askedOf(t, s); !errors.As(err, new(aGrantNotRead)) || !strings.Contains(err.Error(), unreachable.Error()) {
		t.Fatalf("a machine was admitted, or refused for another reason, while the witnesses could not be read: %v", err)
	}
	fail = false
	if err := w.askedOf(t, s); !errors.As(err, new(aGrantNotRead)) || !strings.Contains(err.Error(), unreachable.Error()) {
		t.Fatalf("the witnesses were asked again at once: %v", err)
	}
	now = now.Add(levelRetryEvery)
	if err := w.askedOf(t, s); err != nil {
		t.Fatalf("a machine whose grant stands is refused once the witnessed log is read: %v", err)
	}
}

// A request nobody proved they signed does not make this Identity Agent ask
// its witnesses, and learns nothing of why: somebody who names a machine that
// is granted, and is not that machine, is refused through the route as they
// always were.
func TestAnUnprovenRequestLearnsNothingOfTheWitnessedLog(t *testing.T) {
	w := newControllerWorld(t)
	asked := 0
	s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		asked++
		return nil, errors.New("too few witnesses answered")
	})
	resetSeenSignatures(t)
	somebodyElse := make([]byte, len(w.ctlSeed))
	copy(somebodyElse, w.ctlSeed)
	somebodyElse[0] ^= 0xff
	r := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/people/me/conversations", "", somebodyElse, "", time.Time{})
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("a request naming a machine it did not sign as was answered %d %s", rec.Code, rec.Body.String())
	}
	if asked != 0 || strings.Contains(rec.Body.String(), "witness") {
		t.Fatalf("an unproven request made the witnesses be asked (%d) or was told of them: %s", asked, rec.Body.String())
	}

	// The machine itself, through the same route, is told why.
	resetSeenSignatures(t)
	rec = httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/people/me/conversations", "", w.ctlSeed, "", time.Time{}))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "witnesses") || asked != 1 {
		t.Fatalf("the machine itself was answered %d %s, with the witnesses asked %d time(s)", rec.Code, rec.Body.String(), asked)
	}
}

// Where the identity's key is on another device: a machine that waited for
// its grant when the copy was made, was granted on the device since and then
// removed, is removed here once what the device signed is taken up, whether
// the request that waited here for the grant is still open or has expired.
func TestAMachineGrantedAndRemovedSinceTheCopyIsRemovedWhereTheKeyIsElsewhere(t *testing.T) {
	for name, expired := range map[string]bool{"the request still open": false, "the request expired": true} {
		t.Run(name, func(t *testing.T) {
			c := newTwoCores(t)
			a := grantFor(5, GradeEnrolled)
			if rec := c.requester.pairMachine(t, a); rec.Code != http.StatusOK {
				t.Fatalf("pairing: %d %s", rec.Code, rec.Body.String())
			}
			earlier := t.TempDir()
			if err := os.CopyFS(earlier, os.DirFS(c.dir)); err != nil {
				t.Fatal(err)
			}
			c.signAll(t)
			if !c.machineGranted(t, a) {
				t.Fatal("the machine was not granted")
			}
			if err := c.requester.s.revokeController(a.ControllerAID); err != nil {
				t.Fatal(err)
			}
			c.signAll(t)
			c.signedAndWithdrawn(t, a.ControllerAID)

			c.dir = earlier
			old := c.openRequester(t)
			t.Cleanup(func() { old.DataStore.Close() })
			if g, had, _ := old.controllers().Get(a.ControllerAID); !had || g.CredentialSAID != "" {
				t.Fatalf("the earlier copy does not hold the machine waiting for its grant, so this proves nothing: %+v", g)
			}
			if expired {
				if _, err := recordDB(t, old).Exec(`UPDATE signing_requests SET expires_at = ?`,
					time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)); err != nil {
					t.Fatal(err)
				}
			}
			old.tick()
			if g, had, _ := old.controllers().Get(a.ControllerAID); had {
				t.Fatalf("a machine granted and removed since the copy is still listed: %+v", g)
			}
			creds, _ := old.DataStore.GetCredentials()
			found := false
			for _, cr := range creds {
				if cr.HolderAID == a.ControllerAID {
					found = true
					if cr.Status != "revoked" {
						t.Fatalf("the machine's grant is %q, not revoked", cr.Status)
					}
				}
			}
			if !found {
				t.Fatal("the grant the device signed was not taken up")
			}
		})
	}
}

// The witnessed removal may reach an earlier copy before any machine asks, by
// the routes the owner adds a key event through. The log is then level, so the
// removal is recorded as the event is added.
func TestAMachineRemovedStaysRemovedWhereTheOwnerAddsTheRemovalToAnEarlierCopy(t *testing.T) {
	for path, body := range map[string]func(store.EventRecord) any{
		"/api/events/commit": func(ev store.EventRecord) any {
			return map[string]any{"raw_b64": ev.RawBytesB64, "sigs": ev.ControllerSignatures()}
		},
		"/api/store/event": func(ev store.EventRecord) any { return ev },
	} {
		t.Run(path, func(t *testing.T) {
			w := newControllerWorld(t)
			earlier := anEarlierCopy(t, w)
			if err := w.s.revokeController(w.ctlAID); err != nil {
				t.Fatal(err)
			}
			aid := w.s.thisIdentityAgentsIdentifier()
			all, _ := w.s.DataStore.GetEvents(aid)
			old := startedOn(t, w, earlier, func() ([]store.EventRecord, error) { return all, nil })
			before, _ := old.DataStore.GetEvents(aid)
			if len(before) >= len(all) {
				t.Fatal("the earlier copy lacks nothing, so this proves nothing")
			}
			for _, ev := range all[len(before):] {
				b, _ := json.Marshal(body(ev))
				rec := httptest.NewRecorder()
				old.buildRouter().ServeHTTP(rec, local("POST", path, string(b)))
				if rec.Code != http.StatusCreated {
					t.Fatalf("the owner's event was answered %d %s", rec.Code, rec.Body)
				}
			}
			// Before any machine asks: it is the adding that removes it.
			if _, had, _ := old.controllers().Get(w.ctlAID); had {
				t.Fatal("the removed machine is still listed")
			}
			if err := w.askedOf(t, old); err == nil {
				t.Fatal("a removed machine is admitted once the owner added its removal")
			}
		})
	}
}

// A witness that is a contact, and is listed in no registry, is asked where
// this Identity Agent sends it key events.
func TestAContactThatWitnessesTheIdentityIsAskedForItsLog(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
	w := aWitnessedOwnLog(t)
	w.witnessTakes(t, w.s, w.signs(t, w.s, "EAnchored"))
	if err := w.s.theLogKeptHereIsLevel(); err != nil {
		t.Fatalf("the contact that witnesses the identity holds its log and was not read: %v", err)
	}
}

// An event signed here while the witnesses are read, which they hold by then,
// is passed over and refuses no machine.
func TestAnEventSignedWhileTheWitnessesAreReadRefusesNoMachine(t *testing.T) {
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	s := startedOn(t, w, anEarlierCopy(t, w), nil)
	s.witnessedBeyondFor = func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		interacts(t, s, "EMeanwhile")
		events, err := s.DataStore.GetEvents(aid)
		return ownLogForVerification(events[len(held):]), err
	}
	if err := w.askedOf(t, s); err != nil {
		t.Fatalf("a machine whose grant stands is refused: %v", err)
	}
}

// An identity handed over to several owners has no one key in force, so no
// single device signs for it. That refuses no machine by itself.
func TestAHandedOverIdentityLevelWithItsWitnessesIsLevel(t *testing.T) {
	h := handOverBox(t, false)
	if h.rot2Code != http.StatusCreated {
		t.Fatal(h.rot2Out)
	}
	if err := h.s.markHandedOver(h.aid); err != nil {
		t.Fatal(err)
	}
	h.s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) { return nil, nil }
	if err := h.s.theLogKeptHereIsLevel(); err != nil {
		t.Fatal(err)
	}
}

// A machine listed with no grant when the copy was made, granted since and
// then removed: the log taken up revokes a grant the copy has no record of, so
// every machine whose row names no grant is removed, and one that names its
// own stays.
func TestAMachineGrantedOnlySinceTheCopyAndRemovedIsRemoved(t *testing.T) {
	w := newControllerWorld(t)
	other := w.ctlAID
	m := grantFor(9, GradeEnrolled)
	if _, err := w.s.controllers().Grant(m, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	earlier := anEarlierCopy(t, w)
	if g, err := w.s.grantController(m, time.Now().UTC(), coretypes.Authority{}); err != nil || g.CredentialSAID == "" {
		t.Fatalf("the machine was not granted: %+v %v", g, err)
	}
	if err := w.s.revokeController(m.ControllerAID); err != nil {
		t.Fatal(err)
	}
	id := w.s.thisIdentityAgentsIdentifier()
	old := startedOn(t, w, earlier, func() ([]store.EventRecord, error) { return w.s.DataStore.GetEvents(id) })
	if _, had, _ := old.controllers().Get(m.ControllerAID); !had {
		t.Fatal("the earlier copy does not list the machine, so this proves nothing")
	}
	if err := old.theLogKeptHereIsLevel(); err != nil {
		t.Fatal(err)
	}
	if _, had, _ := old.controllers().Get(m.ControllerAID); had {
		t.Fatal("the removed machine is still listed")
	}
	if _, had, _ := old.controllers().Get(other); !had {
		t.Fatal("a machine whose own grant stands was removed with it")
	}
}

// The same where the key is on another device and the machine's grant waited
// behind another machine's when the copy was made.
func TestAMachineWhoseGrantWaitedBehindAnotherAndWasRemovedIsRemoved(t *testing.T) {
	c := newTwoCores(t)
	a, b := grantFor(5, GradeEnrolled), grantFor(6, GradeEnrolled)
	c.requester.pairMachine(t, a)
	c.requester.pairMachine(t, b)
	earlier := t.TempDir()
	if err := os.CopyFS(earlier, os.DirFS(c.dir)); err != nil {
		t.Fatal(err)
	}
	c.signAll(t)
	if !c.machineGranted(t, a) || !c.machineGranted(t, b) {
		t.Fatal("the machines were not granted")
	}
	if err := c.requester.s.revokeController(b.ControllerAID); err != nil {
		t.Fatal(err)
	}
	c.signAll(t)
	c.signedAndWithdrawn(t, b.ControllerAID)
	id := c.requester.s.thisIdentityAgentsIdentifier()
	c.dir = earlier
	old := c.openRequester(t)
	t.Cleanup(func() { old.DataStore.Close() })
	old.witnessedBeyondFor = func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		all, err := c.device.DataStore.GetEvents(id)
		if len(all) <= len(held) {
			return nil, err
		}
		return ownLogForVerification(all[len(held):]), err
	}
	if err := old.theLogKeptHereIsLevel(); err != nil {
		t.Fatal(err)
	}
	if _, had, _ := old.controllers().Get(b.ControllerAID); had {
		t.Fatal("the removed machine is still listed")
	}
	if _, had, _ := old.controllers().Get(a.ControllerAID); !had {
		t.Fatal("the machine whose grant stands was removed with it")
	}
}

// A log that holds the removal already, kept by a version that recorded
// nothing of it, has the machine refused the next time the log is found level.
func TestARemovalKeptWithoutBeingRecordedIsRecordedAtTheNextStart(t *testing.T) {
	w := newControllerWorld(t)
	earlier := anEarlierCopy(t, w)
	if err := w.s.revokeController(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	id := w.s.thisIdentityAgentsIdentifier()
	all, _ := w.s.DataStore.GetEvents(id)
	ds, err := store.NewSQLiteStore(earlier)
	if err != nil {
		t.Fatal(err)
	}
	held, _ := ds.GetEvents(id)
	for _, ev := range all[len(held):] {
		if err := ds.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	ds.Close()
	old := startedOn(t, w, earlier, func() ([]store.EventRecord, error) { return all, nil })
	if err := w.askedOf(t, old); err == nil {
		t.Fatal("a machine whose removal the log holds is admitted")
	}
}

// A request refused while the witnesses cannot be read is spent all the same:
// sent again by whoever captured it, it is refused once they can be.
func TestARequestRefusedForTheWitnessesIsNotAdmittedWhenSentAgain(t *testing.T) {
	w := newControllerWorld(t)
	id := w.s.thisIdentityAgentsIdentifier()
	fail := true
	s := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		if fail {
			return nil, errors.New("too few witnesses answered")
		}
		return w.s.DataStore.GetEvents(id)
	})
	now := time.Now()
	setFor(t, witnessClock, func() time.Time { return now })
	resetSeenSignatures(t)
	r := asThatMachineTo(t, id, w.ctlAID, "GET", "/api/people/me/conversations", "", w.ctlSeed, "", time.Time{})
	if _, _, err := s.theControllerBehind(r.Clone(r.Context())); err == nil {
		t.Fatal("a machine was admitted while the witnesses could not be read")
	}
	fail = false
	now = now.Add(levelRetryEvery)
	if _, _, err := s.theControllerBehind(r.Clone(r.Context())); err == nil || !strings.Contains(err.Error(), "already been used") {
		t.Fatalf("the refused request, sent again: %v", err)
	}
}

// A witness signs which event is its newest and serves its log unsigned. A
// log that stops short of that event is not counted as the witness's answer.
func TestAWitnessedLogShorterThanItsSignedNoticeIsNotAnAnswer(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	real, cut := frontOf(t, w.peer).url, atomic.Int32{}
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/witness/loc/") || strings.Contains(r.URL.Path, "/event/") {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		req, _ := http.NewRequest(r.Method, real+r.URL.Path, nil)
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			rw.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var served map[string]interface{}
		if strings.Contains(r.URL.Path, "/witness/kel/") && json.Unmarshal(b, &served) == nil {
			if kel, _ := served["kel"].([]interface{}); len(kel) > 1 {
				served["kel"] = kel[:1]
				b, _ = json.Marshal(served)
				cut.Add(1)
			}
		}
		rw.WriteHeader(resp.StatusCode)
		_, _ = rw.Write(b)
	}))
	t.Cleanup(front.Close)
	second := w.aSecondCopy(t)
	w.witnessTakes(t, second, w.signs(t, second, "EAnchored"))
	pointTheBootstrapPoolAt(t, w.peer.witnessKey, front.URL)
	err := w.s.theLogKeptHereIsLevel()
	if cut.Load() == 0 {
		t.Fatal("no log was cut, so this proves nothing")
	}
	if err == nil {
		t.Fatal("the log kept here was judged level by a copy shorter than the witness's own signed notice")
	}
}

// claimsTheWitnessesKey makes a contact that is listed before the witness's say
// the witness's key is its own, and answer at its address with what answers.
func claimsTheWitnessesKey(t *testing.T, w *witnessedOwnLog, answers http.Handler) {
	t.Helper()
	claims := httptest.NewServer(answers)
	t.Cleanup(claims.Close)
	contacts, err := w.s.DataStore.GetContacts()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range contacts {
		c.Alias = "zz " + c.AID
		if err := w.s.DataStore.SaveContact(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.s.DataStore.SaveContact(store.ContactRecord{AID: "EClaimsTheKey", Alias: "!first", OobiURL: claims.URL, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	if err := w.s.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: "EClaimsTheKey", WitnessKey: w.peer.witnessKey}); err != nil {
		t.Fatal(err)
	}
	var at []string
	for _, k := range w.s.WitnessService.KnownAddresses() {
		if k.WitnessKey == w.peer.witnessKey {
			at = append(at, k.URL)
		}
	}
	if len(at) != 2 || at[0] != claims.URL {
		t.Fatalf("the key is claimed at %v, want the contact's address first and the witness's after it", at)
	}
}

// relayedFrom is what the witness answers now, its notice signed by its own
// key, to be given again later as somebody else's answer.
func relayedFrom(t *testing.T, w *witnessedOwnLog, change func(kel []interface{})) http.Handler {
	t.Helper()
	events, _ := w.s.DataStore.GetEvents(w.aid)
	proof, ok := witness.InceptionProof(ownLogForVerification(events))
	if !ok {
		t.Fatal("no inception to ask with")
	}
	get := func(route string) []byte {
		req, _ := http.NewRequest(http.MethodGet, w.peer.base+"/api"+route+w.aid, nil)
		req.Header.Set(witness.HeaderInception, proof)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the witness answered %s with %d %s", route, resp.StatusCode, b)
		}
		return b
	}
	notice, log := get("/witness/ksn/"), get("/witness/kel/")
	if change != nil {
		var served map[string]interface{}
		if err := json.Unmarshal(log, &served); err != nil {
			t.Fatal(err)
		}
		change(served["kel"].([]interface{}))
		log, _ = json.Marshal(served)
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/witness/ksn/"+w.aid):
			_, _ = rw.Write(notice)
		case strings.HasSuffix(r.URL.Path, "/witness/kel/"+w.aid):
			_, _ = rw.Write(log)
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	})
}

// A contact's word for its witness key is unchecked, and the key is public. One
// that claims the key of the contact that is the witness, and is listed first,
// neither keeps the witness from being read nor hides what it holds: not by
// answering nothing, nor by passing on the witness's own signed notice with a
// log it changed, or with the log as it stood before.
func TestAContactClaimingTheWitnessesKeyDoesNotKeepItFromBeingRead(t *testing.T) {
	for name, answers := range map[string]func(*testing.T, *witnessedOwnLog) http.Handler{
		"answering nothing": func(*testing.T, *witnessedOwnLog) http.Handler { return http.NotFoundHandler() },
		"passing on a changed log": func(t *testing.T, w *witnessedOwnLog) http.Handler {
			return relayedFrom(t, w, func(kel []interface{}) {
				for _, ev := range kel {
					delete(ev.(map[string]interface{}), "cesr_signature")
				}
			})
		},
		"passing on an earlier answer": func(t *testing.T, w *witnessedOwnLog) http.Handler { return relayedFrom(t, w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
			w := aWitnessedOwnLog(t)
			w.witnessTakes(t, w.s, w.signs(t, w.s, "EAnchored"))
			second := w.aSecondCopy(t)
			claimsTheWitnessesKey(t, w, answers(t, w))
			// Both go as far, so only what verifies tells them apart.
			events, _ := w.s.DataStore.GetEvents(w.aid)
			if _, err := w.s.witnessedBeyond(w.aid, events); err != nil {
				t.Fatalf("the witness was not read where both go as far: %v", err)
			}
			later := w.signs(t, second, "EAnchoredLater")
			w.witnessTakes(t, second, later)
			if err := w.s.theLogKeptHereIsLevel(); err != nil {
				t.Fatalf("the witness was not read: %v", err)
			}
			if kept := w.keptDigests(t, w.s); kept[len(kept)-1] != digestOfKept(t, later.RawBytesB64) {
				t.Fatal("what the witness holds beyond the log kept here was hidden")
			}
		})
	}
}

// A revocation of a grant there is no record of removes a machine waiting for
// its grant only until the log kept here has been found level, and a machine
// paired before machines were given grants whether or not it has.
func TestAnUnknownRevocationSparesAWaitingMachineOnceTheLogIsLevel(t *testing.T) {
	const pairedBefore = "EPairedBeforeGrants000000000000000000000000"
	for _, level := range []bool{false, true} {
		w := newControllerWorld(t)
		w.s.level.found.Store(level)
		if err := w.s.controllers().Put(ControllerGrant{ControllerAID: aLaptop, CredentialPending: true}); err != nil {
			t.Fatal(err)
		}
		if err := w.s.controllers().Put(ControllerGrant{ControllerAID: pairedBefore}); err != nil {
			t.Fatal(err)
		}
		seal, _ := json.Marshal(map[string]string{"i": "EAGrantNotOnRecord", "s": "1", "d": "EItsRevocation"})
		if err := w.s.recordWhatTheSealsRevoke(w.s.thisIdentityAgentsIdentifier(), []json.RawMessage{seal}); err != nil {
			t.Fatal(err)
		}
		if _, had, _ := w.s.controllers().Get(aLaptop); had != level {
			t.Fatalf("with the log found level %v, the waiting machine is listed: %v", level, had)
		}
		if _, had, _ := w.s.controllers().Get(pairedBefore); had {
			t.Fatalf("with the log found level %v, the machine paired before grants is still listed", level)
		}
	}
}

// at is the witnessing clock read as d from now, for the rest of t.
func at(t *testing.T, d time.Duration) {
	t.Helper()
	then := time.Now().Add(d)
	setFor(t, witnessClock, func() time.Time { return then })
}

// A copy of the data started before a machine was removed, and left running,
// takes up the removal its witnesses hold at a tick once its last check is
// levelRecheckAfter old, and, where its ticks are held up, before it admits a
// machine once that check is levelStandsFor old.
func TestACopyLeftRunningTakesUpARemovalTheWitnessesHold(t *testing.T) {
	for name, then := range map[string]func(t *testing.T, old *CoreServer){
		"at a tick": func(t *testing.T, old *CoreServer) {
			at(t, levelRecheckAfter.get()+time.Second)
			old.tick()
			if _, had, _ := old.controllers().Get(aLaptop); had {
				t.Fatal("the tick did not take up the removal")
			}
		},
		"with no tick": func(t *testing.T, old *CoreServer) {
			at(t, levelStandsFor.get()+time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			aid := w.s.thisIdentityAgentsIdentifier()
			old := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) { return w.s.DataStore.GetEvents(aid) })
			if err := w.askedOf(t, old); err != nil {
				t.Fatalf("the machine is not admitted before it is removed: %v", err)
			}
			if err := w.s.revokeController(w.ctlAID); err != nil {
				t.Fatal(err)
			}
			// Within the time a check stands, a tick asks nothing.
			old.tick()
			if err := w.askedOf(t, old); err != nil {
				t.Fatalf("a check that still stands was made again: %v", err)
			}
			then(t, old)
			if err := w.askedOf(t, old); err == nil {
				t.Fatal("a copy left running goes on admitting a machine removed since it started")
			}
		})
	}
}

// A check that fails once the log was found level stops every machine being
// admitted until one succeeds.
func TestAFailedCheckStopsAdmissionUntilOneSucceeds(t *testing.T) {
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	var blocked atomic.Bool
	old := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		if blocked.Load() {
			return nil, errors.New("no witness answered")
		}
		return w.s.DataStore.GetEvents(aid)
	})
	if err := w.askedOf(t, old); err != nil {
		t.Fatal(err)
	}
	blocked.Store(true)
	at(t, levelRecheckAfter.get()+time.Second)
	old.tick()
	if err := w.askedOf(t, old); err == nil {
		t.Fatal("a machine is admitted after a check that failed")
	}
	blocked.Store(false)
	at(t, levelRecheckAfter.get()+levelRetryEvery+2*time.Second)
	if err := w.askedOf(t, old); err != nil {
		t.Fatalf("the machine is not admitted once the witnesses answer again: %v", err)
	}
}

// A copy of the data whose key log already holds a revocation of a grant there
// is no record of here, kept by a version that recorded nothing of it, does not
// admit a machine paired before machines were given grants: the grant may have
// been that machine's.
func TestAMachinePairedBeforeGrantsIsRemovedWhereTheKeptLogRevokesAGrantNotOnRecord(t *testing.T) {
	w := newControllerWorld(t)
	m := grantFor(9, GradeEnrolled)
	if _, err := w.s.controllers().Grant(m, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	earlier := anEarlierCopy(t, w)
	if _, err := w.s.grantController(m, time.Now().UTC(), coretypes.Authority{}); err != nil {
		t.Fatal(err)
	}
	if err := w.s.revokeController(m.ControllerAID); err != nil {
		t.Fatal(err)
	}
	aid := w.s.thisIdentityAgentsIdentifier()
	all, _ := w.s.DataStore.GetEvents(aid)
	// What an earlier version kept: the events, and nothing of what they revoke.
	ds, err := store.NewSQLiteStore(earlier)
	if err != nil {
		t.Fatal(err)
	}
	held, _ := ds.GetEvents(aid)
	for _, ev := range all[len(held):] {
		if err := ds.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	ds.Close()
	old := startedOn(t, w, earlier, func() ([]store.EventRecord, error) { return all, nil })
	if _, had, _ := old.controllers().Get(m.ControllerAID); !had {
		t.Fatal("the earlier copy does not list the machine, so this proves nothing")
	}
	w.ctlAID = m.ControllerAID
	w.ctlSeed = make([]byte, 32)
	for i := range w.ctlSeed {
		w.ctlSeed[i] = 9 + byte(i)
	}
	if err := w.askedOf(t, old); err == nil {
		t.Fatal("a machine paired before grants is admitted where the kept log revokes a grant not on record")
	}
	if _, had, _ := old.controllers().Get(m.ControllerAID); had {
		t.Fatal("the machine paired before grants is still listed")
	}
}

// A witness counts towards a machine's admission only where it answers now: a
// signed notice of an earlier time passed on by somebody else, where the
// witness itself cannot be reached, is not its answer, and no machine is
// admitted on it.
func TestAWitnessCountsForAdmissionOnlyWhereItAnswersNow(t *testing.T) {
	for name, passedOn := range map[string]func(*testing.T, *witnessedOwnLog) http.Handler{
		"its notice and log as they stood": func(t *testing.T, w *witnessedOwnLog) http.Handler { return relayedFrom(t, w, nil) },
		"what it answers now": func(t *testing.T, w *witnessedOwnLog) http.Handler {
			front := frontOf(t, w.peer).url
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/loc/") {
					rw.WriteHeader(http.StatusNotFound)
					return
				}
				req, _ := http.NewRequest(r.Method, front+r.URL.RequestURI(), nil)
				req.Header = r.Header.Clone()
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					rw.WriteHeader(http.StatusBadGateway)
					return
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				rw.WriteHeader(resp.StatusCode)
				_, _ = rw.Write(b)
			})
		},
	} {
		live := name == "what it answers now"
		t.Run(name, func(t *testing.T) {
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
			w := aWitnessedOwnLog(t)
			w.witnessHoldsTheInception(t)
			second := w.aSecondCopy(t)
			listsTheLaptop(t, w.s)
			handler := passedOn(t, w)
			w.witnessTakes(t, second, anchorsTheRemoval(t, second))
			claimsTheWitnessesKey(t, w, handler)
			real, _ := w.s.DataStore.GetContact("EWitnessPeer")
			real.OobiURL = "http://127.0.0.1:1"
			if err := w.s.DataStore.SaveContact(*real); err != nil {
				t.Fatal(err)
			}
			err := w.s.theLogKeptHereIsLevel()
			_, listed, _ := w.s.controllers().Get(aLaptop)
			if err == nil && listed {
				t.Fatal("the log kept here is judged level on an answer the witness did not give now")
			}
			if live && (err != nil || listed) {
				t.Fatalf("the witness's own answers, passed on as they are, were not taken: err=%v, the removed machine listed: %v", err, listed)
			}
		})
	}
}

// A machine is admitted on a check that still stands while a tick makes the
// next one: only a request that needs a new check waits for the witnesses.
func TestAMachineIsNotHeldWhileATickChecksAgain(t *testing.T) {
	w := newControllerWorld(t)
	aid := w.s.thisIdentityAgentsIdentifier()
	var slow atomic.Bool
	reading := make(chan struct{}, 1)
	old := startedOn(t, w, anEarlierCopy(t, w), func() ([]store.EventRecord, error) {
		if slow.Load() {
			reading <- struct{}{}
			time.Sleep(2 * time.Second)
		}
		return w.s.DataStore.GetEvents(aid)
	})
	if err := w.askedOf(t, old); err != nil {
		t.Fatal(err)
	}
	slow.Store(true)
	at(t, levelRecheckAfter.get()+time.Second)
	done := make(chan struct{})
	go func() { defer close(done); old.tick() }()
	<-reading
	start := time.Now()
	if err := w.askedOf(t, old); err != nil {
		t.Fatalf("a machine is refused while a check that stands is made again: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a machine waited %v for a tick's check, though the last one still stands", took)
	}
	<-done
}
