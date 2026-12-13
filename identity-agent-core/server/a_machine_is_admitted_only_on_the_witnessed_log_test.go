package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"identity-agent-core/keriengine"
	"identity-agent-core/store"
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
	was := witnessClock
	witnessClock = func() time.Time { return now }
	t.Cleanup(func() { witnessClock = was })

	if err := w.askedOf(t, s); !errors.Is(err, unreachable) {
		t.Fatalf("a machine was admitted, or refused for another reason, while the witnesses could not be read: %v", err)
	}
	fail = false
	if err := w.askedOf(t, s); !errors.Is(err, unreachable) {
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
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "witnesses") || asked != 1 {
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
