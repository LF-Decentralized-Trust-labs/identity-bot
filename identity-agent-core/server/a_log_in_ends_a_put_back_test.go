package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/devicekind"
	"identity-agent-core/lockgate"
	"identity-agent-core/recovery"
)

// logsIn is a person logging in at their device, as its app asks for it.
func logsIn(s *CoreServer, nonce, secret string) (int, lockStateReply) {
	body := fmt.Sprintf(`{"profile":%q,"level":%q,"score":80,"at":%q,"nonce":%q,"secret":%q}`,
		s.lock.sess.P.ID(), authprovider.LevelVerified, time.Now().UTC().Format(time.RFC3339Nano), "a log-in of its own "+nonce, secret)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(http.MethodPost, lockUnlockPath, body))
	var reply lockStateReply
	_ = json.Unmarshal(rec.Body.Bytes(), &reply)
	return rec.Code, reply
}

// startsLoggedOut starts the device on dir, whose person had logged out, with
// its secret changed first where next is not "".
func (r *anImportedRecovery) startsLoggedOut(t *testing.T, dir, next string) *CoreServer {
	t.Helper()
	stopped, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.PersonsDevice})
	if err != nil {
		t.Fatal(err)
	}
	if next != "" {
		if err := stopped.lock.sess.ChangeSecret(itsSecret, next); err != nil {
			t.Fatal(err)
		}
	}
	if err := stopped.lock.sess.Lock(); err != nil {
		t.Fatal(err)
	}
	stopsForReal(stopped)
	s := r.startedOn(t, dir)
	if s.lock.sess.State() != lockgate.StateLocked || !s.aPutBackIsUnfinished() {
		t.Fatal("the device did not start logged out with a put-back left, so this proves nothing")
	}
	return s
}

// signsNothing fails where the device signs as an identity, or answers a
// request that would.
func signsNothing(t *testing.T, s *CoreServer, when string) {
	t.Helper()
	if err := s.keyCanSign(); err == nil {
		t.Errorf("%s it signs as the recovered identity", when)
	}
	for _, path := range []string{"/api/contacts", "/api/identity/proof"} {
		rec := answers(s, http.MethodGet, path)
		if rec.Code != http.StatusConflict || codeOfTheAnswer(rec) != recovery.CodeAnotherRecoveryIsUnderWay {
			t.Errorf("%s it answers %s as the recovered identity: %d", when, path, rec.Code)
		}
	}
}

func answers(s *CoreServer, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(method, path, ""))
	return rec
}

func itsWorkRuns(s *CoreServer) bool {
	s.lock.mu.Lock()
	defer s.lock.mu.Unlock()
	return s.lock.workStarted
}

// A person's device stopped at any step of an abandon, and its person was logged
// out when it started. The log-in finishes the put-back before anything runs or
// signs as the recovered identity, also where the secret changed since the stop
// and where a second log-in comes at the same time.
func TestALogInEndsAPutBackStoppedAtAnyStep(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, point := range stops.points {
		for _, next := range []string{"", itsNextSecret} {
			name, secret := point, itsSecret
			if next != "" {
				name, secret = point+", and the secret changed", next
			}
			t.Run(name, func(t *testing.T) {
				dir := diskOf(t, stops.at[point])
				s := r.startsLoggedOut(t, dir, next)
				svc := s.recoveryService()
				var times atomic.Int32
				hold, back := svc.HoldTheLists, svc.TheRestoreWasPutBack
				svc.TheRestoreWasPutBack = func(id string) { times.Add(1); back(id) }
				svc.HoldTheLists = func() func() {
					signsNothing(t, s, "while it is put back")
					if itsWorkRuns(s) {
						t.Error("its work began before it was put back")
					}
					return hold()
				}
				var both sync.WaitGroup
				for _, nonce := range []string{"one", "two"} {
					both.Add(1)
					go func() {
						defer both.Done()
						if code, reply := logsIn(s, nonce, secret); code != http.StatusOK || reply.State != string(lockgate.StateOpen) || reply.PutBack != "" {
							t.Errorf("log-in %s: %d %+v", nonce, code, reply)
						}
					}()
				}
				both.Wait()
				if n := times.Load(); n != 1 {
					t.Errorf("it was put back %d times", n)
				}
				holdsWhatWasIts(t, dir, its, "after the log-in")
				nothingOfTheRecoveryIsLeft(t, s)
				if !itsWorkRuns(s) {
					t.Error("its work did not begin")
				}
			})
		}
	}
}

// A put-back that fails at the log-in keeps nobody out: the person is in and is
// told why, nothing is signed as the recovered identity, and it is finished by
// the next log-in or by abandoning the recovery again. Then the work begins.
func TestALogInWhosePutBackFailsSaysWhyAndSignsNothing(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for name, again := range map[string]func(*testing.T, *CoreServer){
		"the next log-in": func(t *testing.T, s *CoreServer) {
			if code, reply := logsIn(s, "again", itsSecret); code != http.StatusOK || reply.PutBack != "" {
				t.Errorf("%d %+v", code, reply)
			}
		},
		"abandoned again": func(t *testing.T, s *CoreServer) {
			if w := abandons(t, s, r.id, local); w.Code != http.StatusOK {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			s := r.startsLoggedOut(t, dir, "")
			db := filepath.Join(keptBy(t, dir), "identity.db")
			if err := os.Chmod(db, 0); err != nil {
				t.Fatal(err)
			}
			code, reply := logsIn(s, "first", itsSecret)
			if code != http.StatusOK || reply.State != string(lockgate.StateOpen) {
				t.Fatalf("the person does not get in: %d %+v", code, reply)
			}
			if !strings.Contains(reply.PutBack, "identity.db") {
				t.Errorf("it does not say why: %q", reply.PutBack)
			}
			if reply.PutBackNeedsReset || strings.Contains(reply.PutBack+answers(s, http.MethodGet, "/api/contacts").Body.String(), "reset") {
				t.Errorf("a reset is named where trying again finishes it: %q", reply.PutBack)
			}
			rec := httptest.NewRecorder()
			if s.router.ServeHTTP(rec, local(http.MethodGet, "/api/identity", "")); rec.Code != http.StatusOK {
				t.Errorf("which identity it holds is not answered: %d %s", rec.Code, rec.Body)
			}
			signsNothing(t, s, "after a put-back that failed")
			if itsWorkRuns(s) {
				t.Error("its work began")
			}
			if err := os.Chmod(db, 0o600); err != nil {
				t.Fatal(err)
			}
			again(t, s)
			holdsWhatWasIts(t, dir, its, "once put back")
			nothingOfTheRecoveryIsLeft(t, s)
			if !itsWorkRuns(s) {
				t.Error("its work did not begin")
			}
		})
	}
}

// A log-in that ended a put-back leaves nothing for a later start to do: with no
// start after it the device lists what it did before the recovery, answers, takes
// another recovery, and founds an identity that signs and is reached at its relay.
func TestALogInThatEndedAPutBackLeavesNothingToAStart(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, point := range stops.points {
		t.Run(point, func(t *testing.T) {
			dir := diskOf(t, stops.at[point])
			s := r.startsLoggedOut(t, dir, "")
			if code, reply := logsIn(s, "once", itsSecret); code != http.StatusOK || reply.PutBack != "" {
				t.Fatalf("%d %+v", code, reply)
			}
			if lists := whatItLists(t, s); !maps.Equal(lists, r.listed) {
				t.Errorf("it lists %v, and listed %v", lists, r.listed)
			}
			if err := s.recoveryService().AnotherIsUnderWay(""); err != nil {
				t.Errorf("the device takes no other recovery: %v", err)
			}
			for _, path := range []string{"/api/identity", "/api/contacts"} {
				if w := answers(s, http.MethodGet, path); w.Code != http.StatusOK {
					t.Errorf("%s answers %d %s", path, w.Code, w.Body)
				}
			}
			aPersonsWitnessedIdentityOn(t, s, startPeer(t, "carol"))
			if err := s.keyCanSign(); err != nil {
				t.Errorf("the identity founded after it cannot sign: %v", err)
			}
			s.waitForRelay(t)
			holdsWhatWasIts(t, dir, its, "at the end")
		})
	}
}
