package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// keptWorld serves a route of an add-on's that keeps each request open. What
// was let in is sent on kept, and the request goes on until the test ends.
type keptWorld struct {
	*controllerWorld
	kept chan *KeptOpen
}

const keptPath = "/api/test-kept-open"

func aKeptWorld(t *testing.T) *keptWorld {
	t.Helper()
	w := &keptWorld{controllerWorld: aStreamWorld(t), kept: make(chan *KeptOpen, 1)}
	over := make(chan struct{})
	w.s.router = w.s.buildRouterOf(registeredAddons(), []func(chi.Router){func(r chi.Router) {
		r.Get("/test-kept-open", func(_ http.ResponseWriter, r *http.Request) {
			k, err := hostWrapper{w.s}.KeepOpen(r)
			if err != nil {
				t.Error(err)
				k = nil
			}
			w.kept <- k
			<-over
		})
	}})
	w.srv = httptest.NewServer(w.s.router)
	t.Cleanup(w.srv.Close)
	t.Cleanup(func() { close(over) })
	return w
}

// keeps is what let req in, with the first telling, given to all, taken.
func (w *keptWorld) keeps(t *testing.T, req *http.Request) *KeptOpen {
	t.Helper()
	sent, err := http.NewRequest("GET", w.srv.URL+keptPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent.Header = req.Header
	go func() {
		if resp, err := http.DefaultClient.Do(sent); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("the request was not let in: %d", resp.StatusCode)
				w.kept <- nil
			}
		}
	}()
	select {
	case k := <-w.kept:
		if k == nil {
			t.FailNow()
		}
		t.Cleanup(k.Close)
		if !told(k) {
			t.Fatal("not told to ask once at the start")
		}
		if err := k.Ended(); err != nil {
			t.Fatalf("ended as it began: %v", err)
		}
		return k
	case <-time.After(10 * time.Second):
		t.Fatal("the add-on's handler never ran")
		return nil
	}
}

func (w *keptWorld) keepsAsMachine(t *testing.T, aid string, seed []byte) *KeptOpen {
	t.Helper()
	return w.keeps(t, asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), aid, "GET", keptPath, "", seed, "", time.Time{}))
}

func told(k *KeptOpen) bool {
	select {
	case <-k.AskNow():
		return true
	default:
		return false
	}
}

func TestWhatAnAddOnKeepsOpenEndsWhenItsMachineIsRemoved(t *testing.T) {
	w := aKeptWorld(t)
	aid, seed := w.anotherMachine(t, GradeEnrolled)
	theirs, others := w.keepsAsMachine(t, w.ctlAID, w.ctlSeed), w.keepsAsMachine(t, aid, seed)
	atHere := w.keeps(t, local("GET", keptPath, ""))
	asOwner := w.keeps(t, signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", keptPath, "", rootDeviceSeeds[t.Name()], time.Now()))
	rec := httptest.NewRecorder()
	w.s.router.ServeHTTP(rec, local("DELETE", "/api/controllers/"+w.ctlAID, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("removing the machine: %d %s", rec.Code, rec.Body)
	}
	for who, k := range map[string]*KeptOpen{"the machine": theirs, "another": others, "the owner here": atHere, "the owner": asOwner} {
		if !told(k) {
			t.Errorf("%s was not told to ask at the removal", who)
		}
		if err := k.Ended(); (err != nil) != (k == theirs) {
			t.Errorf("%s: %v", who, err)
		}
	}
}

func TestWhatAnAddOnKeepsOpenEndsWhenItsMachinesTimeRunsOut(t *testing.T) {
	w := aKeptWorld(t)
	aid, seed := w.anotherMachine(t, GradeScoped)
	k := w.keepsAsMachine(t, aid, seed)
	g, _, _ := w.s.controllers().Get(aid)
	g.ExpiresAt = time.Now().Add(-time.Second)
	if err := w.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	if k.Ended() == nil {
		t.Fatal("it stands though the machine's time has run out")
	}
}

func TestWhatAnAddOnKeepsOpenEndsWhenTheOwnerChanges(t *testing.T) {
	w := aKeptWorld(t)
	theirs := w.keepsAsMachine(t, w.ctlAID, w.ctlSeed)
	asOwner := w.keeps(t, signedFor(t, w.s.thisIdentityAgentsIdentifier(), "GET", keptPath, "", rootDeviceSeeds[t.Name()], time.Now()))
	atHere := w.keeps(t, local("GET", keptPath, ""))
	w.nextOwner(t, "ENEXTOWNER")
	if theirs.Ended() == nil || asOwner.Ended() == nil {
		t.Fatal("it stands under the next owner")
	}
	if err := atHere.Ended(); err != nil {
		t.Fatal(err)
	}
}

func TestAnAddOnKeepsNothingOpenForNobody(t *testing.T) {
	w := aStreamWorld(t)
	if _, err := (hostWrapper{w.s}).KeepOpen(remote("GET", keptPath, "")); err == nil {
		t.Fatal("kept open for a request the gate named nobody for")
	}
}

func TestWhatAnAddOnClosedIsNotKept(t *testing.T) {
	w := aKeptWorld(t)
	k := w.keeps(t, local("GET", keptPath, ""))
	k.Close()
	k.Close()
	w.s.EventHub.AskAgain()
	if told(k) || len(w.s.EventHub.kept) != 0 {
		t.Fatalf("still kept: %d", len(w.s.EventHub.kept))
	}
}
