package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/secureenclave"
)

var aRouteParameter = regexp.MustCompile(`\{[^}]+\}`)

// A person's device makes nothing from a root seed before its person's seed
// arrives, whatever it is asked: no seed, no relay enrolment, no minted
// identifier, no key index, no offer. Every route this core serves is asked,
// by a stranger and by the owner at the device, with nothing in the body and
// with an empty object, on a device that started with a relay named and holds
// no seed. Afterwards the device takes its person's seed, founds, and its
// stored seed is the one its words make.
//
// A new route that makes a key from "the root seed, made if there is none"
// fails this the day it is added, where a list of the routes that did would
// not have named it.
func TestNoRouteMakesAnythingOnAPersonsDeviceBeforeItsSeedArrives(t *testing.T) {
	rl := aPhonesWorld(t)
	resetPairingOfferForTest()
	t.Cleanup(resetPairingOfferForTest)
	phone := aStartedDevice(t, rl)
	rt := phone.buildRouter()

	type route struct{ method, path string }
	var routes []route
	if err := chi.Walk(rt, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, route{method, aRouteParameter.ReplaceAllString(path, "x")})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(routes) < 100 {
		t.Fatalf("only %d routes were found, so this sweep no longer sees the core's routes", len(routes))
	}

	asked := 0
	for _, r := range routes {
		// The seed route with a seed is the act itself, asked below. Asked
		// here like every other route, with no seed in its body, it stores
		// nothing.
		for _, body := range []string{"", "{}"} {
			if body != "" && (r.method == http.MethodGet || r.method == http.MethodHead) {
				continue
			}
			noPanicIn(t, rt).ServeHTTP(httptest.NewRecorder(), remote(r.method, r.path, body))
			asked++
			// The owner locking their own profile is theirs to do and makes
			// nothing from a seed. It is left out only so that the device
			// can be founded on at the end.
			if strings.HasPrefix(r.path, "/api/lock/") {
				continue
			}
			noPanicIn(t, rt).ServeHTTP(httptest.NewRecorder(), local(r.method, r.path, body))
			asked++
		}
		if secureenclave.ARootSeedIsStored(phone.DataDir) {
			t.Fatalf("%s %s made a root seed on a person's device", r.method, r.path)
		}
	}
	t.Logf("%d requests over %d routes", asked, len(routes))
	nothingWasMadeOn(t, phone)
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an identity was recorded with no seed: %+v", id)
	}

	// And the device is still one its person can found on.
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("after every route was asked, the seed was not taken: %d %s", w.Code, w.Body)
	}
	holdsTheWordsSeed(t, phone)
	if aid := foundsWithTheWordsKey(t, phone); !strings.HasPrefix(aid, "E") {
		t.Fatalf("the device did not found: %q", aid)
	}
	if err := phone.keyCanSign(); err != nil {
		t.Fatalf("the device cannot sign as the identity it founded: %v", err)
	}
}
