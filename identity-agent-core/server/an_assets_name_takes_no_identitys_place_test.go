package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/keriengine"
)

// aComputerMakes has the authorised computer make an asset over the route it
// uses, and returns the asset.
func aComputerMakes(t *testing.T, w *controllerWorld, assetType, name string) asset.Asset {
	t.Helper()
	resetSeenSignatures(t)
	target, err := w.s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"display_name": name, "origin": "https://x.example", "asset_type": assetType})
	rec := httptest.NewRecorder()
	w.s.router.ServeHTTP(rec, asThatMachineTo(t, target, w.ctlAID, http.MethodPost, "/api/assets/", string(b), w.ctlSeed, "", time.Time{}))
	var got struct {
		Asset asset.Asset `json:"asset"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("making %q answered %d: %s", name, rec.Code, rec.Body)
	}
	return got.Asset
}

// afterAStart gives s an engine that holds nothing and hands it what a start
// does: the key logs kept, then every asset's identity.
func afterAStart(t *testing.T, s *CoreServer) {
	t.Helper()
	s.KeriDriver = keriengine.New()
	s.assetHandler.KeriDriver = s.KeriDriver
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatalf("the identity's log is not loaded at a start: %v", err)
	}
	s.reloadKeyLogs()
	s.reviveAssetIdentities()
}

// theOwnerCanAct fails unless the owner can add an event to the identity's own
// log and issue a credential from it.
func theOwnerCanAct(t *testing.T, s *CoreServer, when string) {
	t.Helper()
	own := s.OwnerRootAID()
	b, _ := json.Marshal(map[string]any{"name": own, "data": []any{map[string]string{"d": "x"}}})
	for path, body := range map[string]string{
		"/api/interact": string(b),
		"/api/credential/issue": `{"claims":{"role":"engineer"},"schema_said":"EBdXt3gIXOf2BBWNHdSXCJnFJL5OuQPyM5K0neuniccM","holder_aid":"` +
			own + `"}`,
	} {
		resetSeenSignatures(t)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, local(http.MethodPost, path, body))
		if rec.Code != http.StatusCreated {
			t.Errorf("%s: %s by the owner answered %d: %.300s", when, path, rec.Code, rec.Body)
		}
	}
}

// itsLogIsServed fails unless every way an asset's key log is served answers
// with that asset's.
func itsLogIsServed(t *testing.T, s *CoreServer, a asset.Asset, when string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, remote(http.MethodGet, "/public/oobi/"+a.PairwiseAID, ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), a.PairwiseAID) {
		t.Errorf("%s: the public key log of %q answered %d: %.300s", when, a.DisplayName, rec.Code, rec.Body)
	}
	r := httptest.NewRequest(http.MethodPost, "/public/kel-check", nil)
	if log, ok := s.servedLog(a.PairwiseAID, r); !ok || len(log) == 0 {
		t.Errorf("%s: a watcher finds no log of %q", when, a.DisplayName)
	}
	in, err := s.publisherInput(httptest.NewRequest(http.MethodGet, "/", nil), a.PairwiseAID)
	if err != nil || len(in.KELEvents) == 0 {
		t.Errorf("%s: no did:webs document of %q: %v", when, a.DisplayName, err)
	}
}

// A website an authorised computer names after the identity's own identifier
// is made, and the owner goes on acting as the identity, also after a restart
// with that website stored. Nothing is deleted: the website is still listed and
// has its own key log.
func TestAWebsiteNamedAfterTheIdentityTakesNothingFromIt(t *testing.T) {
	for _, kind := range []string{"website", "app"} {
		t.Run(kind, func(t *testing.T) {
			w := newControllerWorld(t)
			own := w.s.OwnerRootAID()
			theOwnerCanAct(t, w.s, "before")
			site := aComputerMakes(t, w, kind, own)
			for _, when := range []string{"once it is made", "after a restart", "after a second restart"} {
				if when != "once it is made" {
					afterAStart(t, w.s)
				}
				theOwnerCanAct(t, w.s, when)
				itsLogIsServed(t, w.s, site, when)
				if kel, err := w.s.KeriDriver.GetKel(own); err != nil || kel.AID != own {
					t.Errorf("%s: the identity's own identifier finds %+v (%v)", when, kel, err)
				}
			}
			rec := httptest.NewRecorder()
			w.s.router.ServeHTTP(rec, local(http.MethodGet, "/api/assets/", ""))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), site.ID) {
				t.Errorf("the owner is not shown the website: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// A website named after what our key log with a contact is held under does not
// stand in for that log, and keeps its own: we go on issuing to the contact,
// and the website's log is served after each, also after a restart.
func TestAWebsiteNamedAfterAContactsLogTakesNothingFromIt(t *testing.T) {
	w := newControllerWorld(t)
	c := meetsAContact(t, w.s)
	site := aComputerMakes(t, w, "website", contactLogName(c.AID))
	itsLogIsServed(t, w.s, site, "once it is made")
	for i, when := range []string{"once it is made", "after a restart"} {
		if i > 0 {
			afterAStart(t, w.s)
		}
		resetSeenSignatures(t)
		if code, _ := issuedTo(t, w.s, c.AID); code != http.StatusCreated {
			t.Fatalf("%s: issuing to the contact answered %d", when, code)
		}
		theContactLogIs(t, w.s, c, i+2)
		itsLogIsServed(t, w.s, site, when+", and after issuing to the contact")
	}
}

// A website named as a utility app the owner approved does not stand in for
// the app: the app's log is served, and is what its name finds, as an add-on
// looks it up, also after a restart.
func TestAWebsiteNamedAsAnAppTakesNothingFromIt(t *testing.T) {
	w := newControllerWorld(t)
	app, err := w.s.assetHandler.ProvisionAppAsset("Task console", []string{"system.info.read"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	site := aComputerMakes(t, w, "website", "Task console")
	for i, when := range []string{"once it is made", "after a restart"} {
		if i > 0 {
			afterAStart(t, w.s)
		}
		itsLogIsServed(t, w.s, *app, when)
		itsLogIsServed(t, w.s, site, when)
		if kel, err := w.s.KeriDriver.GetKel(app.DisplayName); err != nil || kel.AID != app.PairwiseAID {
			t.Errorf("%s: the app's name finds %+v (%v)", when, kel, err)
		}
	}
}

// A website made while an AI agent of the same name waits for the device that
// holds the key does not stop the approval that device signs.
func TestAWebsiteNamedAsAWaitingAgentDoesNotStopItsApproval(t *testing.T) {
	e, a, _ := delegationWorld(t)
	b, _ := json.Marshal(map[string]any{"display_name": a.DisplayName, "origin": "https://x.example", "asset_type": "website"})
	rec := httptest.NewRecorder()
	e.s.assetHandler.HandleCreateAsset(rec, local(http.MethodPost, "/api/assets/", string(b)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("making the website: %d %s", rec.Code, rec.Body)
	}
	reqs := waiting(t, e.s)
	if len(reqs) != 1 {
		t.Fatalf("what the device is asked: %+v", reqs)
	}
	if rec := fulfil(t, e.s, reqs[0], e.seed); rec.Code != http.StatusOK {
		t.Fatalf("the device's signature: %d %s", rec.Code, rec.Body)
	}
	if got, _, _ := e.s.assetHandler.Store.GetAsset(a.ID); got.ApprovalPending {
		t.Fatal("the agent still waits after the device signed")
	}
	if kel, err := e.s.KeriDriver.GetKel(a.DisplayName); err != nil || kel.AID != a.PairwiseAID {
		t.Errorf("the agent's name finds %+v (%v)", kel, err)
	}
	keyLogVerifies(t, e.s)
}

// Of several websites with one name, the name finds the one made first, also
// after every start, in whatever order the store lists them.
func TestANameSeveralWebsitesHaveFindsTheFirstMade(t *testing.T) {
	w := newControllerWorld(t)
	first := aComputerMakes(t, w, "website", "Shop")
	for range 7 {
		aComputerMakes(t, w, "website", "Shop")
	}
	for i, when := range []string{"once they are made", "after a restart", "after a second restart"} {
		if i > 0 {
			afterAStart(t, w.s)
		}
		if kel, err := w.s.KeriDriver.GetKel("Shop"); err != nil || kel.AID != first.PairwiseAID {
			t.Errorf("%s: the name finds %+v (%v), want %s", when, kel, err, first.PairwiseAID)
		}
	}
}
