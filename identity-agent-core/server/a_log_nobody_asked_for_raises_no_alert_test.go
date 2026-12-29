package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/watcher"
)

func openAlertsAbout(t *testing.T, s *CoreServer, aid string) (open int) {
	t.Helper()
	all, err := s.WatcherService.DisclosableAlerts(aid)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if !a.Resolved {
			open++
		}
	}
	return open
}

// Whoever holds a key a contact has replaced signs a second history with it and
// sends it here unasked. It is refused, and the contact is not held for it.
//
// Fails when a log nobody asked for raises an alert.
func TestALogNobodyAskedForDoesNotHoldTheContactItNames(t *testing.T) {
	for _, c := range []struct {
		name string
		send func(t *testing.T, s *CoreServer, who somebody, rival *signedlog.Log) string
	}{
		{"in a first message", func(t *testing.T, s *CoreServer, who somebody, rival *signedlog.Log) string {
			return said(asksToConnect(t, s, who, rival))
		}},
		{"at an address in an introduction", func(t *testing.T, s *CoreServer, who somebody, rival *signedlog.Log) string {
			return why(introducesItself(s, who, theAddressOf(t, who, rival)))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, ann := anIdentityAgent(t), aSomebody(t)
			now := ann.log.Fork().Interact("something Ann anchored").Rotate()
			rival := ann.log.Fork().Interact("signed with the key Ann replaced")
			oobi := theAddressOf(t, ann, now)
			if _, _, err := s.EnsureKeriContact(oobi); err != nil {
				t.Fatalf("setup: %v", err)
			}
			for i := 0; i < 2; i++ {
				if c.send(t, s, ann, rival) == "" {
					t.Fatal("the second history was accepted")
				}
				if n := openAlertsAbout(t, s, ann.log.AID); n != 0 {
					t.Fatalf("%d alerts were raised by a log nobody asked for", n)
				}
				if _, _, err := s.EnsureKeriContact(oobi); err != nil {
					t.Fatalf("the contact is kept out: %v", err)
				}
				if got := s.contactKeyForUse(ann.log.AID); got.State != kelVerifiedNow || got.Key != now.Key() {
					t.Fatalf("the contact's key is %+v, want %s", got, now.Key())
				}
			}
		})
	}
}

// The same, where the contact has changed keys and this agent has not read it
// yet: the second history carries on from the log held, so nothing here can tell
// it from the contact's own. It takes no place the contact's log would need.
//
// Fails when an interaction sent unasked is kept as the contact's log.
func TestALogNobodyAskedForDoesNotStandInTheWayOfTheContactsOwn(t *testing.T) {
	for _, c := range []struct {
		name string
		send func(t *testing.T, s *CoreServer, who somebody, l *signedlog.Log) string
	}{
		{"in a first message", func(t *testing.T, s *CoreServer, who somebody, l *signedlog.Log) string {
			return said(asksToConnect(t, s, who, l))
		}},
		{"at an address in an introduction", func(t *testing.T, s *CoreServer, who somebody, l *signedlog.Log) string {
			return why(introducesItself(s, who, theAddressOf(t, who, l)))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, ann := anIdentityAgent(t), aSomebody(t)
			now := ann.log.Fork().Interact("something Ann anchored").Rotate()
			oobi := theAddressOf(t, ann, now)
			isAContact(t, s, ann, ann.log, oobi, "accepted")
			if no := c.send(t, s, ann, ann.log.Fork().Interact("signed with the key Ann replaced")); no != "" {
				t.Fatalf("setup: %s", no)
			}
			if got := s.contactKeyForUse(ann.log.AID); got.State != kelVerifiedNow || got.Key != now.Key() {
				t.Fatalf("the contact's key is %+v, want %s", got, now.Key())
			}
			// A rotation the contact itself sends unasked is still followed.
			later := now.Fork().Rotate()
			if no := c.send(t, s, ann, later); no != "" {
				t.Fatalf("Ann's own later log is refused: %s", no)
			}
			held, err := s.DataStore.GetContactKEL(ann.log.AID)
			if err != nil || held.CurrentPublicKey != later.Key() {
				t.Fatalf("Ann's rotation is not followed: %v", err)
			}

			// Nor is a recovery taken for interactions, though it leaves the log no
			// longer than the one held.
			ben := aSomebody(t)
			isAContact(t, s, ben, ben.log.Fork().Interact("not Ben's"), oobi, "accepted")
			recovered := ben.log.Fork().Rotate()
			if no := c.send(t, s, ben, recovered); no != "" {
				t.Fatalf("a recovery is refused: %s", no)
			}
			held, err = s.DataStore.GetContactKEL(ben.log.AID)
			if err != nil || held.CurrentPublicKey != recovered.Key() {
				t.Fatalf("a recovery is not followed: %v", err)
			}
		})
	}
}

// An interaction in the place of a rotation held is a second history, not one
// that adds to the log held.
//
// Fails when only the number of events, or one direction, is compared.
func TestAFirstMessageWithASecondHistoryOfAContactIsRefused(t *testing.T) {
	s, ann := anIdentityAgent(t), aSomebody(t)
	now := ann.log.Fork().Rotate()
	isAContact(t, s, ann, now, theAddressOf(t, ann, now), "accepted")
	if said(asksToConnect(t, s, ann, ann.log.Fork().Interact("signed with the key Ann replaced"))) == "" {
		t.Error("the second history is accepted")
	}
	if held, err := s.DataStore.GetContactKEL(ann.log.AID); err != nil || held.CurrentPublicKey != now.Key() {
		t.Errorf("the log held did not stay: %v", err)
	}
}

// A second history sent unasked, and refused because a watcher holds the first,
// is not remembered: the person it names is met later as if it had not come.
//
// Fails when a refused log founds this agent's own record of the identity.
func TestARefusedLogNobodyAskedForIsNotRemembered(t *testing.T) {
	s, ann := anIdentityAgent(t), aSomebody(t)
	now := ann.log.Fork().Interact("something Ann anchored").Rotate()
	aStandingWatcherHolding(t, s, ann.log.AID, published(now))
	if said(asksToConnect(t, s, ann, ann.log.Fork().Interact("signed with the key Ann replaced"))) == "" {
		t.Fatal("setup: the second history was accepted")
	}
	c, _, err := s.EnsureKeriContact(theAddressOf(t, ann, now))
	if err != nil || !c.Verified {
		t.Fatalf("the person it named is kept out: %+v %v", c, err)
	}
}

// Somebody unknown who writes twice, with two histories of an identity of their
// own, is refused the second time and puts no alert before the owner.
func TestAStrangersTwoHistoriesPutNoAlertBeforeTheOwner(t *testing.T) {
	s, who := anIdentityAgent(t), aSomebody(t)
	if no := said(asksToConnect(t, s, who, who.log.Fork().Interact("one"))); no != "" {
		t.Fatalf("setup: %s", no)
	}
	if said(asksToConnect(t, s, who, who.log.Fork().Interact("two"))) == "" {
		t.Fatal("a second history was accepted")
	}
	if n := openAlertsAbout(t, s, who.log.AID); n != 0 {
		t.Fatalf("%d alerts were raised", n)
	}
}

// The watcher is asked to the end though the sender hangs up.
//
// Fails when the question ends with the sender's connection.
func TestTheCheckRunsToItsEndThoughTheSenderHangsUp(t *testing.T) {
	s, who := anIdentityAgent(t), aSomebody(t)
	aStandingWatcherHolding(t, s, who.log.AID, published(who.log.Fork().Interact("shown to others")))
	gone, hangUp := context.WithCancel(context.Background())
	hangUp()
	rec := asksToConnectWhile(t, gone, s, who, who.log.Fork().Interact("shown here"))
	if c, _ := s.DataStore.GetContact(who.log.AID); c != nil || rec.Code != http.StatusConflict {
		t.Fatalf("answer %d, and a request waits for the owner: %+v", rec.Code, c)
	}
}

// addressesAsked records where a client's requests go, and answers each {}.
type addressesAsked struct {
	sync.Mutex
	urls []string
}

func (a *addressesAsked) RoundTrip(r *http.Request) (*http.Response, error) {
	a.Lock()
	defer a.Unlock()
	a.urls = append(a.urls, r.URL.String())
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: r}, nil
}

// Each sign-in records the site as a contact. Where the owner trusts no watcher
// no answer could be used, so nobody is told of the site. Where one is trusted
// it is asked.
func TestNoWatcherIsToldOfASignInWhereNoneIsTrusted(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		s, asked := anIdentityAgent(t), &addressesAsked{}
		s.WatcherService.L2.HTTPClient = &http.Client{Transport: asked}
		if trusted {
			if err := s.WatcherService.SetTrustedL2Signers([]string{signedlog.Incept(t, signedlog.NewKeys(t, 1)).Key()}); err != nil {
				t.Fatal(err)
			}
		}
		site := aSomebody(t)
		oobi := theAddressOf(t, site, site.log)
		for i := 0; i < 3; i++ {
			s.recordSiteAsContact(oobi)
		}
		if c, _ := s.DataStore.GetContact(site.log.AID); c == nil {
			t.Fatal("setup: the site was not recorded")
		}
		if (len(asked.urls) != 0) != trusted {
			t.Fatalf("trusted=%v: %d questions were asked: %v", trusted, len(asked.urls), asked.urls)
		}
	}
}

// An address may name watchers of its own. One that is scanned has none of them
// asked, and one that is added has them asked only where some watcher is trusted.
func TestWatchersAnAddressNamesAreNotAskedForNothing(t *testing.T) {
	const named = "https://watcher.example.com/public/kel-digest"
	for _, c := range []struct {
		road           string
		trusted, asked bool
	}{{"scanned", true, false}, {"scanned", false, false}, {"added by address", true, true}, {"added by address", false, false}} {
		s, asked, who := anIdentityAgent(t), &addressesAsked{}, aSomebody(t)
		s.WatcherService.L2.HTTPClient = &http.Client{Transport: asked}
		if c.trusted {
			if err := s.WatcherService.SetTrustedL2Signers([]string{who.log.Key()}); err != nil {
				t.Fatal(err)
			}
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode(map[string]interface{}{"aid": who.log.AID, "public_key": who.log.Key(), "alias": "peer",
				"kel": published(who.log), "watchers": []string{named}})
		}))
		t.Cleanup(srv.Close)
		for _, r := range everyRoad() {
			if r.name == c.road {
				if no := r.take(t, s, who, who.log, srv.URL+"/oobi/"+who.log.AID); no != "" {
					t.Fatalf("%+v: %s", c, no)
				}
			}
		}
		asked.Lock()
		if got := strings.Contains(strings.Join(asked.urls, " "), named); got != c.asked || !c.trusted && len(asked.urls) != 0 {
			t.Fatalf("%+v: asked %v", c, asked.urls)
		}
		asked.Unlock()
	}
}

// A device with no key engine verifies a log from its signed bytes, and says so
// both ways: one that holds is verified, one that does not is unverified, never
// unchecked.
func TestWithNoKeyEngineAForgedLogReadsUnverified(t *testing.T) {
	for _, forged := range []bool{false, true} {
		for _, r := range everyRoad() {
			if r.name != "scanned" && r.name != "added by address" {
				continue
			}
			s, who := anIdentityAgent(t), aSomebody(t)
			s.KeriDriver = nil
			shown, want := who.log.Fork().Rotate(), "verified"
			if r.name == "added by address" {
				want = "accepted" // the owner named it, and it was checked
			}
			if forged {
				shown, want = who.log.Fork().RotateTo(signedlog.NewKeys(t, 2)), "unverified"
			}
			if no := r.take(t, s, who, shown, theAddressOf(t, who, shown)); no != "" {
				t.Fatalf("%s, forged=%v: %s", r.name, forged, no)
			}
			c, _ := s.DataStore.GetContact(who.log.AID)
			if c == nil || c.Verified == forged || c.Status != want {
				t.Fatalf("%s, forged=%v: %+v, want status %q", r.name, forged, c, want)
			}
		}
	}
}

// The reason given while an alert is open says what is known, that one is open,
// and not that a watcher disagrees: this agent's own record may have shown it.
func TestTheReasonForAHeldContactNamesTheAlert(t *testing.T) {
	s, who := anIdentityAgent(t), aSomebody(t)
	one, two := published(who.log.Fork().Interact("one")), published(who.log.Fork().Interact("two"))
	ask := func(records []map[string]interface{}) error {
		_, err := s.checkKeyLog(context.Background(), shownKeyLog{AID: who.log.AID, Records: records, Source: watcher.SourceOOBI})
		return err
	}
	if ask(one) != nil || ask(two) == nil {
		t.Fatal("setup: no alert was raised")
	}
	err := ask(one)
	if err == nil || strings.Contains(err.Error(), "watcher") || !strings.Contains(err.Error(), "alert") {
		t.Fatalf("%v", err)
	}
}
