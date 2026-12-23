package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/keriengine"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

const (
	theirWitnessKey    = "BTheKeyTheContactReallyWitnessesWith00000000"
	anothersWitnessKey = "BAKeySomebodyElseHoldsAndNotTheContact000000"
)

// anAgentThatKnows is an Identity Agent that has accepted theirs as a contact,
// with its witness key and its verified log.
func anAgentThatKnows(t *testing.T, theirs *signedlog.Log) *CoreServer {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	s := agentWithNoIdentity(t)
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	if err := seedwraptest.ThisMachinesOwnSeedIs(s.DataDir, bytes.Repeat([]byte{7}, 64)); err != nil {
		t.Skipf("root seed unavailable: %v", err)
	}
	sq := s.DataStore.(*store.SQLiteStore)
	s.WitnessService = witness.NewService(witness.NewSQLiteStore(sq.DB()), sq, nil, witness.BackendDesktop)
	t.Cleanup(func() { s.WitnessService.Stop(); s.WitnessService.Wait() })
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: theirs.AID, Alias: "them", Status: "accepted",
		ContactSource: "keri", ContactCategory: "trusted", PublicKey: theirs.Key(),
		OobiURL: "https://them.example/public/oobi/" + theirs.AID}); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveContactKEL(store.ContactKELRecord{AID: theirs.AID, KEL: theirs.Records(),
		KelVerified: true, CurrentPublicKey: theirs.Key(), EventsValidated: theirs.Len()}); err != nil {
		t.Fatal(err)
	}
	s.WitnessService.RecordContactCapability(theirs.AID, witness.BackendDesktop, theirWitnessKey, "individual")
	return s
}

func witnessKeyKeptFor(t *testing.T, s *CoreServer, aid string) string {
	t.Helper()
	m, err := s.WitnessService.ContactMetaFor(aid)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil {
		return ""
	}
	return m.WitnessKey
}

// ownerPosts sends body to path through the router, as the owner.
func ownerPosts(t *testing.T, s *CoreServer, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, req)
	return rec
}

func introductionOf(l *signedlog.Log, witnessKey string) map[string]any {
	return map[string]any{"aid": l.AID, "public_key": l.Key(), "alias": "them", "kel": l.Records(),
		"backend_type": witness.BackendDesktop, "witness_key": witnessKey, "entity_type": "individual"}
}

// metAt has s read the introduction of aid at base by each route that keeps
// what a contact published.
var metAt = map[string]func(t *testing.T, s *CoreServer, base, aid string){
	"resolving an address": func(t *testing.T, s *CoreServer, base, aid string) {
		if rec := ownerPosts(t, s, "/api/contacts/resolve", `{"oobi_url":"`+base+`/public/oobi/`+aid+`"}`); rec.Code != http.StatusOK {
			t.Fatalf("resolving was answered %d: %s", rec.Code, rec.Body.String())
		}
	},
	"adding a contact": func(t *testing.T, s *CoreServer, base, aid string) {
		if rec := ownerPosts(t, s, "/api/contacts", `{"oobi_url":"`+base+`/public/oobi/`+aid+`?action=add_contact"}`); rec.Code != http.StatusCreated {
			t.Fatalf("adding was answered %d: %s", rec.Code, rec.Body.String())
		}
	},
	"meeting a counterparty": func(t *testing.T, s *CoreServer, base, aid string) {
		if _, _, err := s.EnsureKeriContact(base + "/oobi/" + aid); err != nil {
			t.Fatal(err)
		}
	},
}

// A witness key in an introduction is kept, by every route, only where the
// address proves it holds the contact's keys.
func TestAContactsWitnessKeyIsKeptOnlyWithItsOwnProof(t *testing.T) {
	for route, meet := range metAt {
		for how, prove := range map[string]func(theirs *didcomm.KeySet) http.HandlerFunc{
			"no proof": func(*didcomm.KeySet) http.HandlerFunc { return http.NotFound },
			"keys of its own": func(theirs *didcomm.KeySet) http.HandlerFunc {
				_, own := anIdentityWithKeys(t)
				own.AID = theirs.AID
				return provenWith(own, 0)
			},
			"an old proof": func(theirs *didcomm.KeySet) http.HandlerFunc { return provenWith(theirs, -time.Hour) },
		} {
			t.Run(route+", "+how, func(t *testing.T) {
				theirs, keys := anIdentityWithKeys(t)
				s := anAgentThatKnows(t, theirs)
				doc := introductionOf(theirs, anothersWitnessKey)
				doc["entity_type"], doc["backend_type"] = "organization", witness.BackendMobile
				stranger := anAddressServing(t, doc, prove(keys))
				meet(t, s, stranger.URL, theirs.AID)
				m, err := s.WitnessService.ContactMetaFor(theirs.AID)
				if err != nil || m == nil || m.WitnessKey != theirWitnessKey || m.EntityType != "individual" || m.BackendType != witness.BackendDesktop {
					t.Fatalf("what is held of the contact was changed by an address that is not its own: %+v %v", m, err)
				}
			})
		}
	}
}

// The contact itself is believed, by every route: one met for the first time,
// and one that witnesses with a new key.
func TestAContactNamesItsOwnWitnessKey(t *testing.T) {
	for route, meet := range metAt {
		t.Run(route, func(t *testing.T) {
			theirs, keys := anIdentityWithKeys(t)
			s := anAgentThatKnows(t, theirs)
			own := anAddressServing(t, introductionOf(theirs, anothersWitnessKey), provenWith(keys, 0))
			meet(t, s, own.URL, theirs.AID)
			if got := witnessKeyKeptFor(t, s, theirs.AID); got != anothersWitnessKey {
				t.Fatalf("the contact's new witness key was not kept: %q", got)
			}
			// Said again, it is held already and nothing is asked.
			meet(t, s, own.URL, theirs.AID)
			if n := own.timesAsked(); n != 1 {
				t.Fatalf("the address was asked for a proof %d times, want once", n)
			}

			newcomer, theirKeys := anIdentityWithKeys(t)
			first := anAddressServing(t, introductionOf(newcomer, theirWitnessKey), provenWith(theirKeys, 0))
			meet(t, s, first.URL, newcomer.AID)
			if got := witnessKeyKeptFor(t, s, newcomer.AID); got != theirWitnessKey {
				t.Fatalf("a new contact's witness key was not kept: %q", got)
			}
		})
	}
}

// A contact whose Identity Agent answers no proof is still a contact, with no
// witness key and no backend known. The kind it states is shown and decides
// nothing, and the latest one counts. What was held of a contact stays.
func TestAContactThatAnswersNoProofKeepsWhatWasHeld(t *testing.T) {
	theirs, _ := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, theirs)
	same := anAddressServing(t, introductionOf(theirs, theirWitnessKey), http.NotFound)
	metAt["resolving an address"](t, s, same.URL, theirs.AID)
	if got := witnessKeyKeptFor(t, s, theirs.AID); got != theirWitnessKey {
		t.Fatalf("a key held already was dropped: %q", got)
	}

	for route, meet := range metAt {
		newcomer, keys := anIdentityWithKeys(t)
		first := introductionOf(newcomer, anothersWitnessKey)
		first["entity_type"] = "organization"
		stranger := anAddressServing(t, first, http.NotFound)
		older := anAddressServing(t, introductionOf(newcomer, anothersWitnessKey), http.NotFound)
		for _, from := range []struct{ base, kind string }{{stranger.URL, "organization"}, {older.URL, "individual"}} {
			meet(t, s, from.base, newcomer.AID)
			if m, err := s.WitnessService.ContactMetaFor(newcomer.AID); err != nil || m == nil || m.WitnessKey+m.BackendType != "" ||
				string(witness.KindToShow(m.EntityType)) != from.kind || witness.NormaliseEntityType(m.EntityType) != witness.EntityUnknown {
				t.Fatalf("%s: held of a contact that proved nothing: %+v %v", route, m, err)
			}
		}
		// Updated, it is believed the next time it is met.
		older.mu.Lock()
		older.prove = provenWith(keys, 0)
		older.mu.Unlock()
		meet(t, s, older.URL, newcomer.AID)
		m, err := s.WitnessService.ContactMetaFor(newcomer.AID)
		if err != nil || m == nil || m.WitnessKey != anothersWitnessKey || m.EntityType != "individual" || m.BackendType != witness.BackendDesktop {
			t.Fatalf("%s: a contact that proves its keys was not believed: %+v %v", route, m, err)
		}
		meet(t, s, stranger.URL, newcomer.AID)
		if m, err = s.WitnessService.ContactMetaFor(newcomer.AID); err != nil || m == nil || m.EntityType != "individual" {
			t.Fatalf("%s: a kind the contact proved was changed without a proof: %+v %v", route, m, err)
		}
	}
}

// rotatedTo has l replace its keys, committing to a new messaging keyset.
func rotatedTo(t *testing.T, l *signedlog.Log) *didcomm.KeySet {
	t.Helper()
	_, now := anIdentityWithKeys(t)
	now.AID = l.AID
	l.RotateSealing(theKeysetSealOf(t, now))
	return now
}

// Keys the contact has replaced prove nothing, once its longer log has been
// read by any route. Reading it is enough: the address need prove nothing, and
// need say nothing new.
func TestAContactsRetiredKeysNameNoWitnessKey(t *testing.T) {
	for route, meet := range metAt {
		for how, prove := range map[string]func(*didcomm.KeySet) http.HandlerFunc{
			"proved":     func(ks *didcomm.KeySet) http.HandlerFunc { return provenWith(ks, 0) },
			"not proved": func(*didcomm.KeySet) http.HandlerFunc { return http.NotFound },
		} {
			t.Run(route+", "+how, func(t *testing.T) {
				theirs, old := anIdentityWithKeys(t)
				s := anAgentThatKnows(t, theirs)
				short := theirs.Cut(1)
				now := rotatedTo(t, theirs)
				own := anAddressServing(t, introductionOf(theirs, theirWitnessKey), prove(now))
				meet(t, s, own.URL, theirs.AID)

				earlier := anAddressServing(t, introductionOf(short, anothersWitnessKey), provenWith(old, 0))
				metAt["meeting a counterparty"](t, s, earlier.URL, theirs.AID)
				if got := witnessKeyKeptFor(t, s, theirs.AID); got != theirWitnessKey {
					t.Fatalf("whoever holds the contact's retired keys named its witness key: %q", got)
				}
			})
		}
	}
}

// An event nobody signed is not the contact's, though it carries on from the
// log held and names keys the address does hold.
func TestAnUnsignedEventNamesNoKeysOfAContact(t *testing.T) {
	theirs, _ := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, theirs)
	strangers := rotatedTo(t, theirs)
	doc := introductionOf(theirs, anothersWitnessKey)
	records := theirs.Records()
	delete(records[len(records)-1], "cesr_signature")
	doc["kel"] = records
	stranger := anAddressServing(t, doc, provenWith(strangers, 0))
	metAt["meeting a counterparty"](t, s, stranger.URL, theirs.AID)
	if got := witnessKeyKeptFor(t, s, theirs.AID); got != theirWitnessKey {
		t.Fatalf("an unsigned event changed the contact's witness key: %q", got)
	}
	if held, err := s.DataStore.GetContactKEL(theirs.AID); err != nil || len(held.KEL) != 1 {
		t.Fatalf("an unsigned event was kept: %+v %v", held, err)
	}
}

// A proof is of one log. Where the contact's change of keys is learnt while the
// proof is on its way, a proof by the keys before it no longer counts.
func TestAProofByKeysReplacedMeanwhileIsNotKept(t *testing.T) {
	theirs, old := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, theirs)
	short := theirs.Cut(1)
	now := rotatedTo(t, theirs)

	asked, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	slow := anAddressServing(t, introductionOf(short, anothersWitnessKey), func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		<-release
		provenWith(old, 0)(w, r)
	})
	go func() {
		defer close(done)
		_, _, _ = s.EnsureKeriContact(slow.URL + "/oobi/" + theirs.AID)
	}()
	select {
	case <-asked:
	case <-done:
		t.Fatal("the address was not asked for a proof")
	}
	const newKey = "BTheirNewWitnessKey0000000000000000000000000"
	own := anAddressServing(t, introductionOf(theirs, newKey), provenWith(now, 0))
	metAt["resolving an address"](t, s, own.URL, theirs.AID)
	close(release)
	<-done
	if got := witnessKeyKeptFor(t, s, theirs.AID); got != newKey {
		t.Fatalf("a proof by replaced keys was kept over the contact's own: %q", got)
	}
}

// A contact the owner accepted before it could prove itself is asked to witness
// when it first does, and once.
func TestAContactThatProvesItselfAfterItWasAcceptedIsAskedToWitness(t *testing.T) {
	known, _ := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, known)
	asked := make(chan string, 8)
	s.WitnessService.OurEntityType = func() witness.EntityType { return witness.EntityIndividual }
	s.WitnessService.PostEvent = func(_ context.Context, url string, _ []byte) (map[string]interface{}, error) {
		asked <- url
		return map[string]interface{}{"status": "pending"}, nil
	}
	theirs, keys := anIdentityWithKeys(t)
	at := anAddressServing(t, introductionOf(theirs, theirWitnessKey), http.NotFound)
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: theirs.AID, Alias: "them", Status: "pending_inbound",
		ContactSource: witness.ContactSourceInbound, PublicKey: theirs.Key(), OobiURL: at.URL + "/oobi/" + theirs.AID}); err != nil {
		t.Fatal(err)
	}
	meet := metAt["meeting a counterparty"]
	meet(t, s, at.URL, theirs.AID)
	if rec := ownerPosts(t, s, "/api/contacts/"+theirs.AID+"/accept", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("accepting was answered %d: %s", rec.Code, rec.Body.String())
	}
	// Accepting considers it in the background, which comes to nothing yet.
	if !s.waitForBackground(20 * time.Second) {
		t.Fatal("what accepting started did not end")
	}
	if len(asked) != 0 {
		t.Fatalf("it was asked before it proved anything: %s", <-asked)
	}
	at.mu.Lock()
	at.prove = provenWith(keys, 0)
	at.mu.Unlock()
	meet(t, s, at.URL, theirs.AID)
	select {
	case url := <-asked:
		if !strings.HasPrefix(url, at.URL) {
			t.Fatalf("somebody else was asked to witness: %s", url)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the contact was not asked to witness once it had proved itself")
	}
	meet(t, s, at.URL, theirs.AID)
	if !s.waitForBackground(20*time.Second) || len(asked) != 0 {
		t.Fatal("it was asked again")
	}
}

// A kind nobody proved is shown and counts for nothing, whatever else is learned
// of the contact: a backend, from a request of its own or with a proof that
// states no kind, does not make it count.
func TestAKindNobodyProvedNeverCounts(t *testing.T) {
	known, _ := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, known)
	theirs, keys := anIdentityWithKeys(t)
	stranger := anAddressServing(t, introductionOf(theirs, anothersWitnessKey), http.NotFound)
	meet := metAt["meeting a counterparty"]
	counts := func(when, shown string) {
		t.Helper()
		m, err := s.WitnessService.ContactMetaFor(theirs.AID)
		if err != nil || m == nil || witness.NormaliseEntityType(m.EntityType) != witness.EntityUnknown {
			t.Fatalf("%s, a kind nobody proved counts: %+v %v", when, m, err)
		}
		c, err := s.DataStore.GetContact(theirs.AID)
		if err != nil || c == nil || s.viewOfContact(*c).EntityType != shown {
			t.Fatalf("%s, the kind is not shown as %q: %+v %v", when, shown, c, err)
		}
	}
	meet(t, s, stranger.URL, theirs.AID)
	counts("met", "individual")
	s.WitnessService.RecordContactCapability(theirs.AID, witness.BackendDesktop, "", "")
	counts("with a backend", "individual")

	own := introductionOf(theirs, theirWitnessKey)
	own["entity_type"] = ""
	at := anAddressServing(t, own, provenWith(keys, 0))
	meet(t, s, at.URL, theirs.AID)
	if got := witnessKeyKeptFor(t, s, theirs.AID); got != theirWitnessKey {
		t.Fatalf("the contact's proof was not believed: %q", got)
	}
	counts("proved with no kind stated", "individual")

	own = introductionOf(theirs, theirWitnessKey)
	own["entity_type"] = "organization"
	at.mu.Lock()
	at.answer = own
	at.mu.Unlock()
	meet(t, s, at.URL, theirs.AID)
	if m, err := s.WitnessService.ContactMetaFor(theirs.AID); err != nil || m == nil || m.EntityType != "organization" {
		t.Fatalf("the kind the contact proved does not count: %+v %v", m, err)
	}
}

// Somebody the owner adds while another address that serves their log is being
// asked stays as the owner added them, at their own address.
func TestAContactAddedWhileAnotherAddressIsAskedStays(t *testing.T) {
	known, _ := anIdentityWithKeys(t)
	s := anAgentThatKnows(t, known)
	theirs, keys := anIdentityWithKeys(t)
	asked, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	another := anAddressServing(t, introductionOf(theirs, anothersWitnessKey), func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		<-release
		http.NotFound(w, r)
	})
	own := anAddressServing(t, introductionOf(theirs, theirWitnessKey), provenWith(keys, 0))
	go func() {
		defer close(done)
		_, _, _ = s.EnsureKeriContact(another.URL + "/oobi/" + theirs.AID)
	}()
	select {
	case <-asked:
	case <-done:
		t.Fatal("the address was not asked for a proof")
	}
	if rec := ownerPosts(t, s, "/api/contacts", `{"trusted":true,"oobi_url":"`+own.URL+`/public/oobi/`+theirs.AID+`"}`); rec.Code != http.StatusCreated {
		t.Fatalf("adding was answered %d: %s", rec.Code, rec.Body.String())
	}
	close(release)
	<-done
	c, err := s.DataStore.GetContact(theirs.AID)
	if err != nil || c == nil || c.Status != "accepted" || c.ContactCategory != "trusted" || !strings.HasPrefix(c.OobiURL, own.URL) {
		t.Fatalf("what the owner added was overwritten: %+v %v", c, err)
	}
	if got := witnessKeyKeptFor(t, s, theirs.AID); got != theirWitnessKey {
		t.Fatalf("the contact's witness key is %q", got)
	}
}

// What the owner decides about a contact while its address is asked for a proof
// stands: an introduction that waited does not put back what it read before.
func TestTheOwnersDecisionStandsWhileAContactIsAsked(t *testing.T) {
	for decision, decide := range map[string]func(t *testing.T, s *CoreServer, aid string){
		"accepted": func(t *testing.T, s *CoreServer, aid string) {
			if rec := ownerPosts(t, s, "/api/contacts/"+aid+"/accept", `{}`); rec.Code != http.StatusOK {
				t.Fatalf("accepting was answered %d: %s", rec.Code, rec.Body.String())
			}
		},
		"removed": func(t *testing.T, s *CoreServer, aid string) {
			if err := s.DataStore.DeleteContact(aid); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(decision, func(t *testing.T) {
			known, _ := anIdentityWithKeys(t)
			s := anAgentThatKnows(t, known)
			s.EventHub = NewEventHub()
			theirs, keys := anIdentityWithKeys(t)
			asked, release := make(chan struct{}), make(chan struct{})
			at := anAddressServing(t, introductionOf(theirs, theirWitnessKey), func(w http.ResponseWriter, r *http.Request) {
				close(asked)
				<-release
				provenWith(keys, 0)(w, r)
			})
			oobi := at.URL + "/oobi/" + theirs.AID
			if err := s.DataStore.SaveContact(store.ContactRecord{AID: theirs.AID, Alias: "them", Status: "pending_inbound",
				ContactSource: witness.ContactSourceInbound, PublicKey: theirs.Key(), OobiURL: oobi}); err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(contactExchange{Kind: "introduction", SenderOOBI: oobi})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- contactRequest{}.Perform(s, InboundMessage{FromAID: theirs.AID, Body: body}) }()
			select {
			case <-asked:
			case err := <-done:
				t.Fatalf("the address was not asked for a proof: %v", err)
			}
			decide(t, s, theirs.AID)
			close(release)
			err = <-done
			c, gerr := s.DataStore.GetContact(theirs.AID)
			if gerr != nil {
				t.Fatal(gerr)
			}
			if decision == "removed" {
				if c != nil || err == nil {
					t.Fatalf("a contact the owner removed came back: %+v %v", c, err)
				}
				return
			}
			if err != nil || c == nil || c.Status != "accepted" || c.ContactSource != witness.ContactSourceInboundConfirmed {
				t.Fatalf("the owner's acceptance was undone: %+v %v", c, err)
			}
		})
	}
}
