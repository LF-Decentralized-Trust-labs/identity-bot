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

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"

	"github.com/go-chi/chi/v5"
)

// somebody is an identity with messaging keys its inception commits to, so it
// can come by every road: read at an address, and written by itself.
type somebody struct {
	log  *signedlog.Log // its key log, at the founding event
	keys *didcomm.KeySet
}

func aSomebody(t *testing.T) somebody {
	t.Helper()
	ks, err := didcomm.GenerateKeySet("to be named by its inception")
	if err != nil {
		t.Fatal(err)
	}
	kem, _ := ks.KemPub.MarshalBinary()
	dsa, _ := ks.DsaPub.MarshalBinary()
	anchor, err := iacrypto.KeySetAnchor(ks.XPub[:], kem, ks.EdPub, dsa)
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := json.Marshal(anchor)
	log := signedlog.InceptWith(t, signedlog.NewKeys(t, 4), keri.InceptionInput{Data: []json.RawMessage{seal}})
	ks.AID = log.AID
	return somebody{log: log, keys: ks}
}

// published is the log as a route is handed it.
func published(l *signedlog.Log) []map[string]interface{} { return withParsedFields(l.Records()) }

// anIdentityAgent is one with a real engine and a watcher service that has no
// watcher it trusts, as one is before its owner sets any.
func anIdentityAgent(t *testing.T) *CoreServer {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	s := witnessWithSeed(t, 7)
	s.EventHub = NewEventHub()
	s.KeriDriver = keriengine.New()
	db := s.DataStore.(*store.SQLiteStore).DB()
	s.WatcherService = watcher.NewService(watcher.NewSQLiteStore(db))
	s.WitnessService = witness.NewService(witness.NewSQLiteStore(db), s.DataStore, nil, witness.BackendDesktop)
	endsItsBackgroundWork(t, s)
	return s
}

// theWatcherGoesAway points s at a standing watcher nobody answers for. What
// this agent recorded, its open alerts included, stays.
func theWatcherGoesAway(t *testing.T, s *CoreServer) {
	t.Helper()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	if err := s.WatcherService.Store.SetConfig("default_l2_url", gone.URL); err != nil {
		t.Fatal(err)
	}
}

func theAddressOf(t *testing.T, who somebody, shown *signedlog.Log) string {
	t.Helper()
	var kel []map[string]interface{}
	key := who.log.Key()
	if shown != nil {
		kel, key = published(shown), shown.Key()
	}
	return aPeerServing(t, who.log.AID, key, kel).URL + "/oobi/" + who.log.AID
}

// asksToConnect sends who's first message to s, carrying shown.
func asksToConnect(t *testing.T, s *CoreServer, who somebody, shown *signedlog.Log) *httptest.ResponseRecorder {
	t.Helper()
	return asksToConnectWhile(t, context.Background(), s, who, shown)
}

// asksToConnectWhile is asksToConnect over a connection that lasts as long as ctx.
func asksToConnectWhile(t *testing.T, ctx context.Context, s *CoreServer, who somebody, shown *signedlog.Log) *httptest.ResponseRecorder {
	t.Helper()
	const ourAID = "EReceiver"
	ours, err := s.keySetFor(ourAID)
	if err != nil {
		t.Fatal(err)
	}
	did, err := ours.DID()
	if err != nil {
		t.Fatal(err)
	}
	env, err := didcomm.PackAuthcrypt(who.keys, did, &didcomm.JWM{
		ID: "msg-" + time.Now().Format(time.RFC3339Nano), Type: didcomm.TypeContactRequest, ExpiresTime: inAMinute(),
		From: "did:keri:" + who.log.AID, To: []string{"did:keri:" + ourAID}, Body: json.RawMessage(`{"alias":"somebody"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = shown.Records()
	raw, _ := json.Marshal(env)
	rec := httptest.NewRecorder()
	s.handleDIDCommInbound(rec, httptest.NewRequest(http.MethodPost, "/didcomm", bytes.NewReader(raw)).WithContext(ctx))
	return rec
}

// isAContact records who as a contact held with the log held, met at oobi.
func isAContact(t *testing.T, s *CoreServer, who somebody, held *signedlog.Log, oobi, status string) {
	t.Helper()
	if err := holdVerified(t, s, held); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveContact(store.ContactRecord{
		AID: who.log.AID, Alias: "somebody", OobiURL: oobi, PublicKey: held.Key(), Verified: true, Status: status,
		ContactSource: "keri", ContactCategory: "trusted",
	}); err != nil {
		t.Fatal(err)
	}
}

// introducesItself is who telling s, in a message it may send, to read its log
// at oobi.
func introducesItself(s *CoreServer, who somebody, oobi string) error {
	body, _ := json.Marshal(contactExchange{Kind: "introduction", SenderOOBI: oobi})
	return contactRequest{}.Perform(s, InboundMessage{FromAID: who.log.AID, Body: body})
}

// theOwnerAccepts is the owner accepting a request to connect.
func theOwnerAccepts(s *CoreServer, aid string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Post("/contacts/{aid}/accept", s.handleAcceptContact)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/contacts/"+aid+"/accept", strings.NewReader("{}")))
	return rec
}

// A road somebody's key log comes in by. It says why it let nobody in, or "".
type road struct {
	name string
	// before is what this agent holds of somebody already.
	before func(t *testing.T, s *CoreServer, who somebody, oobi string)
	take   func(t *testing.T, s *CoreServer, who somebody, shown *signedlog.Log, oobi string) string
}

func said(rec *httptest.ResponseRecorder) string {
	if rec.Code < 300 {
		return ""
	}
	return rec.Body.String()
}

func why(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func everyRoad() []road {
	holding := func(status string) func(*testing.T, *CoreServer, somebody, string) {
		return func(t *testing.T, s *CoreServer, who somebody, oobi string) {
			isAContact(t, s, who, who.log, oobi, status)
		}
	}
	post := func(h func(*CoreServer) http.HandlerFunc) func(*testing.T, *CoreServer, somebody, *signedlog.Log, string) string {
		return func(t *testing.T, s *CoreServer, _ somebody, _ *signedlog.Log, oobi string) string {
			return said(aRecordedPost(h(s), "/", map[string]interface{}{"oobi_url": oobi, "alias": "x"}))
		}
	}
	return []road{
		{"added by address", nil, post(func(s *CoreServer) http.HandlerFunc { return s.handleAddContact })},
		{"looked up by address", nil, post(func(s *CoreServer) http.HandlerFunc { return s.handleResolveOobiContact })},
		{"scanned", nil, func(t *testing.T, s *CoreServer, _ somebody, _ *signedlog.Log, oobi string) string {
			_, _, err := s.EnsureKeriContact(oobi)
			return why(err)
		}},
		{"scanned, a contact already", holding("accepted"), func(t *testing.T, s *CoreServer, _ somebody, _ *signedlog.Log, oobi string) string {
			_, _, err := s.EnsureKeriContact(oobi)
			return why(err)
		}},
		{"a contact's key read again", holding("accepted"), func(t *testing.T, s *CoreServer, who somebody, _ *signedlog.Log, _ string) string {
			got := s.contactKeyForUse(who.log.AID)
			if got.State == kelVerifiedNow {
				return ""
			}
			return "not used: " + got.Reason
		}},
		{"a first message", nil, func(t *testing.T, s *CoreServer, who somebody, shown *signedlog.Log, _ string) string {
			return said(asksToConnect(t, s, who, shown))
		}},
		{"introduced by itself, a contact already", holding("accepted"), func(t *testing.T, s *CoreServer, who somebody, _ *signedlog.Log, oobi string) string {
			return why(introducesItself(s, who, oobi))
		}},
	}
}

// Whoever has shown two signed histories is refused by every road, not only
// where the owner adds a contact by address. Nothing of them is recorded.
//
// Fails when any road goes on without asking the watcher.
func TestAnIdentityWithTwoHistoriesIsRefusedOnEveryRoad(t *testing.T) {
	for _, r := range everyRoad() {
		t.Run(r.name, func(t *testing.T) {
			s, who := anIdentityAgent(t), aSomebody(t)
			shown, rival := who.log.Fork().Interact("shown here"), who.log.Fork().Interact("shown to others")
			aStandingWatcherHolding(t, s, who.log.AID, published(rival))
			oobi := theAddressOf(t, who, shown)
			if r.before != nil {
				r.before(t, s, who, oobi)
			}
			if r.take(t, s, who, shown, oobi) == "" {
				t.Fatal("somebody with two histories was let in")
			}
			held, _ := s.DataStore.GetContactKEL(who.log.AID)
			c, _ := s.DataStore.GetContact(who.log.AID)
			if r.before == nil && (held != nil || c != nil) {
				t.Fatalf("something was recorded all the same: %+v %+v", held, c)
			}
			if r.before != nil && (held == nil || len(held.KEL) != who.log.Len()) {
				t.Fatalf("the log held before was changed: %+v", held)
			}
		})
	}
}

// An alert once open is asked by every road, with the watcher that found it no
// longer reachable, and where nothing but the open alert says anything: the log
// shown now is the very one this agent saw first, or none at all.
//
// Fails when a road asks only the watcher, or skips a log that is not served.
func TestAnOpenAlertIsAskedOnEveryRoad(t *testing.T) {
	raise := func(t *testing.T, s *CoreServer, who somebody, shown *signedlog.Log) {
		t.Helper()
		aStandingWatcherHolding(t, s, who.log.AID, published(who.log.Fork().Interact("shown to others")))
		if _, err := s.checkKeyLog(context.Background(), shownKeyLog{AID: who.log.AID, Records: published(shown), Source: watcher.SourceOOBI}); err == nil {
			t.Fatal("setup: no alert was raised")
		}
		theWatcherGoesAway(t, s)
	}
	for _, r := range everyRoad() {
		t.Run(r.name, func(t *testing.T) {
			s, who := anIdentityAgent(t), aSomebody(t)
			shown := who.log.Fork().Interact("shown here")
			raise(t, s, who, shown)
			oobi := theAddressOf(t, who, shown)
			if r.before != nil {
				r.before(t, s, who, oobi)
			}
			if r.take(t, s, who, shown, oobi) == "" {
				t.Fatal("let in with an alert open")
			}
		})
	}
	for _, name := range []string{"added by address", "scanned"} {
		t.Run(name+", serving no key history", func(t *testing.T) {
			s, who := anIdentityAgent(t), aSomebody(t)
			raise(t, s, who, who.log.Fork().Interact("shown here"))
			for _, r := range everyRoad() {
				if r.name == name && r.take(t, s, who, nil, theAddressOf(t, who, nil)) == "" {
					t.Fatal("let in by showing no history")
				}
			}
		})
	}
	t.Run("the owner accepts a request that waited", func(t *testing.T) {
		s, who := anIdentityAgent(t), aSomebody(t)
		shown := who.log.Fork().Interact("shown here")
		if got := said(asksToConnect(t, s, who, shown)); got != "" {
			t.Fatalf("setup: %s", got)
		}
		raise(t, s, who, shown)
		if rec := theOwnerAccepts(s, who.log.AID); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"duplicity"`) {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if c, _ := s.DataStore.GetContact(who.log.AID); c == nil || c.Status != "pending_inbound" {
			t.Fatalf("the request should still wait: %+v", c)
		}
	})
	t.Run("a check remembered from before the alert", func(t *testing.T) {
		s, who := anIdentityAgent(t), aSomebody(t)
		shown := who.log.Fork().Interact("shown here")
		isAContact(t, s, who, who.log, theAddressOf(t, who, shown), "accepted")
		if got := s.contactKeyForUse(who.log.AID); got.State != kelVerifiedNow {
			t.Fatalf("setup: %+v", got)
		}
		raise(t, s, who, shown)
		if got := s.contactKeyForUse(who.log.AID); got.State != kelFailed || got.Key != "" {
			t.Fatalf("a key checked before the alert was still handed out: %+v", got)
		}
	})
}

// When the alert is settled the same person is let in again, at once: a refusal
// for an open alert is not remembered.
func TestOnceTheAlertIsResolvedTheContactIsUsedAgainAtOnce(t *testing.T) {
	s, who := anIdentityAgent(t), aSomebody(t)
	shown := who.log.Fork().Interact("shown here")
	aStandingWatcherHolding(t, s, who.log.AID, published(who.log.Fork().Interact("shown to others")))
	isAContact(t, s, who, who.log, theAddressOf(t, who, shown), "accepted")
	if got := s.contactKeyForUse(who.log.AID); got.State != kelFailed {
		t.Fatalf("setup: %+v", got)
	}
	theWatcherGoesAway(t, s)
	alerts, err := s.WatcherService.DisclosableAlerts(who.log.AID)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("setup: %v %v", alerts, err)
	}
	if err := s.WatcherService.ResolveAlert(alerts[0].ID, "spoke with them"); err != nil {
		t.Fatal(err)
	}
	if got := s.contactKeyForUse(who.log.AID); got.State != kelVerifiedNow {
		t.Fatalf("still refused: %+v", got)
	}
}

// Nobody honest is kept out, by any road. Each case is an ordinary thing that
// happens to an ordinary identity.
//
// Fails when a road refuses where nothing was proven, or when a rotation or a
// recovery is read as a second history.
func TestNobodyHonestIsKeptOutOnAnyRoad(t *testing.T) {
	for _, c := range []struct {
		name string
		// shown is what the identity shows now; held is what the watcher holds,
		// nil for no watcher.
		shown, watcher func(*signedlog.Log) *signedlog.Log
		away           bool
		keyAt          int // the key in force that must be kept
	}{
		{name: "no watcher is set",
			shown: func(l *signedlog.Log) *signedlog.Log { return l.Fork().Interact("a") }},
		{name: "the watcher cannot be reached", away: true,
			shown:   func(l *signedlog.Log) *signedlog.Log { return l.Fork().Interact("a") },
			watcher: func(l *signedlog.Log) *signedlog.Log { return l }},
		{name: "the watcher holds the same",
			shown:   func(l *signedlog.Log) *signedlog.Log { return l.Fork() },
			watcher: func(l *signedlog.Log) *signedlog.Log { return l }},
		{name: "a rotation the watcher has not seen", keyAt: 1,
			shown:   func(l *signedlog.Log) *signedlog.Log { return l.Fork().Rotate() },
			watcher: func(l *signedlog.Log) *signedlog.Log { return l }},
		{name: "a rotation only the watcher has seen", keyAt: 1,
			shown:   func(l *signedlog.Log) *signedlog.Log { return l.Fork() },
			watcher: func(l *signedlog.Log) *signedlog.Log { return l.Fork().Rotate() }},
		{name: "a recovery, where the watcher holds what a thief signed", keyAt: 1,
			shown:   func(l *signedlog.Log) *signedlog.Log { return l.Fork().Rotate() },
			watcher: func(l *signedlog.Log) *signedlog.Log { return l.Fork().Interact("a thief's") }},
	} {
		for _, r := range everyRoad() {
			t.Run(c.name+", "+r.name, func(t *testing.T) {
				s, who := anIdentityAgent(t), aSomebody(t)
				shown := c.shown(who.log)
				if c.watcher != nil {
					aStandingWatcherHolding(t, s, who.log.AID, published(c.watcher(who.log)))
				}
				if c.away {
					theWatcherGoesAway(t, s)
				}
				oobi := theAddressOf(t, who, shown)
				if r.before != nil {
					r.before(t, s, who, oobi)
				}
				if no := r.take(t, s, who, shown, oobi); no != "" {
					t.Fatalf("an honest identity was refused: %s", no)
				}
				if a, _ := s.WatcherService.DisclosableAlerts(who.log.AID); len(a) != 0 {
					t.Fatalf("an alert was raised about it: %+v", a)
				}
				held, _ := s.DataStore.GetContactKEL(who.log.AID)
				if held == nil || !held.KelVerified || held.CurrentPublicKey != who.log.KeyAt(c.keyAt) {
					t.Fatalf("the log kept is %+v, want one that ends on key %d", held, c.keyAt)
				}
			})
		}
	}
}

// Somebody takes their identity back after a thief signed with their key: the
// contact held the thief's event, and the recovery rotation replaces it. The
// contact goes on with the new key, with no alert, by every road.
func TestAContactThatRecoveredIsTakenOnWithItsNewKey(t *testing.T) {
	for _, r := range everyRoad() {
		if r.before == nil {
			continue
		}
		t.Run(r.name, func(t *testing.T) {
			s, who := anIdentityAgent(t), aSomebody(t)
			stolen, recovered := who.log.Fork().Interact("a thief's"), who.log.Fork().Rotate()
			oobi := theAddressOf(t, who, recovered)
			isAContact(t, s, who, stolen, oobi, "accepted")
			if _, err := s.checkKeyLog(context.Background(), shownKeyLog{AID: who.log.AID, Records: published(stolen), Source: watcher.SourceOOBI}); err != nil {
				t.Fatal(err)
			}
			if no := r.take(t, s, who, recovered, oobi); no != "" {
				t.Fatalf("refused after a recovery: %s", no)
			}
			if got := s.contactKeyForUse(who.log.AID); got.State != kelVerifiedNow || got.Key != recovered.Key() {
				t.Fatalf("the contact's key is %+v, want the recovered one %s", got, recovered.Key())
			}
		})
	}
}

// A contact verified long ago is handed back as it is held: its tier, its name
// and our own identifier for it are not touched by the check.
func TestAContactVerifiedBeforeIsHandedBackAsItIs(t *testing.T) {
	s, who := anIdentityAgent(t), aSomebody(t)
	oobi := theAddressOf(t, who, who.log)
	first, created, err := s.EnsureKeriContact(oobi)
	if err != nil || !created || !first.Verified {
		t.Fatalf("setup: %+v %v %v", first, created, err)
	}
	if _, err := s.raiseContactTo("trusted", who.log.AID); err != nil {
		t.Fatal(err)
	}
	aStandingWatcherHolding(t, s, who.log.AID, published(who.log))
	again, created, err := s.EnsureKeriContact(oobi)
	if err != nil || created || !again.Verified || again.ContactCategory != "trusted" || again.RelationshipAID != first.RelationshipAID {
		t.Fatalf("%+v created=%v err=%v", again, created, err)
	}
}

// One person with two devices, one of which is an event behind the other. Met
// by either first, they are one contact, there is no alert, and the later log
// is the one held.
func TestSomebodyWithTwoDevicesIsOneContact(t *testing.T) {
	for _, laptopFirst := range []bool{true, false} {
		s, who := anIdentityAgent(t), aSomebody(t)
		phone, laptop := who.log.Fork().Rotate(), who.log
		order := []*signedlog.Log{phone, laptop}
		if laptopFirst {
			order = []*signedlog.Log{laptop, phone}
		}
		for i, device := range order {
			c, created, err := s.EnsureKeriContact(theAddressOf(t, who, device))
			if err != nil || created != (i == 0) || c.AID != who.log.AID {
				t.Fatalf("laptop first %v, device %d: %+v created=%v err=%v", laptopFirst, i, c, created, err)
			}
		}
		if a, _ := s.WatcherService.DisclosableAlerts(who.log.AID); len(a) != 0 {
			t.Fatalf("an alert was raised about one person's two devices: %+v", a)
		}
		held, _ := s.DataStore.GetContactKEL(who.log.AID)
		if held == nil || held.CurrentPublicKey != phone.Key() {
			t.Fatalf("laptop first %v: held %+v, want the phone's key %s", laptopFirst, held, phone.Key())
		}
	}
}

// The two ways to check a credential give one answer about its issuer: with a
// watcher that proves the issuer's log forked neither calls it valid, and with
// one that agrees, or none reachable, both do.
//
// Fails when the chain check reads the issuer's log without asking about it.
func TestBothCredentialChecksAskAboutTheIssuer(t *testing.T) {
	for _, c := range []struct {
		name         string
		forked, away bool
	}{{"the watcher proves a fork", true, false}, {"the watcher agrees", false, false}, {"the watcher cannot be reached", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			w := aGateWorldHolding(t, true, logHeldAsContact)
			held, err := w.s.DataStore.GetContactKEL(w.issuer)
			if err != nil || held == nil || len(held.KEL) < 2 {
				t.Fatalf("the issuer's log: %v", err)
			}
			records := withParsedFields(held.KEL)
			watched, n := records, len(records)
			if c.forked {
				watched = append(append([]map[string]interface{}{}, records[:n-1]...), aRivalAtThePlaceOfTheLastEvent(t, w, records[n-2], n-1))
			}
			aStandingWatcherHolding(t, w.s, w.issuer, watched)
			if c.away {
				theWatcherGoesAway(t, w.s)
			}
			one := aRecordedPost(w.s.handleVerifyCredential, "/api/credential/verify", map[string]interface{}{"acdc_json": w.acdc})
			chain := aRecordedPost(w.s.handleVerifyCredentialChain, "/api/credentials/verify", map[string]interface{}{"acdc_json_b64": w.acdc})
			oneValid := one.Code == http.StatusOK && strings.Contains(one.Body.String(), `"verified":true`)
			chainValid := chain.Code == http.StatusOK && strings.Contains(chain.Body.String(), `"valid":true`)
			if oneValid == c.forked || chainValid == c.forked {
				t.Fatalf("one check says %v, the chain check %v:\n%d %s\n%d %s", oneValid, chainValid,
					one.Code, one.Body.String(), chain.Code, chain.Body.String())
			}
		})
	}
}

// What an issuer's witnesses hold beyond the log kept here is asked about too,
// before a credential is judged by it and before it is kept.
//
// Fails when a caught-up log is used on the strength of the shorter one's check.
func TestACaughtUpIssuerLogIsAskedAboutBeforeItIsUsed(t *testing.T) {
	for _, forked := range []bool{false, true} {
		w, iss, _, _ := aWorldWhereTheVerifierIsBehind(t, true)
		pointTheBootstrapPoolAt(t, w.bob.witnessKey, w.base)
		cred, err := readCredentialHere(iss.AcdcJsonB64)
		if err != nil {
			t.Fatal(err)
		}
		scout := agentWithNoIdentity(t)
		scout.KeriDriver = keriengine.New()
		longer, ok := drivers.RecordsFromVerifiedBytes(scout.issuanceLogForVerification(cred, w.kel).issuerKel)
		if !ok || len(longer) <= len(w.kel) {
			t.Fatal("setup: nothing to catch up")
		}
		var watched []map[string]interface{}
		if forked {
			at := len(w.kel) // the first event beyond the log held
			prior, err := keri.ParseEvent(mustDecode(t, longer[at-1]["raw_bytes_b64"].(string)))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: w.c.aid, PriorSAID: prior.SAID, SN: at,
				Data: []json.RawMessage{json.RawMessage(`{"d":"a-rival"}`)}})
			if err != nil {
				t.Fatal(err)
			}
			watched = append(append([]map[string]interface{}{}, longer[:at]...), withParsedFields([]map[string]interface{}{{
				"event_json": string(raw), "raw_bytes_b64": b64s(raw), "cesr_signature": sign(t, w.c.signers[0], raw)}})...)
		}
		s := anIdentityAgent(t)
		if err := s.DataStore.SaveContactKEL(storeRecord(w.c.aid, w.kel)); err != nil {
			t.Fatal(err)
		}
		if !forked {
			// The watcher has seen no more than this agent has.
			held, _ := drivers.RecordsFromVerifiedBytes(w.kel)
			aStandingWatcherHolding(t, s, w.c.aid, held)
		} else {
			// Shown the rival branch first, this agent's own record holds it.
			if _, err := s.checkKeyLog(context.Background(), shownKeyLog{AID: w.c.aid, Records: watched, Source: watcher.SourceCredential}); err != nil {
				t.Fatal(err)
			}
		}
		_, err = s.issuerForVerification(context.Background(), cred)
		if (err != nil) != forked || forked && !stoppedKeyLog(err).result.Duplicity() {
			t.Fatalf("forked=%v: %v", forked, err)
		}
		kept, _ := s.DataStore.GetContactKEL(w.c.aid)
		if kept == nil || forked && len(kept.KEL) != len(w.kel) || !forked && len(kept.KEL) != len(longer) {
			t.Fatalf("forked=%v: %d events kept, held %d, the longer log has %d", forked, len(kept.KEL), len(w.kel), len(longer))
		}
	}
}

// A contact's new address is not looked for while an alert about them is open,
// and is with none open and no watcher to ask.
func TestNoAddressIsTakenForSomebodyWithAnOpenAlert(t *testing.T) {
	c := aContactWithWitnesses(t, true, func(c heldIdentity) map[string]any {
		return recordObject(signedRecord(t, c.aid, "https://moved.example.com:443", time.Minute, c.seeds[0]))
	})
	c.core.WatcherService = watcher.NewService(watcher.NewSQLiteStore(c.core.DataStore.(*store.SQLiteStore).DB()))
	if found, err := c.core.RecoverContactEndpoint(c.contact.aid); err != nil || found.Origin != "https://moved.example.com:443" {
		t.Fatalf("with no alert open: %+v %v", found, err)
	}
	if _, err := c.core.WatcherService.Store.InsertDuplicityAlert(watcher.DuplicityAlert{AID: c.contact.aid, Kind: watcher.AlertKindDuplicity}); err != nil {
		t.Fatal(err)
	}
	if found, err := c.core.RecoverContactEndpoint(c.contact.aid); err == nil || stoppedKeyLog(err) == nil {
		t.Fatalf("with an alert open: %+v %v", found, err)
	}
}
