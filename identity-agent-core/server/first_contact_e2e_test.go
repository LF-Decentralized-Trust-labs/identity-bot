package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// An engine that accepts a key history as sound. The validation itself is
// exercised against the real KERI library elsewhere; what this covers is what
// this agent does with the answer.
func acceptingKELDriver(t *testing.T) *driverfake.Engine {
	t.Helper()
	accept := func(string, []map[string]interface{}) (*drivers.DriverValidateKELResponse, error) {
		return &drivers.DriverValidateKELResponse{
			KelVerified: true, EventsValidated: 1, CurrentPublicKey: fixtureKey,
		}, nil
	}
	return &driverfake.Engine{
		ValidateKELFunc: accept,
		ValidateKELBytesFunc: func(in drivers.ValidateKELInput) (*drivers.DriverValidateKELResponse, error) {
			return accept(in.AID, nil)
		},
	}
}

// A stranger's inception event, committing to the keys it will actually use.
// fixtureKey is the key a fixture log's establishment event names when it names none.
const fixtureKey = "DFixtureEstablishedKey0000000000000000000000"

func inceptionCommittingTo(t *testing.T, aid string, ks *didcomm.KeySet, key ...string) []map[string]interface{} {
	t.Helper()
	kem, err := ks.KemPub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	dsa, err := ks.DsaPub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := iacrypto.KeySetAnchor(ks.XPub[:], kem, ks.EdPub, dsa)
	if err != nil {
		t.Fatal(err)
	}
	ev := map[string]interface{}{
		"v": "KERI10JSON", "t": "icp", "s": "0", "i": aid, "d": aid,
		"a": []interface{}{anchor},
	}
	if len(key) > 0 {
		ev["k"] = []interface{}{key[0]}
	}
	return withTheBytesItWasVerifiedBy(t, ev)
}

// withTheBytesItWasVerifiedBy gives each event the raw bytes a verified log
// is kept with. A log is kept as verified only if it carries them, and what is
// read back is derived from them, so a fixture for a verified log has to.
func withTheBytesItWasVerifiedBy(t *testing.T, events ...map[string]interface{}) []map[string]interface{} {
	t.Helper()
	out := make([]map[string]interface{}, 0, len(events))
	for _, ev := range events {
		// A kept log's current key is worked out from its events, so an
		// establishment event that names no key gets the fixture's.
		switch ev["t"] {
		case "icp", "rot", "dip", "drt":
			if _, has := ev["k"]; !has {
				keyed := make(map[string]interface{}, len(ev)+1)
				for k, v := range ev {
					keyed[k] = v
				}
				keyed["k"] = []interface{}{fixtureKey}
				ev = keyed
			}
		}
		raw, err := keyEventBytes(ev)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, map[string]interface{}{
			"event_json": string(raw), "raw_bytes_b64": base64.StdEncoding.EncodeToString(raw),
		})
	}
	return out
}

// keyEventBytes serialises a fixture event as a KERI parser reads one: a KERI
// version string as the first field, then the rest. A Go map marshals its keys
// in alphabetical order, which would put "a" or "d" ahead of "v", and bytes
// whose first field is not a version string are not a key event. The size the
// version string declares is not checked by anything these fixtures reach.
func keyEventBytes(ev map[string]interface{}) ([]byte, error) {
	body := make(map[string]interface{}, len(ev))
	for k, v := range ev {
		if k != "v" {
			body[k] = v
		}
	}
	rest, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	raw := []byte(`{"v":"KERI10JSON000000_"`)
	if len(rest) > 2 {
		raw = append(append(raw, ','), rest[1:]...)
	} else {
		raw = append(raw, '}')
	}
	return raw, nil
}

// The whole point, end to end through the public endpoint: two agents that have
// never met, and nothing fetched by either.
func TestAStrangerCarryingProofGetsInFrontOfTheOwner(t *testing.T) {
	const strangerAID = "EStrangerWithProof"
	receiver := witnessWithSeed(t, 1)
	receiver.KeriDriver = acceptingKELDriver(t)

	// The receiver's own identity, which the stranger addresses.
	const ourAID = "EReceiver"
	ourKeys, err := receiver.keySetFor(ourAID)
	if err != nil {
		t.Fatal(err)
	}
	ourDID, err := ourKeys.DID()
	if err != nil {
		t.Fatal(err)
	}

	// The stranger, and the history that commits to its keys.
	strangerKeys, err := didcomm.GenerateKeySet(strangerAID)
	if err != nil {
		t.Fatal(err)
	}
	kel := inceptionCommittingTo(t, strangerAID, strangerKeys)

	body, _ := json.Marshal(map[string]string{"alias": "A Stranger"})
	jwm := &didcomm.JWM{
		ID: "msg-first", Type: didcomm.TypeContactRequest, ExpiresTime: inAMinute(),
		From: "did:keri:" + strangerAID, To: []string{"did:keri:" + ourAID},
		Body: body,
	}
	env, err := didcomm.PackAuthcrypt(strangerKeys, ourDID, jwm)
	if err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = kel

	raw, _ := json.Marshal(env)
	w := httptest.NewRecorder()
	receiver.handleDIDCommInbound(w, httptest.NewRequest(http.MethodPost, "/didcomm", bytes.NewReader(raw)))

	if w.Code != http.StatusAccepted {
		t.Fatalf("a stranger carrying proof was refused: %d %s", w.Code, w.Body.String())
	}

	rec, _ := receiver.DataStore.GetContact(strangerAID)
	if rec == nil {
		t.Fatal("nothing was put in front of the owner")
	}
	if rec.Status == "accepted" {
		t.Fatalf("proving a name was treated as being agreed to: %q", rec.Status)
	}
	if _, known := receiver.peersInTest()[strangerAID]; known {
		t.Fatal("a stranger was registered as a peer before the owner agreed")
	}
}

// The same stranger, carrying the same proof, but from the other realm: a
// development-realm agent reaching a production one over DIDComm. It is refused
// before anything is kept, so a cross-realm relationship cannot form on this
// transport either. (The test binary is a production build, so a connect request
// tagged "dev" is the cross-realm case.)
func TestAStrangerFromTheOtherRealmIsRefused(t *testing.T) {
	const strangerAID = "EStrangerOtherRealm"
	receiver := witnessWithSeed(t, 1)
	receiver.KeriDriver = acceptingKELDriver(t)

	const ourAID = "EReceiver"
	ourKeys, err := receiver.keySetFor(ourAID)
	if err != nil {
		t.Fatal(err)
	}
	ourDID, err := ourKeys.DID()
	if err != nil {
		t.Fatal(err)
	}

	strangerKeys, err := didcomm.GenerateKeySet(strangerAID)
	if err != nil {
		t.Fatal(err)
	}
	kel := inceptionCommittingTo(t, strangerAID, strangerKeys)

	// The one difference from the accepted case: the connect request says the
	// sender runs in the development realm.
	body, _ := json.Marshal(map[string]string{"alias": "A Dev Stranger", "realm": "dev"})
	jwm := &didcomm.JWM{
		ID: "msg-cross-realm", Type: didcomm.TypeContactRequest, ExpiresTime: inAMinute(),
		From: "did:keri:" + strangerAID, To: []string{"did:keri:" + ourAID},
		Body: body,
	}
	env, err := didcomm.PackAuthcrypt(strangerKeys, ourDID, jwm)
	if err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = kel

	raw, _ := json.Marshal(env)
	w := httptest.NewRecorder()
	receiver.handleDIDCommInbound(w, httptest.NewRequest(http.MethodPost, "/didcomm", bytes.NewReader(raw)))

	if w.Code != http.StatusConflict {
		t.Fatalf("a cross-realm stranger was not refused with a conflict: %d %s", w.Code, w.Body.String())
	}
	if rec, _ := receiver.DataStore.GetContact(strangerAID); rec != nil {
		t.Fatalf("a cross-realm stranger was recorded anyway: status %q", rec.Status)
	}
}

// Keys that the presented history does not commit to must not open anything.
// This is the substitution the whole scheme exists to refuse.
func TestAStrangerCannotPresentSomebodyElsesHistory(t *testing.T) {
	const strangerAID = "EImpostor"
	receiver := witnessWithSeed(t, 1)
	receiver.KeriDriver = acceptingKELDriver(t)

	ourKeys, _ := receiver.keySetFor("EReceiver")
	ourDID, _ := ourKeys.DID()

	// Sends with one keyset, presents a history committing to another.
	actual, _ := didcomm.GenerateKeySet(strangerAID)
	other, _ := didcomm.GenerateKeySet(strangerAID)

	body, _ := json.Marshal(map[string]string{"alias": "Not Me"})
	jwm := &didcomm.JWM{
		ID: "msg-forged", Type: didcomm.TypeContactRequest, ExpiresTime: inAMinute(),
		From: "did:keri:" + strangerAID, To: []string{"did:keri:EReceiver"},
		Body: body,
	}
	env, err := didcomm.PackAuthcrypt(actual, ourDID, jwm)
	if err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = inceptionCommittingTo(t, strangerAID, other)

	raw, _ := json.Marshal(env)
	w := httptest.NewRecorder()
	receiver.handleDIDCommInbound(w, httptest.NewRequest(http.MethodPost, "/didcomm", bytes.NewReader(raw)))

	if w.Code == http.StatusAccepted {
		t.Fatal("an envelope opened with keys the presented history does not commit to")
	}
	if rec, _ := receiver.DataStore.GetContact(strangerAID); rec != nil {
		t.Fatal("a request was recorded for a sender that never proved who it was")
	}
}

// However well identified, a stranger may only ask to connect.
func TestAStrangerCannotDeliverACredential(t *testing.T) {
	const strangerAID = "EWellIdentifiedStranger"
	receiver := witnessWithSeed(t, 1)
	receiver.KeriDriver = acceptingKELDriver(t)

	ourKeys, _ := receiver.keySetFor("EReceiver")
	ourDID, _ := ourKeys.DID()
	strangerKeys, _ := didcomm.GenerateKeySet(strangerAID)

	body, _ := json.Marshal(map[string]string{"said": "ECred", "acdc_json": "{}"})
	jwm := &didcomm.JWM{
		ID: "msg-sneak", Type: didcomm.TypeCredentialIssuance,
		From: "did:keri:" + strangerAID, To: []string{"did:keri:EReceiver"},
		Body: body,
	}
	env, err := didcomm.PackAuthcrypt(strangerKeys, ourDID, jwm)
	if err != nil {
		t.Fatal(err)
	}
	env.SenderKEL = inceptionCommittingTo(t, strangerAID, strangerKeys)

	raw, _ := json.Marshal(env)
	w := httptest.NewRecorder()
	receiver.handleDIDCommInbound(w, httptest.NewRequest(http.MethodPost, "/didcomm", bytes.NewReader(raw)))

	if w.Code == http.StatusAccepted {
		t.Fatal("a stranger delivered a credential by proving who they were")
	}
	if creds, _ := receiver.DataStore.GetCredentials(); len(creds) != 0 {
		t.Fatal("a credential from a stranger was stored")
	}
}

// Approving a request uses the history that was checked when it arrived, rather
// than asking again — the owner agrees to what they were shown.
func TestApprovingAStrangerEstablishesThemFromWhatWasVerified(t *testing.T) {
	const strangerAID = "EApprovedStranger"
	s := witnessWithSeed(t, 1)
	s.KeriDriver = acceptingKELDriver(t)

	strangerKeys, _ := didcomm.GenerateKeySet(strangerAID)
	kel := inceptionCommittingTo(t, strangerAID, strangerKeys)
	if err := s.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: strangerAID, KEL: kel, KelVerified: true, EventsValidated: 1,
	}); err != nil {
		t.Fatal(err)
	}

	agreesToHear(t, s, strangerAID)
	if err := s.registerPeerFromVerifiedHistory(strangerAID,
		"http://stranger.example/public/oobi/"+strangerAID); err != nil {
		t.Fatalf("approving did not establish the peer: %v", err)
	}

	peer, known := s.peersInTest()[strangerAID]
	if !known {
		t.Fatal("an approved stranger was not established as a peer")
	}
	// The keys recorded must be the ones the history committed to.
	want, _ := strangerKeys.DID()
	if peer.DID.X25519 != want.X25519 || peer.DID.Ed != want.Ed {
		t.Fatal("the peer was recorded with keys other than the ones that were verified")
	}
	if peer.Endpoint != "http://stranger.example/didcomm" {
		t.Fatalf("peer endpoint is %q", peer.Endpoint)
	}
}

// Knowing who somebody is does not tell you where they are.
func TestAnApprovedStrangerWithNoAddressIsNotEstablished(t *testing.T) {
	const strangerAID = "ENoAddress"
	s := witnessWithSeed(t, 1)
	strangerKeys, _ := didcomm.GenerateKeySet(strangerAID)
	_ = s.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: strangerAID, KEL: inceptionCommittingTo(t, strangerAID, strangerKeys),
		KelVerified: true, EventsValidated: 1,
	})
	if err := s.registerPeerFromVerifiedHistory(strangerAID, ""); err == nil {
		t.Fatal("a peer was recorded with no address to reach it at")
	}
	if _, known := s.peersInTest()[strangerAID]; known {
		t.Fatal("a peer was recorded despite having no address")
	}
}

// A stranger can present somebody else's genuine bytes beside an event_json
// that names their own keys. The history checks out (the verdict covers the
// bytes), so the keys must come from the bytes, or the connect request is
// recorded under the other person's identifier with the stranger's keys.
func TestAStrangerCannotPutTheirKeysBesideSomeoneElsesBytes(t *testing.T) {
	const victimAID = "EVictimWhoseBytesAreGenuine"
	s := witnessWithSeed(t, 1)
	s.KeriDriver = acceptingKELDriver(t)

	victimKeys, err := didcomm.GenerateKeySet(victimAID)
	if err != nil {
		t.Fatal(err)
	}
	attackerKeys, err := didcomm.GenerateKeySet(victimAID)
	if err != nil {
		t.Fatal(err)
	}
	genuine := inceptionCommittingTo(t, victimAID, victimKeys)
	forged := inceptionCommittingTo(t, victimAID, attackerKeys)

	presented := []map[string]interface{}{{
		"raw_bytes_b64": genuine[0]["raw_bytes_b64"],
		"event_json":    forged[0]["event_json"],
	}}

	did, _, err := s.identifyStranger(victimAID, presented)
	if err != nil {
		t.Fatal(err)
	}
	want, err := victimKeys.DID()
	if err != nil {
		t.Fatal(err)
	}
	if did.Ed != want.Ed || did.X25519 != want.X25519 || did.MlKem != want.MlKem || did.Dsa != want.Dsa {
		t.Fatal("the keys were taken from the edited event text instead of the verified bytes")
	}

	// A history with no bytes cannot have been verified by them, so it names nobody.
	if _, _, err := s.identifyStranger(victimAID, []map[string]interface{}{{"event_json": forged[0]["event_json"]}}); err == nil {
		t.Fatal("a history without bytes identified somebody")
	}
}

// A contact log that was not verified holds the key its peer served, which is
// the peer's say-so about itself. It is not a key for anybody.
func TestAnUnverifiedContactLogYieldsNoKey(t *testing.T) {
	s := witnessWithSeed(t, 1)
	if err := s.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: "EServedOnly", KEL: []map[string]interface{}{{"t": "icp"}},
		KelVerified: false, CurrentPublicKey: "DServedByThePeer",
	}); err != nil {
		t.Fatal(err)
	}
	if key, err := s.publicKeyOf("EServedOnly"); err == nil {
		t.Fatalf("a key from an unverified log was returned: %q", key)
	}
}
