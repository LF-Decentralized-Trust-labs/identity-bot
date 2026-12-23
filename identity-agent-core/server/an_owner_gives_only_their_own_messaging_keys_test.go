package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/store"
)

// messagingKeysOf is a request body that gives fresh messaging keys as aid's.
func messagingKeysOf(t *testing.T, aid string) (body, x25519 string) {
	t.Helper()
	ks, err := didcomm.GenerateKeySet(aid)
	if err != nil {
		t.Fatal(err)
	}
	did, err := ks.DID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"did": did})
	if err != nil {
		t.Fatal(err)
	}
	return string(b), did.X25519
}

// One of two owners gives their own messaging keys and nobody else's.
func TestAnOwnerGivesOnlyTheirOwnMessagingKeys(t *testing.T) {
	s := serverWithTwoOwners(t)
	founder, founderKey := signingPair(t, 11)
	_, secondKey := signingPair(t, 77)
	for aid, key := range map[string]string{"EFOUNDER": founderKey, "ESECOND": secondKey} {
		if err := s.DataStore.SaveContact(store.ContactRecord{AID: aid, Status: "accepted", PublicKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	rebuildRouter(s)
	at := time.Now()
	gives := func(as, of string) (int, string, string) {
		t.Helper()
		body, key := messagingKeysOf(t, of)
		body = strings.TrimSuffix(body, "}") + `,"endpoint":"https://given.example"}`
		r := signedFor(t, s.thisIdentityAgentsIdentifier(), "POST", "/api/didcomm/peers", body, founder, at)
		if as != "" {
			r.Header.Set(headerOwnerAID, as)
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, r)
		return rec.Code, key, rec.Body.String()
	}
	holds := func(aid string) peerRecord {
		t.Helper()
		p, _, err := s.peerFor(aid)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	theirAddress := canonicalPeerEndpoint("https://owner.example")
	// Their address is taken where none is known, and not changed after.
	if code, _, raw := gives("EFOUNDER", "EFOUNDER"); code != http.StatusOK ||
		holds("EFOUNDER").Endpoint != canonicalPeerEndpoint("https://given.example") {
		t.Fatalf("an address where none was known: %d %s, %+v", code, raw, holds("EFOUNDER").Endpoint)
	}
	if err := s.savePeers(map[string]peerRecord{"EFOUNDER": {AID: "EFOUNDER", Endpoint: theirAddress}}); err != nil {
		t.Fatal(err)
	}
	code, key, raw := gives("EFOUNDER", "EFOUNDER")
	if p := holds("EFOUNDER"); code != http.StatusOK || p.DID.X25519 != key || p.Endpoint != theirAddress {
		t.Fatalf("an owner's own keys: %d %s, %+v", code, raw, p)
	}
	for _, as := range []string{"EFOUNDER", "ESECOND", ""} {
		if code, _, raw := gives(as, "ESECOND"); code != http.StatusForbidden {
			t.Errorf("signed by the founder, naming %q, for the second owner: %d %s", as, code, raw)
		}
	}
	if code, _, raw := gives("EFOUNDER", "EANOTHERPARTY"); code != http.StatusForbidden {
		t.Errorf("for somebody else: %d %s", code, raw)
	}
	if p := holds("ESECOND"); p.AID != "" {
		t.Fatalf("the second owner's keys were recorded: %+v", p)
	}

	// The person at this computer records whom they choose.
	body, key := messagingKeysOf(t, "EANOTHERPARTY")
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local("POST", "/api/didcomm/peers", body))
	if rec.Code != http.StatusOK || holds("EANOTHERPARTY").DID.X25519 != key {
		t.Fatalf("at this computer: %d %s", rec.Code, rec.Body)
	}
}

// What an owner seals is held to the same.
func TestAnOwnerWhoSealsGivesOnlyTheirOwnMessagingKeys(t *testing.T) {
	cw := aConsentWorld(t)
	gives := func(of string) (int, string) {
		t.Helper()
		body, _ := messagingKeysOf(t, of)
		r := remote("POST", "/api/didcomm/peers", body)
		r.RemoteAddr = sealedRemoteAddr
		r.Header.Set(headerSealedFrom, cw.owner)
		code, _, raw := cw.serve(r)
		return code, raw
	}
	if code, raw := gives(cw.owner); code != http.StatusOK {
		t.Fatalf("their own: %d %s", code, raw)
	}
	if code, raw := gives("EANOWNERTOCOME"); code != http.StatusForbidden {
		t.Fatalf("another's: %d %s", code, raw)
	}
}
