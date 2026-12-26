package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"identity-agent-core/didcomm"
	"identity-agent-core/store"
)

// recordsARequestOf records a request to connect from aid that carries body.
func recordsARequestOf(t *testing.T, s *CoreServer, aid string, body map[string]string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.recordConnectionRequest(aid, &didcomm.JWM{Type: didcomm.TypeContactRequest, Body: raw}); err != nil {
		t.Fatal(err)
	}
}

// At most 100 requests to connect wait for the owner. The one that has waited
// longest makes room for a new one, and whoever the owner has answered, or
// added, is never the one to go.
func TestTheOldestWaitingRequestMakesRoomForANewOne(t *testing.T) {
	s := witnessWithSeed(t, 1)
	const waits, asked = 100, 130

	recordsARequestOf(t, s, "EAccepted", map[string]string{"alias": "Ann"})
	recordsARequestOf(t, s, "EDeclined", map[string]string{"alias": "Ben"})
	for aid, status := range map[string]string{"EAccepted": "accepted", "EDeclined": "rejected"} {
		if _, err := s.changeContact(aid, func(c *store.ContactRecord) error { c.Status = status; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: "EAddedByTheOwner", Alias: "Cid", Status: "pending_outbound"}); err != nil {
		t.Fatal(err)
	}

	for i := range asked {
		recordsARequestOf(t, s, fmt.Sprintf("EAsks%03d", i), map[string]string{"alias": "somebody"})
	}

	waiting, err := s.DataStore.GetContactsByStatus("pending_inbound")
	if err != nil {
		t.Fatal(err)
	}
	if len(waiting) != waits {
		t.Fatalf("%d requests wait, want %d", len(waiting), waits)
	}
	for i := range asked {
		aid := fmt.Sprintf("EAsks%03d", i)
		c, err := s.DataStore.GetContact(aid)
		if err != nil {
			t.Fatal(err)
		}
		if kept, want := c != nil, i >= asked-waits; kept != want {
			t.Errorf("%s: kept %v, want %v", aid, kept, want)
		}
	}
	for aid, status := range map[string]string{"EAccepted": "accepted", "EDeclined": "rejected", "EAddedByTheOwner": "pending_outbound"} {
		if c, err := s.DataStore.GetContact(aid); err != nil || c == nil || c.Status != status {
			t.Errorf("%s: %+v (%v), want it kept as %s", aid, c, err, status)
		}
	}

	// Somebody whose request made room may ask again.
	recordsARequestOf(t, s, "EAsks000", map[string]string{"alias": "somebody"})
	if c, err := s.DataStore.GetContact("EAsks000"); err != nil || c == nil {
		t.Errorf("asking again was not recorded: %+v (%v)", c, err)
	}
}

// The name a stranger gives is kept up to 200 bytes, cut between characters.
func TestTheNameInARequestIsKeptUpToALimit(t *testing.T) {
	s := witnessWithSeed(t, 1)
	for aid, name := range map[string]string{
		"ELong":     strings.Repeat("a", 1<<20),
		"EWide":     "a" + strings.Repeat("é", 1<<10),
		"EOrdinary": "Zoë van der Berg",
	} {
		recordsARequestOf(t, s, aid, map[string]string{"alias": name})
		c, err := s.DataStore.GetContact(aid)
		if err != nil || c == nil {
			t.Fatalf("%s: %+v (%v)", aid, c, err)
		}
		if len(c.Alias) > 200 || !utf8.ValidString(c.Alias) || c.Alias == "" || !strings.HasPrefix(name, c.Alias) {
			t.Errorf("%s: a name of %d bytes is kept, valid %v", aid, len(c.Alias), utf8.ValidString(c.Alias))
		}
		if len(name) <= 200 && c.Alias != name {
			t.Errorf("%s: %q was kept as %q", aid, name, c.Alias)
		}
	}
}

// An address over 2048 bytes is not kept; the request is.
func TestTheAddressInARequestIsKeptUpToALimit(t *testing.T) {
	s := witnessWithSeed(t, 1)
	for aid, extra := range map[string]int{"ENear": 0, "EFar": 1 << 20} {
		address := "http://127.0.0.1/oobi/" + aid
		if extra > 0 {
			address += "?x=" + strings.Repeat("a", extra)
		}
		recordsARequestOf(t, s, aid, map[string]string{"alias": "somebody", "oobi_url": address})
		c, err := s.DataStore.GetContact(aid)
		if err != nil || c == nil {
			t.Fatalf("%s: %+v (%v)", aid, c, err)
		}
		if extra == 0 && c.OobiURL != address || extra > 0 && c.OobiURL != "" {
			t.Errorf("%s: an address of %d bytes is kept as one of %d", aid, len(address), len(c.OobiURL))
		}
	}
}
