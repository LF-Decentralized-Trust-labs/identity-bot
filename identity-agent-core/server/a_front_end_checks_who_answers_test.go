package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/keriengine"
)

// askWhoIsAt asks s, through its own router and as the owner at this computer,
// whether aid is at base.
func askWhoIsAt(t *testing.T, s *CoreServer, base, aid string) verifyIdentityResponse {
	t.Helper()
	// A local address is dialled only where the owner recorded it.
	ownerRecordsContactAt(t, s, aid, base)
	req := httptest.NewRequest(http.MethodPost, "/api/verify/identity-elsewhere",
		strings.NewReader(`{"aid":"`+aid+`","oobi_url":"`+base+`/oobi/`+aid+`"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the question was answered %d: %s", rec.Code, rec.Body.String())
	}
	var out verifyIdentityResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func aComputerAsking(t *testing.T) *CoreServer {
	t.Helper()
	s := agentWithNoIdentity(t)
	s.KeriDriver = keriengine.New()
	s.engineSigns()
	return s
}

// An address is believed only when it proves it holds the keys that the log it
// serves has in force.
func TestAnAddressIsTheIdentityOnlyWithAProofOfItsKeys(t *testing.T) {
	s := aComputerAsking(t)
	theirs, keys := anIdentityWithKeys(t)
	_, own := anIdentityWithKeys(t)
	own.AID = theirs.AID
	real := anAddressServing(t, map[string]any{"aid": theirs.AID, "kel": theirs.Records()}, provenWith(keys, 0))

	if out := askWhoIsAt(t, s, real.URL, theirs.AID); !out.Verified || out.AID != theirs.AID || out.PublicKey != theirs.Key() {
		t.Fatalf("the identity itself was refused: %+v", out)
	}
	for how, prove := range map[string]http.HandlerFunc{
		"gives no proof":         http.NotFound,
		"signs with its own":     provenWith(own, 0),
		"gives an old proof":     provenWith(keys, -time.Hour),
		"answers something else": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) },
		// It passes the question on to the identity, which signs only for a host
		// and port of its own.
		"passes the question on": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			q.Set("origin", real.URL)
			res, err := http.Get(real.URL + "/api/identity/proof?" + q.Encode())
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			_, _ = io.Copy(w, res.Body)
		},
	} {
		t.Run(how, func(t *testing.T) {
			copied := anAddressServing(t, map[string]any{"aid": theirs.AID, "kel": theirs.Records()}, prove)
			out := askWhoIsAt(t, s, copied.URL, theirs.AID)
			if out.Verified || out.PublicKey != "" || out.Why == "" {
				t.Fatalf("an address was taken for the identity without a proof that holds: %+v", out)
			}
			if copied.timesAsked() != 1 {
				t.Fatal("the address was refused without being asked to prove anything")
			}
		})
	}
}

// A computer paired with an Identity Agent from before the key proof can ask to
// act for it again. That holds for the pairing it has and for nothing else, and
// a proof that does not hold is refused there too.
func TestAPairedComputerIsNotLockedOutByAnOlderIdentityAgent(t *testing.T) {
	s := aComputerAsking(t)
	theirs, _ := anIdentityWithKeys(t)
	_, own := anIdentityWithKeys(t)
	own.AID = theirs.AID
	answer := map[string]any{"aid": theirs.AID, "kel": theirs.Records()}
	older := anAddressServing(t, answer, http.NotFound)
	if askWhoIsAt(t, s, older.URL, theirs.AID).Verified {
		t.Fatal("a computer that is not paired yet took an address that proves nothing")
	}

	if err := s.beAFrontEndFor(AFrontEndFor{AgentAID: theirs.AID, AgentURL: older.URL + "/"}); err != nil {
		t.Fatal(err)
	}
	if out := askWhoIsAt(t, s, older.URL, theirs.AID); !out.Verified {
		t.Fatalf("a computer already paired there was locked out: %s", out.Why)
	}
	elsewhere := anAddressServing(t, answer, http.NotFound)
	for what, address := range map[string]string{"host": elsewhere.URL, "path on the same host": older.URL + "/another"} {
		if askWhoIsAt(t, s, address, theirs.AID).Verified {
			t.Fatalf("being paired at one address let another %s past with no proof", what)
		}
	}
	older.mu.Lock()
	older.prove = provenWith(own, 0)
	older.mu.Unlock()
	if askWhoIsAt(t, s, older.URL, theirs.AID).Verified {
		t.Fatal("a proof made with other keys was accepted because this computer is paired there")
	}
	// Another identity at the paired address is not the one it is paired with.
	other, _ := anIdentityWithKeys(t)
	older.mu.Lock()
	older.answer, older.prove = map[string]any{"aid": other.AID, "kel": other.Records()}, http.NotFound
	older.mu.Unlock()
	if askWhoIsAt(t, s, older.URL, other.AID).Verified {
		t.Fatal("another identity was taken at the paired address with no proof")
	}
}

// An identity founded before key logs committed to a messaging keyset, whose key
// is on another device, answers with keys nothing ties to it. A computer paired
// with it goes on; one that is not paired does not take it.
func TestAPairedComputerIsNotLockedOutWhereNothingTiesTheKeys(t *testing.T) {
	s := aComputerAsking(t)
	theirs := signedlog.Incept(t, signedlog.NewKeys(t, 2))
	_, keys := anIdentityWithKeys(t)
	keys.AID = theirs.AID
	at := anAddressServing(t, map[string]any{"aid": theirs.AID, "kel": theirs.Records()}, provenWith(keys, 0))
	if askWhoIsAt(t, s, at.URL, theirs.AID).Verified {
		t.Fatal("a computer that is not paired yet took keys nothing ties to the identity")
	}
	if err := s.beAFrontEndFor(AFrontEndFor{AgentAID: theirs.AID, AgentURL: at.URL}); err != nil {
		t.Fatal(err)
	}
	if out := askWhoIsAt(t, s, at.URL, theirs.AID); !out.Verified {
		t.Fatalf("a computer already paired there was locked out: %s", out.Why)
	}
}
