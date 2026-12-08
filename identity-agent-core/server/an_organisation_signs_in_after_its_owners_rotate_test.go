package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/login"
)

// An organisation whose owners have changed its keys signs in with the key
// log it carries: every event's signatures travel with it, one entry per
// event, and an event several keys signed is one counted group, as the log
// served at its introduction is. The check takes the machine's key, the one
// that signs for the organisation alone.

// anOrganisationsSignInLog is the organisation's key log in the form a
// sign-in carries, each event's entry made by entryOf from its bytes and the
// signatures it holds.
func (o *anOrganisation) anOrganisationsSignInLog(t *testing.T, entryOf func(raw []byte, sigs []string) string) string {
	t.Helper()
	events, err := o.m.DataStore.GetEvents(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	raws := make([][]byte, 0, len(events))
	entries := make([]string, 0, len(events))
	for _, ev := range events {
		raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
		entries = append(entries, entryOf(raw, ev.ControllerSignatures()))
	}
	encoded, err := login.EncodeKeyLog(raws, entries)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// theOwnersRotated is an organisation after C was brought in at 1 of 2 and A
// at 2 of 3, the founding owner carried forward, with the newest event
// checked to hold more than one signature.
func theOwnersRotated(t *testing.T) *anOrganisation {
	t.Helper()
	o := aFoundedOrganisation(t)
	o.twoOfThreeWithTheFounderCarried(t)
	events, err := o.m.DataStore.GetEvents(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(events[len(events)-1].ControllerSignatures()); n < 2 {
		t.Fatalf("the owners' rotation holds %d signatures; the test needs several", n)
	}
	return o
}

func TestAnOrganisationSignsInAfterItsOwnersRotate(t *testing.T) {
	o := theOwnersRotated(t)
	keyLog := o.anOrganisationsSignInLog(t, everySignature)

	seed, err := o.m.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	const site, nonce, audience = "ESiteWhoseChallengeThisAnswers", "a-nonce", "https://site.example"
	a := login.Assertion{
		V:                   "IALOGIN10JSON",
		T:                   "login-assertion",
		I:                   o.a.MachineAID,
		RelationshipAIDOOBI: "https://wherever.example/oobi/" + o.a.MachineAID,
		Audience:            audience,
		Nonce:               nonce,
		Dt:                  time.Now().UTC().Format(time.RFC3339),
		Disclosures:         map[string]string{},
		PresentedACDCs:      []interface{}{},
		PKEL:                keyLog,
		SiteAID:             site,
	}
	if err := login.SignAssertion(&a, seed); err != nil {
		t.Fatal(err)
	}
	if res := login.VerifyAssertion(a, nonce, audience, site, 300); !res.Valid {
		t.Fatalf("the organisation's sign-in is refused: %s", res.Reason)
	}

	// The owners' key is in the log too, and signs for the organisation only
	// with the machine: an assertion it signs alone is refused.
	ownerSeed := o.people[deviceA][0]
	b := a
	if err := login.SignAssertion(&b, ownerSeed.seed); err != nil {
		t.Fatal(err)
	}
	if res := login.VerifyAssertion(b, nonce, audience, site, 300); res.Valid {
		t.Error("an assertion an owner's key signed alone is accepted as the organisation's")
	}
}

// Through the route a verifier in another language asks, anybody may present
// an organisation's log. One whose owners' rotation carries the machine's
// signature alone, in either form, is refused; the same log with every
// signature is accepted and answers the machine's key.
func TestALogWhoseRotationLacksTheOwnersSignaturesIsRefused(t *testing.T) {
	o := theOwnersRotated(t)
	r := chi.NewRouter()
	r.Post("/public/login/key", o.m.handleKeyFromKeyLog)
	ask := func(keyLog string) (int, map[string]string) {
		body, _ := json.Marshal(map[string]string{"aid": o.a.MachineAID, "key_log": keyLog})
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/public/login/key", bytes.NewReader(body)))
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := ask(o.anOrganisationsSignInLog(t, everySignature))
	if code != http.StatusOK {
		t.Fatalf("the organisation's whole log is refused: %d %v", code, out)
	}
	machine := o.theMachinesSigningKey(t).Public().(ed25519.PublicKey)
	if want := base64.RawURLEncoding.EncodeToString(machine); out["public_key_b64"] != want {
		t.Errorf("answered %s, want the machine's key %s", out["public_key_b64"], want)
	}

	// Each way of presenting an owners' rotation without the owners'
	// signatures; an event one key signed is presented whole.
	group := func(t *testing.T, sigs ...string) string {
		g, err := keri.AttachControllerSigs(sigs)
		if err != nil {
			t.Fatal(err)
		}
		return string(g)
	}
	machine0 := aSigner{seed: o.theMachinesSigningKey(t).Seed()}
	theMachinesAlone := func(t *testing.T, raw []byte) string { return machine0.at(t, raw, 0, -1) }
	for name, short := range map[string]func(t *testing.T, raw []byte, sigs []string) string{
		"the machine's signature, in the older form": func(t *testing.T, raw []byte, _ []string) string { return theMachinesAlone(t, raw) },
		"the machine's signature, as a group":        func(t *testing.T, raw []byte, _ []string) string { return group(t, theMachinesAlone(t, raw)) },
		"every signature, one of them torn":          func(t *testing.T, _ []byte, sigs []string) string { return torn(group(t, sigs...)) },
	} {
		code, out := ask(o.anOrganisationsSignInLog(t, func(raw []byte, sigs []string) string {
			if len(sigs) < 2 {
				return drivers.OneEntryForAnEvent(sigs)
			}
			return short(t, raw, sigs)
		}))
		if code == http.StatusOK {
			t.Errorf("%s: a rotation without the owners' signatures is accepted: %v", name, out)
		}
	}
}

// everySignature is an event's entry as a sign-in carries it.
func everySignature(_ []byte, sigs []string) string { return drivers.OneEntryForAnEvent(sigs) }

// torn is s with its last character changed, so the signature it ends with no
// longer verifies.
func torn(s string) string {
	last := "A"
	if strings.HasSuffix(s, "A") {
		last = "B"
	}
	return s[:len(s)-1] + last
}
