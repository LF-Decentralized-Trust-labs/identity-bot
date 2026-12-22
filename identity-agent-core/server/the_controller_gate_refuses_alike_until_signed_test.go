package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/login"
)

// Until a caller has shown it holds the key of the machine it names, the gate
// answers it the same whether or not that machine is one this identity
// authorised. Every refusal the gate can give before the signature verifies is
// tried here twice, naming an authorised machine and naming one nobody
// authorised, signed by neither, and the two answers must be identical:
// status, body and headers.

// aRequestSignedBy is a controller request naming aid, signed with seed, with
// the target, origin and body digest given (empty for none).
func aRequestSignedBy(t *testing.T, target, origin, aid, method, path, body string, seed []byte, declareDigest bool) *http.Request {
	t.Helper()
	req := remote(method, path, body)
	stamp := time.Now().UTC().Format(time.RFC3339)
	sig, err := login.SignString(canonicalControllerRequestAt(
		aid, target, origin, method, path, stamp, authprovider.Unmeasured(""), []byte(body)), seed)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	if target != "" {
		req.Header.Set(headerControllerFor, target)
	}
	if origin != "" {
		req.Header.Set(headerControllerOrigin, origin)
	}
	if declareDigest {
		req.Header.Set(headerBodyDigest, digestOf(body))
	}
	req.Header.Set(headerControllerAID, aid)
	req.Header.Set(headerControllerSig, sig)
	req.Header.Set(headerControllerTimestamp, stamp)
	return req
}

func TestTheControllerGateRefusesAlikeUntilTheSignatureVerifies(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	me := s.thisIdentityAgentsIdentifier()
	unlisted, _ := aMachineNobodyGranted(t, 0x6C)
	notTheirKey := theSeedOfGrantFor(42)
	const ownerOnly, open = "/api/lock/unlock", "/api/identity"
	if _, ok := isOwnerOnly("POST", ownerOnly); !ok {
		t.Fatalf("POST %s is no longer owner-only; pick another owner-only route", ownerOnly)
	}
	const body = `{"secret":"x"}`

	cases := []struct {
		name string
		make func(aid string) *http.Request
	}{
		{"an owner-only route, body digest not declared", func(aid string) *http.Request {
			return aRequestSignedBy(t, me, "", aid, "POST", ownerOnly, body, notTheirKey, false)
		}},
		{"an owner-only route, body digest declared", func(aid string) *http.Request {
			return aRequestSignedBy(t, me, "", aid, "POST", ownerOnly, body, notTheirKey, true)
		}},
		{"a route a machine may use", func(aid string) *http.Request {
			return aRequestSignedBy(t, me, "", aid, "GET", open, "", notTheirKey, false)
		}},
		{"signed for another Identity Agent", func(aid string) *http.Request {
			return aRequestSignedBy(t, "Eanother-identity-agent", "", aid, "POST", ownerOnly, body, notTheirKey, false)
		}},
		{"naming no Identity Agent", func(aid string) *http.Request {
			return aRequestSignedBy(t, "", "", aid, "POST", ownerOnly, body, notTheirKey, false)
		}},
		{"signed for an address that is not this Identity Agent's", func(aid string) *http.Request {
			return aRequestSignedBy(t, me, "https://elsewhere.example:443", aid, "POST", ownerOnly, body, notTheirKey, false)
		}},
		{"a signature that is not one at all", func(aid string) *http.Request {
			req := aRequestSignedBy(t, me, "", aid, "POST", ownerOnly, body, notTheirKey, false)
			req.Header.Set(headerControllerSig, "not-a-signature")
			return req
		}},
		{"a body over the limit, digest not declared", func(aid string) *http.Request {
			req := aRequestSignedBy(t, me, "", aid, "POST", ownerOnly, "", notTheirKey, false)
			req.Body = &countingBody{total: maxSignedBodyBytes + 1}
			req.ContentLength = maxSignedBodyBytes + 1
			return req
		}},
		{"a malformed body digest", func(aid string) *http.Request {
			req := aRequestSignedBy(t, me, "", aid, "POST", ownerOnly, body, notTheirKey, false)
			req.Header.Set(headerBodyDigest, "not-a-digest")
			return req
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetSeenSignatures(t)
			listed := httptest.NewRecorder()
			s.router.ServeHTTP(listed, c.make(w.ctlAID))
			other := httptest.NewRecorder()
			s.router.ServeHTTP(other, c.make(unlisted))

			if listed.Code < 400 {
				t.Fatalf("a caller that cannot sign as the machine was not refused: %d %s", listed.Code, listed.Body.String())
			}
			if listed.Code != other.Code || listed.Body.String() != other.Body.String() ||
				!reflect.DeepEqual(listed.Header(), other.Header()) {
				t.Fatalf("naming an authorised machine was answered\n  %d %v %s\nand naming one nobody authorised\n  %d %v %s",
					listed.Code, listed.Header(), listed.Body.String(),
					other.Code, other.Header(), other.Body.String())
			}
			for _, says := range []string{"may act for you", reasonOwnerOnly, "different Identity Agent", "not an address of"} {
				if strings.Contains(listed.Body.String(), says) {
					t.Fatalf("a caller that cannot sign as the machine was told %q: %s", says, listed.Body.String())
				}
			}
		})
	}
}

// A machine nobody authorised, signing with its own key, is answered the same
// whatever Identity Agent or address it says it signed for. Anybody can mint
// such a machine, so an answer that changed with what it named would confirm
// a guess at this Identity Agent's identifier or addresses.
func TestAMachineNobodyAuthorisedIsAnsweredAlikeWhereverItSignedFor(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	me := s.thisIdentityAgentsIdentifier()
	minted, mintedSeed := aMachineNobodyGranted(t, 0x7D)
	const route, body = "/api/lock/unlock", `{"secret":"x"}`

	answer := func(target, origin string) *httptest.ResponseRecorder {
		resetSeenSignatures(t)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, aRequestSignedBy(t, target, origin, minted, "POST", route, body, mintedSeed, false))
		return rec
	}
	here := answer(me, "")
	if here.Code != http.StatusForbidden {
		t.Fatalf("a machine nobody authorised was not refused: %d %s", here.Code, here.Body.String())
	}
	t.Setenv("REQUIRE_CONTROLLER_ORIGIN", "")
	for name, got := range map[string]*httptest.ResponseRecorder{
		"another Identity Agent": answer("Eanother-identity-agent", ""),
		"no Identity Agent":      answer("", ""),
		"another address":        answer(me, "https://elsewhere.example:443"),
	} {
		if got.Code != here.Code || got.Body.String() != here.Body.String() ||
			!reflect.DeepEqual(got.Header(), here.Header()) {
			t.Errorf("signed for %s it was answered %d %s; signed for this Identity Agent, %d %s",
				name, got.Code, got.Body.String(), here.Code, here.Body.String())
		}
	}
	t.Setenv("REQUIRE_CONTROLLER_ORIGIN", "1")
	if got := answer(me, ""); got.Code != here.Code || got.Body.String() != here.Body.String() {
		t.Errorf("naming no origin where one is required it was answered %d %s; otherwise %d %s",
			got.Code, got.Body.String(), here.Code, here.Body.String())
	}
}

// The machine itself, once its signature verifies, is still told exactly why
// it was refused.
func TestAMachineThatSignsIsStillToldWhyItWasRefused(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	me := s.thisIdentityAgentsIdentifier()
	const body = `{"secret":"x"}`

	for _, c := range []struct {
		name, target, origin, says string
		declareDigest              bool
	}{
		{"an owner-only route, body digest not declared", me, "", reasonOwnerOnly, false},
		{"an owner-only route, body digest declared", me, "", reasonOwnerOnly, true},
		{"signed for another Identity Agent", "Eanother-identity-agent", "", "different Identity Agent", false},
		{"signed for an address that is not this Identity Agent's", me, "https://elsewhere.example:443", "not an address of this Identity Agent", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			resetSeenSignatures(t)
			rec := httptest.NewRecorder()
			s.router.ServeHTTP(rec, aRequestSignedBy(t, c.target, c.origin, w.ctlAID, "POST", "/api/lock/unlock", body, w.ctlSeed, c.declareDigest))
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), c.says) {
				t.Fatalf("the machine itself was not told %q: %d %s", c.says, rec.Code, rec.Body.String())
			}
		})
	}
}

// A machine whose grant was withdrawn is told that on an owner-only route,
// with or without a declared body digest, and never that it may act for the
// owner: whether its grant stands is settled before the route is.
func TestAWithdrawnMachineIsToldSoOnAnOwnerOnlyRoute(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	me := s.thisIdentityAgentsIdentifier()
	g, _, _ := s.controllers().Get(w.ctlAID)
	if err := s.withdrawControllerGrant(g.CredentialSAID); err != nil {
		t.Fatal(err)
	}
	for _, declared := range []bool{true, false} {
		resetSeenSignatures(t)
		req := aRequestSignedBy(t, me, "", w.ctlAID, "POST", "/api/lock/unlock", `{"secret":"x"}`, w.ctlSeed, declared)
		// With a declared digest, how much was read is counted; without one
		// the body is read to check the signature, so it is left as sent.
		counted := &countingBody{total: int64(len(`{"secret":"x"}`))}
		if declared {
			req.Body = counted
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusForbidden || !strings.Contains(body, "withdrawn") ||
			strings.Contains(body, "may act for you") || strings.Contains(body, reasonOwnerOnly) {
			t.Fatalf("digest declared %v: a withdrawn machine was told %d %s", declared, rec.Code, body)
		}
		if declared && counted.served != 0 {
			t.Fatalf("%d bytes of a declared body were read for a refused request", counted.served)
		}
	}
}
