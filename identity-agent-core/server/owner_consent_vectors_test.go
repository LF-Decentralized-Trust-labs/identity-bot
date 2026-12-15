package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/login"
)

// The published vectors (contracts/owner-consent/owner-consent-vectors.json)
// are the string an owner signs to consent to one request (IA-CONSENT-V1),
// worked from fixed inputs. Ed25519 signs deterministically, so the file is
// reproduced exactly from canonicalOwnerConsentOver and login.SignString, and
// a changed value fails here.
const ownerConsentVectorsFile = "../contracts/owner-consent/owner-consent-vectors.json"

type ownerConsentVector struct {
	Name       string `json:"name"`
	For        string `json:"for"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Timestamp  string `json:"timestamp"`
	BodyHex    string `json:"body_hex"`
	BodyDigest string `json:"body_digest"`
	AskHex     string `json:"ask_hex"`
	AskDigest  string `json:"ask_digest"`
	Signed     string `json:"signed"`
	Signature  string `json:"signature"`
	Accepted   bool   `json:"accepted"`
	Refused    string `json:"refused,omitempty"`
}

type ownerConsentVectorSet struct {
	About         string               `json:"about"`
	SeedHex       string               `json:"seed_hex"`
	Verkey        string               `json:"verkey"`
	IdentityAgent string               `json:"identity_agent"`
	Vectors       []ownerConsentVector `json:"vectors"`
}

func ownerConsentSeed(b byte) []byte {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b + byte(i)
	}
	return seed
}

// writtenOwnerConsentVectors is the vector set from its inputs alone.
func writtenOwnerConsentVectors(t *testing.T) ownerConsentVectorSet {
	t.Helper()
	seed, another := ownerConsentSeed(0x40), ownerConsentSeed(0x90)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	const identityAgent = "EKx3bOrganisationIdentityAgent0123456789abcd"
	const stamp = "2026-12-14T09:30:00Z"
	ask := []byte(`{"v":"ASK1","t":10,"agent":"` + identityAgent + `","nonce":"a-published-example"}`)
	set := ownerConsentVectorSet{
		About: "The string an owner signs, on their own device, to consent to one request their Identity Agent was " +
			"asked for (IA-CONSENT-V1, owner-consent.md), with its Ed25519 signature by the key from seed_hex. " +
			"A vector is accepted, or refused with the first reason a verifier gives.",
		SeedHex: hex.EncodeToString(seed), Verkey: iacrypto.VerkeyQB64(pub), IdentityAgent: identityAgent,
	}
	add := func(name, target, method, path string, body []byte, signer []byte, refused string) {
		v := ownerConsentVector{
			Name: name, For: target, Method: method, Path: path, Timestamp: stamp,
			BodyHex: hex.EncodeToString(body), BodyDigest: iacrypto.Blake3QB64Must(body),
			AskHex: hex.EncodeToString(ask), AskDigest: askDigest(ask),
			Accepted: refused == "", Refused: refused,
		}
		v.Signed = canonicalOwnerConsentOver(target, method, path, stamp, v.BodyDigest, v.AskDigest)
		sig, err := login.SignString(v.Signed, signer)
		if err != nil {
			t.Fatal(err)
		}
		v.Signature = sig
		set.Vectors = append(set.Vectors, v)
	}
	grant := []byte(`{"capabilities":["claim"]}`)
	add("a consent to change what an AI agent may do", identityAgent, "PUT", "/api/mcp/agents/agent-1/capabilities", grant, seed, "")
	add("a consent to a request with no body", identityAgent, "POST", "/api/mcp/agents/agent-1/bodies/body-1/confirm", nil, seed, "")
	add("the method is signed upper-cased", identityAgent, "post", "/api/mcp/agents/agent-1/bodies/body-1/confirm", nil, seed, "")
	add("signed for another Identity Agent", "EAnotherIdentityAgent0123456789ABCDEFGHIJKLM", "PUT",
		"/api/mcp/agents/agent-1/capabilities", grant, seed, "other_identity_agent")
	add("signed by another key", identityAgent, "PUT", "/api/mcp/agents/agent-1/capabilities", grant, another, "bad_signature")
	return set
}

// judgeOwnerConsent is the verifier's rule of owner-consent.md, in Go.
func judgeOwnerConsent(set ownerConsentVectorSet, v ownerConsentVector) string {
	lines := strings.Split(v.Signed, "\n")
	if len(lines) != 7 || lines[0] != ownerConsentForm {
		return "not_a_consent"
	}
	if lines[1] != set.IdentityAgent {
		return "other_identity_agent"
	}
	pub, err := login.DecodeVerkey(set.Verkey)
	if err != nil {
		return "bad_signature"
	}
	if ok, err := login.VerifyString(v.Signed, v.Signature, pub); err != nil || !ok {
		return "bad_signature"
	}
	body, _ := hex.DecodeString(v.BodyHex)
	if lines[5] != iacrypto.Blake3QB64Must(body) {
		return "other_body"
	}
	return ""
}

func TestThePublishedOwnerConsentVectorsHold(t *testing.T) {
	want := writtenOwnerConsentVectors(t)
	if contractcheck.Writing(t) {
		raw, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ownerConsentVectorsFile, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	published, err := os.ReadFile(ownerConsentVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var set ownerConsentVectorSet
	if err := json.Unmarshal(published, &set); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set, want) {
		got, _ := json.MarshalIndent(set, "", "  ")
		re, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("the published owner consent vectors are not what this code produces:\n file:\n%s\n recomputed:\n%s", got, re)
	}
	for _, v := range set.Vectors {
		if why := judgeOwnerConsent(set, v); (why == "") != v.Accepted || why != v.Refused {
			t.Errorf("%s: judged %q, the file says accepted %v, refused %q", v.Name, why, v.Accepted, v.Refused)
		}
	}
}

func TestTheOwnerConsentVectorsAreCheckedIndependently(t *testing.T) {
	contractcheck.IndependentlyWith(t, "../contracts/check_owner_consent_vectors.py", ownerConsentVectorsFile, "blake3")
}
