// Package authorisation checks that a credential rests on the request that
// authorised it.
//
// An AI agent's grant and the credential that makes a machine its body carry
// the request that authorised them, exactly as it was signed, and, when it came
// from a machine acting for a signer, an edge to that machine's Controller
// Grant. Check is the rule a verifier applies to those, with nothing but the
// credential, the grant it names and the grant's transaction log: the
// signature, who made it, what it asked for, and when.
//
// It is pure: no network, no store, no running Identity Agent. The Identity
// Agent applies it to what it issues, and an offline verifier applies the same
// function to an exported record.
package authorisation

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/schemas"

	keri "github.com/grapeid/keri-go"
)

// Skew is how far a signed request's time may run ahead of the issuance it
// authorised: the clocks of the signing machine and the Identity Agent differ,
// and a request is accepted within this window of the Identity Agent's time.
const Skew = 5 * time.Minute

// LongestBorrowed is the longest a borrowed machine's grant may run from the
// request that asked for it. Lowering it would refuse grants issued before.
const LongestBorrowed = 30 * 24 * time.Hour

// Input is everything the check needs.
type Input struct {
	// Credential is the credential as issued.
	Credential []byte
	// Grant and GrantLog are the Controller Grant the credential's edge names
	// and its transaction log, in order. Needed for a request a machine made.
	Grant    []byte
	GrantLog [][]byte
	// For a request an AI agent's body made (kind ai_agent_body), Grant and
	// GrantLog are the creator's AI Agent Grant, the one that holds
	// agent.create, and CreatorBody and CreatorBodyLog are the body credential
	// of the machine that signed: the credential that says that machine's key
	// speaks as the creator.
	CreatorBody    []byte
	CreatorBodyLog [][]byte
	// OwnerKey is the key the identity's own key log named when an
	// owner-signed request was made. Needed for a request the identity's own
	// key signed.
	OwnerKey string
	// Body is the request's body, from the issuer's record or an export. The
	// credential does not carry it, because it can hold what is nobody else's
	// business. Without it, what the request asked for cannot be tied to what
	// was signed, and Check says so with ErrBodyWithheld.
	Body     string
	HaveBody bool
	// IssuerKEL is the issuer's key log, as published, and CredentialLog the
	// credential's own transaction log. With them, the order in which the grant
	// was issued, the credential was issued and the grant was revoked is read
	// from where each is anchored in the issuer's key log, which the issuer
	// cannot rearrange, rather than from the times the events assert. The
	// caller validates the key log itself (its signatures and its witnesses)
	// before relying on it.
	IssuerKEL     [][]byte
	CredentialLog [][]byte
	// Asset resolves the asset identifier a request's path names, and the
	// identifier the body credential is held by (its `i`), to the asset
	// itself: a lookup that has the asset store answers by the identifier, one
	// that has only credentials answers by the holder. Needed for a request that approves a machine as an asset's body
	// (POST .../bodies/{machine}/approve): the body credential must be the
	// named asset's, which only whoever knows the asset can say. Left nil, or
	// answering that the asset is unknown, such a credential is refused.
	Asset func(id, holder string) (ExpectedAsset, bool)
}

// ExpectedAsset is who a request's path names: the asset's pairwise AID, which
// a body credential for it is issued to, and its kind.
type ExpectedAsset struct {
	// PairwiseAID is the identifier the asset's credentials are issued to.
	PairwiseAID string
	// Kind is the asset's kind: AssetKindAIAgent or AssetKindApp.
	Kind string
}

// The kinds of asset a body credential can be for.
const (
	AssetKindAIAgent = "ai_agent"
	AssetKindApp     = "app"
)

// ErrBodyWithheld is a check that held in every respect it could, without the
// request's body: the signature, the signer, the grant, the times, and that
// what the credential says was asked for is what was issued. What it could not
// show is that what was asked for is what was signed. Given the body, Check
// shows that too.
var ErrBodyWithheld = errors.New("the request's body was not given, so what it asked for is not tied to what was signed")

// askedFields are what a credential keeps of its request's body: what was
// asked for, and nothing else the body may carry.
var askedFields = []string{"name", "capabilities", "resource_constraints", "nonce",
	"controller_aid", "public_key", "grade", "label", "signer", "expires_at", "repositories"}

// Asked is what a request's body asked for, as a credential keeps it. The one
// definition the issuer uses to write it and a verifier uses to check it.
func Asked(body string) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	if strings.TrimSpace(body) == "" {
		return out, nil
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &all); err != nil {
		return nil, fmt.Errorf("the request's body is unreadable: %w", err)
	}
	for _, f := range askedFields {
		if v, ok := all[f]; ok {
			out[f] = v
		}
	}
	// A list of repositories is kept as what each item asked for, its
	// repository and access, and nothing else a client put beside them.
	if v, ok := out["repositories"]; ok {
		var items []struct {
			Repository string `json:"repository"`
			Access     string `json:"access"`
		}
		if err := json.Unmarshal(v, &items); err == nil && items != nil {
			out["repositories"], _ = json.Marshal(items)
		}
	}
	return out, nil
}

// RequestDigest identifies a credential's request. One request authorises one
// credential: a verifier holding several refuses a digest that appears twice.
func RequestDigest(credential []byte) (string, error) {
	var cred acdc
	if err := json.Unmarshal(credential, &cred); err != nil {
		return "", err
	}
	var req request
	if err := json.Unmarshal(cred.A["request"], &req); err != nil || req.Signed == "" {
		return "", ErrNoRequest
	}
	return iacrypto.Blake3QB64Must([]byte(req.Signed)), nil
}

// ErrNoRequest is a credential that carries no authorising request: one the
// identity issued on its own key, from the device that holds it. Nothing
// further can be checked about who asked, and a caller says so rather than
// reporting it checked.
var ErrNoRequest = errors.New("the credential carries no authorising request")

// ErrNotAsked marks a credential refused because what it gives is not what
// its request asked for, or more than whoever asked could give: the request
// was read, was signed, its signer's credentials stood, and the body, where it
// was given, is the one signed, and the credential does not match it. A grant being issued
// that cannot itself be read is a fault of its issuer and is not marked. errors.Is
// tells this from a credential or request that could not be read or verified,
// so a caller issuing on a request can answer that the request cannot be
// granted as made, with the reason, rather than that something failed.
var ErrNotAsked = errors.New("the credential gives other than its request asked")

// notAsked is a refusal of what a credential gives, which reads as its reason
// and is also ErrNotAsked.
type notAsked struct{ err error }

func (e notAsked) Error() string   { return e.err.Error() }
func (e notAsked) Unwrap() []error { return []error{e.err, ErrNotAsked} }

type request struct {
	Kind      string                     `json:"kind"`
	Signer    string                     `json:"signer"`
	Signed    string                     `json:"signed"`
	Signature string                     `json:"signature"`
	Asked     map[string]json.RawMessage `json:"asked"`
}

type acdc struct {
	SAID   string                     `json:"d"`
	Issuer string                     `json:"i"`
	Schema string                     `json:"s"`
	A      map[string]json.RawMessage `json:"a"`
	E      map[string]json.RawMessage `json:"e"`
}

// Check applies the rule:
//
//   - the request is signed by who it says, over the exact string kept, and
//     that string carries the digest of the body kept;
//   - a machine's request is signed by the key its Controller Grant names, the
//     grant is the one the credential's edge names, and its holder is the
//     signer; an owner-signed request, or an owner's consent to one, is
//     signed by the identity's own key;
//   - what was asked for is what was issued: the same capabilities and
//     limits, the same AI agent or the same waiting machine;
//   - the request was made while the grant was in force, before the
//     credential was issued, and the grant had not been revoked by then.
func Check(in Input) error {
	// refused is a refusal of what the credential gives (ErrNotAsked), held
	// until every other check has passed.
	var refused error
	// The credential is the one issued: its identifier is the digest of what
	// it says, so nothing in it, the request included, was changed since.
	verified, err := keri.VerifyCredential(in.Credential)
	if err != nil {
		return fmt.Errorf("the credential does not verify: %w", err)
	}
	var cred acdc
	if err := json.Unmarshal(in.Credential, &cred); err != nil {
		return fmt.Errorf("the credential is unreadable: %w", err)
	}
	raw, ok := cred.A["request"]
	if !ok {
		return ErrNoRequest
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return fmt.Errorf("the request is unreadable: %w", err)
	}
	issuedAt, err := timeAttr(cred.A, "dt")
	if err != nil {
		return fmt.Errorf("the credential's issue time: %w", err)
	}

	var method, path, stamp, digest string
	switch req.Kind {
	case "controller":
		cr, err := ReadControllerRequest(req.Signed)
		if err != nil {
			return err
		}
		// The second form names the Identity Agent the request was for, which
		// is the one that issued on it: a request signed for another Identity
		// Agent authorised nothing here. The first form names none and is kept
		// so a credential issued before requests named their Identity Agent
		// still checks. No Identity Agent admits a request in that form any more.
		if cr.NamesIdentityAgent && cr.IdentityAgent != cred.Issuer {
			return fmt.Errorf("the request was signed for %q, not for the issuer %s", cr.IdentityAgent, cred.Issuer)
		}
		if cr.Controller != req.Signer {
			return fmt.Errorf("the request was signed by %s, not %s", cr.Controller, req.Signer)
		}
		method, path, stamp, digest = cr.Method, cr.Path, cr.Stamp, cr.BodyDigest
		rests, err := WhatItRestsOn(verified)
		if err != nil {
			return err
		}
		if err := checkGrant(in, cred, rests, req, stamp, issuedAt); err != nil {
			return err
		}
	case KindAIAgentBody:
		br, err := ReadBodyRequest(req.Signed)
		if err != nil {
			return err
		}
		if br.IdentityAgent != cred.Issuer {
			return fmt.Errorf("the request was signed for %s, not for the issuer %s", br.IdentityAgent, cred.Issuer)
		}
		if br.Host != req.Signer {
			return fmt.Errorf("the request was signed by %s, not %s", br.Host, req.Signer)
		}
		method, path, stamp, digest = br.Method, br.Target, br.Stamp, br.BodyDigest
		rests, err := WhatItRestsOn(verified)
		if err != nil {
			return err
		}
		if err := checkCreator(in, cred, rests, req, br, issuedAt); err != nil {
			if !errors.Is(err, ErrNotAsked) {
				return err
			}
			refused = err
		}
	case "owner":
		lines := strings.Split(req.Signed, "\n")
		switch {
		case len(lines) == 6 && lines[0] == "IA-REQ-V2":
			// Names the Identity Agent it was for, which must be the issuer.
			if lines[1] != cred.Issuer {
				return fmt.Errorf("the request was signed for %s, not for the issuer %s", lines[1], cred.Issuer)
			}
			lines = append(lines[:1], lines[2:]...)
		case len(lines) == 5 && lines[0] == "IA-REQ-V1":
			// The first form, kept so a credential issued before owner
			// requests named their Identity Agent still checks.
		case len(lines) == 7 && lines[0] == "IA-CONSENT-V1":
			// The owner's consent, given on their own device, to a request
			// somebody acting for them asked for and the issuer then ran
			// (ADR-094). It names the Identity Agent it was for, which must
			// be the issuer, then the request's lines as the second form has
			// them. The seventh line is the digest of the Ask the owner was
			// shown: it is recorded, not checked here, because the Ask is not
			// part of the credential and cannot be rebuilt from it. That the
			// owner saw that Ask is the issuer's record, not this check's.
			if lines[1] != cred.Issuer {
				return fmt.Errorf("the consent was signed for %s, not for the issuer %s", lines[1], cred.Issuer)
			}
			if lines[6] == "" {
				return fmt.Errorf("the consent names no Ask")
			}
			lines = append(lines[:1], lines[2:6]...)
		default:
			return fmt.Errorf("the signed string is not an owner's request")
		}
		method, path, stamp, digest = lines[1], lines[2], lines[3], lines[4]
		pub, err := login.DecodeVerkey(in.OwnerKey)
		if err != nil {
			return fmt.Errorf("the owner's key: %w", err)
		}
		if ok, err := login.VerifyString(req.Signed, req.Signature, pub); err != nil || !ok {
			return fmt.Errorf("the request is not signed by the identity's key")
		}
	default:
		return fmt.Errorf("a request of kind %q is not one this check knows", req.Kind)
	}
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return fmt.Errorf("the request's time is unreadable")
	}
	if at.After(issuedAt.Add(Skew)) {
		return fmt.Errorf("the request was made after the credential was issued")
	}
	if at.Before(issuedAt.Add(-Skew)) {
		return fmt.Errorf("the request was made long before the credential was issued")
	}
	if err := checkAskedFor(cred, req.Kind, method, path, at, req.Asked, in.Asset); err != nil {
		var bad grantUnreadable
		if errors.As(err, &bad) {
			return err
		}
		if refused == nil {
			refused = notAsked{err}
		}
	}
	if !in.HaveBody {
		// Without the body nothing further can be checked, and a credential
		// already refused is refused: ErrBodyWithheld says everything that
		// could be checked held.
		if refused != nil {
			return refused
		}
		return ErrBodyWithheld
	}
	if iacrypto.Blake3QB64Must([]byte(in.Body)) != digest {
		return fmt.Errorf("the body given is not the body that was signed")
	}
	fromBody, err := Asked(in.Body)
	if err != nil {
		return err
	}
	if len(fromBody) != len(req.Asked) {
		return fmt.Errorf("what the credential says was asked for is not what the signed body asked for")
	}
	for k, v := range fromBody {
		if !sameJSON(v, req.Asked[k]) {
			return fmt.Errorf("what the credential says was asked for is not what the signed body asked for")
		}
	}
	// A refusal of what the credential gives is returned last, once everything
	// else about the request has held, so ErrNotAsked is only ever said of a
	// request that was signed, stood, and is the body given.
	return refused
}

// checkGrant checks a machine's request against its Controller Grant.
func checkGrant(in Input, cred acdc, rests RestsOn, req request, stamp string, issuedAt time.Time) error {
	if rests.Grant == "" && rests.GrantSchema == "" {
		return fmt.Errorf("a machine's request with no edge to its grant")
	}
	if !schemas.IsControllerGrantSchema(rests.GrantSchema) {
		return fmt.Errorf("the edge names a credential that is not a Controller Grant")
	}
	g, err := keri.VerifyCredential(in.Grant)
	if err != nil {
		return fmt.Errorf("the Controller Grant does not verify: %w", err)
	}
	if g.SAID != rests.Grant {
		return fmt.Errorf("the grant given is %s, not the %s the edge names", g.SAID, rests.Grant)
	}
	var grant acdc
	if err := json.Unmarshal(in.Grant, &grant); err != nil {
		return err
	}
	if !schemas.IsControllerGrantSchema(grant.Schema) {
		return fmt.Errorf("the grant given is not a Controller Grant")
	}
	if grant.Issuer != cred.Issuer {
		return fmt.Errorf("the machine's grant was issued by %s, the credential by %s", grant.Issuer, cred.Issuer)
	}
	holder, key := stringAttr(grant.A, "i"), stringAttr(grant.A, "public_key")
	if holder != req.Signer {
		return fmt.Errorf("the request was signed by %s, but the grant is %s's", req.Signer, holder)
	}
	if ok, err := iacrypto.VerifyMachineSignature(key, req.Signature, []byte(req.Signed)); err != nil || !ok {
		return fmt.Errorf("the request is not signed by the key the grant names")
	}
	return checkStanding(in, cred, standing{what: "the machine's grant", said: g.SAID, attrs: grant.A, log: in.GrantLog}, stamp, issuedAt)
}

// standing is a credential a request rests on, whose standing when the request
// was made and when the credential it authorised was issued is checked.
type standing struct {
	// what is how errors name it.
	what  string
	said  string
	attrs map[string]json.RawMessage
	log   [][]byte
}

// checkStanding checks that the credential on was in force when the request
// was made, issued before cred, and not revoked before cred was issued.
func checkStanding(in Input, cred acdc, on standing, stamp string, issuedAt time.Time) error {
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return fmt.Errorf("the request's time is unreadable")
	}
	from, err := timeAttr(on.attrs, "dt")
	if err != nil {
		return fmt.Errorf("%s's issue time: %w", on.what, err)
	}
	if at.Add(Skew).Before(from) {
		return fmt.Errorf("the request was made before %s was granted", on.what)
	}
	if until, err := timeAttr(on.attrs, "valid_until"); err == nil && !at.Before(until) {
		return fmt.Errorf("the request was made after %s lapsed", on.what)
	}
	if _, err := keri.CredentialStatus(on.said, on.log); err != nil {
		return fmt.Errorf("%s's log: %w", on.what, err)
	}
	if len(in.IssuerKEL) > 0 {
		return checkKELOrder(in, on, cred.SAID)
	}
	for _, ev := range on.log {
		e, err := keri.VerifyTELEvent(ev)
		if err != nil {
			return err
		}
		if e.Ilk == "rev" {
			revokedAt, err := time.Parse("2006-01-02T15:04:05.000000-07:00", e.DateTime)
			if err != nil || !revokedAt.After(issuedAt) {
				return fmt.Errorf("%s was revoked before the credential was issued", on.what)
			}
		}
	}
	return nil
}

// checkKELOrder reads, from where each is anchored in the issuer's key log,
// that the grant was issued before the credential and not revoked before it.
func checkKELOrder(in Input, on standing, credSAID string) error {
	place := func(log [][]byte, subject string) (iss, rev int, err error) {
		iss, rev = -1, -1
		for _, raw := range log {
			ev, err := keri.VerifyTELEvent(raw)
			if err != nil {
				return 0, 0, err
			}
			at, ok := anchoredAt(in.IssuerKEL, subject, ev.SN, ev.SAID)
			if !ok {
				return 0, 0, fmt.Errorf("the %s of %s is not anchored in the issuer's key log", ev.Ilk, subject)
			}
			if ev.Ilk == "rev" {
				rev = at
			} else {
				iss = at
			}
		}
		return iss, rev, nil
	}
	gIss, gRev, err := place(on.log, on.said)
	if err != nil {
		return err
	}
	if len(in.CredentialLog) == 0 {
		return fmt.Errorf("the credential's own log is needed to place its issue in the issuer's key log")
	}
	cIss, _, err := place(in.CredentialLog, credSAID)
	if err != nil {
		return err
	}
	if gIss < 0 || cIss < 0 || gIss >= cIss {
		return fmt.Errorf("%s was not issued before the credential", on.what)
	}
	if gRev >= 0 && gRev < cIss {
		return fmt.Errorf("%s was revoked before the credential was issued", on.what)
	}
	return nil
}

// anchoredAt is the place in the key log of the event that seals subject's
// transaction event sn with digest said.
func anchoredAt(kel [][]byte, subject string, sn int, said string) (int, bool) {
	want := strconv.FormatInt(int64(sn), 16)
	for _, raw := range kel {
		var ev struct {
			S string                   `json:"s"`
			A []map[string]interface{} `json:"a"`
		}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		for _, seal := range ev.A {
			if seal["i"] == subject && seal["s"] == want && seal["d"] == said {
				n, err := iacrypto.ParseHexCount(ev.S)
				return n, err == nil
			}
		}
	}
	return 0, false
}

// checkCapabilitiesAsked checks that the capabilities and limits the request
// asked for are those the grant gives, for an AI agent and an app alike.
func checkCapabilitiesAsked(cred acdc, asked map[string]json.RawMessage) error {
	if !sameSet(asked["capabilities"], cred.A["capabilities"]) {
		return fmt.Errorf("the request asked for other capabilities than were granted")
	}
	if rc, ok := asked["resource_constraints"]; ok && !sameJSON(rc, cred.A["resource_constraints"]) {
		return fmt.Errorf("the request asked for other limits than were granted")
	}
	return nil
}

// checkAskedFor checks that what the request, made at the time at, asked for is what was issued.
func checkAskedFor(cred acdc, kind, method, path string, at time.Time, asked map[string]json.RawMessage, resolve func(id, holder string) (ExpectedAsset, bool)) error {
	about := stringAttr(cred.A, "about")
	segments := strings.Split(strings.Trim(path, "/"), "/")
	switch cred.Schema {
	case schemas.AIAgentGrant.Schema.SAID, schemas.AIAgentGrantV11.Schema.SAID:
		// The routes a body signs to are the creator's own channel, and the
		// owner's routes are not: a request to one kind of route cannot stand
		// for the other's.
		if (kind == KindAIAgentBody) != strings.HasPrefix(path, "/api/agent-host/") {
			return fmt.Errorf("%s %s is not a request a %s signs that grants an AI agent anything", method, path, kindSigner(kind))
		}
		switch {
		case method == "POST" && path == CreateAIAgentPath:
			if stringOf(asked["name"]) != stringAttr(cred.A, "name") {
				return fmt.Errorf("the request asked for an AI agent named differently")
			}
		case method == "PUT" && len(segments) == 5 && segments[1] == "agent-host" && segments[2] == "agents" && segments[4] == "github":
			if segments[3] != about {
				return fmt.Errorf("the request was about %s, the credential about %s", segments[3], about)
			}
			return checkRepositoriesAsked(cred, asked["repositories"])
		case method == "POST" && path == "/api/mcp/agents":
			if stringOf(asked["name"]) != stringAttr(cred.A, "name") {
				return fmt.Errorf("the request asked for an AI agent named differently")
			}
		case method == "PUT" && len(segments) == 5 && segments[2] == "agents" && segments[4] == "capabilities":
			if segments[3] != about {
				return fmt.Errorf("the request was about %s, the credential about %s", segments[3], about)
			}
		case method == "PUT" && len(segments) == 5 && segments[2] == "agents" && segments[4] == "github":
			if segments[3] != about {
				return fmt.Errorf("the request was about %s, the credential about %s", segments[3], about)
			}
			return checkRepositoriesAsked(cred, asked["repositories"])
		default:
			return fmt.Errorf("%s %s is not a request that grants an AI agent anything", method, path)
		}
		return checkCapabilitiesAsked(cred, asked)
	case schemas.AppGrant.Schema.SAID:
		// An app's grant is asked for at the route that creates an app, never
		// an AI agent's, so a request to grant an AI agent cannot be turned
		// into an app's grant or the reverse. The owner changes what an
		// existing app's grant gives at PUT /api/hosted-apps/{asset}/capabilities,
		// and the grant it issues names that asset as what it is about.
		switch {
		case method == "POST" && path == "/api/hosted-apps":
			if stringOf(asked["name"]) != stringAttr(cred.A, "name") {
				return fmt.Errorf("the request asked for an app named differently")
			}
		case method == "PUT" && len(segments) == 4 && segments[0] == "api" && segments[1] == "hosted-apps" && segments[3] == "capabilities":
			if segments[2] != about {
				return fmt.Errorf("the request was about %s, the credential about %s", segments[2], about)
			}
		default:
			return fmt.Errorf("%s %s is not a request that grants an app anything", method, path)
		}
		return checkCapabilitiesAsked(cred, asked)
	case schemas.ControllerGrant.Schema.SAID, schemas.ControllerGrantV11.Schema.SAID:
		if method != "POST" || path != "/api/controllers" {
			return fmt.Errorf("%s %s is not a request that grants a machine", method, path)
		}
		if strings.TrimSpace(stringOf(asked["controller_aid"])) != stringAttr(cred.A, "i") {
			return fmt.Errorf("the request granted another machine than the credential names")
		}
		for _, f := range []string{"public_key", "grade", "label"} {
			if strings.TrimSpace(stringOf(asked[f])) != strings.TrimSpace(stringAttr(cred.A, f)) {
				return fmt.Errorf("the request asked for another %s than was granted", f)
			}
		}
		// A signer the request named is the one granted; one it left to be
		// settled may be the organisation's only signer, set when granted.
		if asked := strings.TrimSpace(stringOf(asked["signer"])); asked != "" && asked != stringAttr(cred.A, "signer") {
			return fmt.Errorf("the request asked for another signer than was granted")
		}
		if !endsAsAsked(cred, asked["expires_at"], at) {
			return fmt.Errorf("the request asked for another end to the grant than was granted")
		}
	case schemas.AIAgentBody.Schema.SAID, schemas.AppBody.Schema.SAID:
		// An app's body is approved by the same request as an AI agent's
		// (ADR-059): the machine is named in the path, whatever the asset is.
		// Mounted at POST /api/mcp/agents/{asset}/bodies/{machine}/approve.
		if method != "POST" || len(segments) != 7 || segments[0] != "api" || segments[1] != "mcp" || segments[2] != "agents" || segments[4] != "bodies" || segments[6] != "approve" {
			return fmt.Errorf("%s %s is not a request that approves a machine", method, path)
		}
		if segments[5] != about {
			return fmt.Errorf("the request approved machine %s, the credential is about %s", segments[5], about)
		}
		// The approval is of a machine as the body of the asset the path
		// names: the credential must be that asset's, of that asset's kind.
		if resolve == nil {
			return fmt.Errorf("the asset %s the request approved a body for cannot be told, so the body credential is not tied to it", segments[3])
		}
		want, ok := resolve(segments[3], stringAttr(cred.A, "i"))
		if !ok || want.PairwiseAID == "" {
			return fmt.Errorf("the asset %s the request approved a body for is not known", segments[3])
		}
		var schema string
		switch want.Kind {
		case AssetKindAIAgent:
			schema = schemas.AIAgentBody.Schema.SAID
		case AssetKindApp:
			schema = schemas.AppBody.Schema.SAID
		default:
			return fmt.Errorf("the asset %s is of a kind (%q) that has no body", segments[3], want.Kind)
		}
		if holder := stringAttr(cred.A, "i"); holder != want.PairwiseAID {
			return fmt.Errorf("the request approved a body for %s, whose identifier is %s, the credential is for %s", segments[3], want.PairwiseAID, holder)
		}
		if cred.Schema != schema {
			return fmt.Errorf("the request approved a body for %s, an asset of kind %s, the credential is of another kind", segments[3], want.Kind)
		}
	default:
		return fmt.Errorf("the credential is not one an authorising request is checked for")
	}
	return nil
}

func kindSigner(kind string) string {
	if kind == KindAIAgentBody {
		return "body"
	}
	return "person or machine"
}

func stringAttr(a map[string]json.RawMessage, name string) string { return stringOf(a[name]) }

func stringOf(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func timeAttr(a map[string]json.RawMessage, name string) (time.Time, error) {
	v := stringAttr(a, name)
	if v == "" {
		return time.Time{}, fmt.Errorf("no %s", name)
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000000-07:00"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%s %q is unreadable", name, v)
}

func sameSet(a, b json.RawMessage) bool {
	var x, y []string
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	sort.Strings(x)
	sort.Strings(y)
	return reflect.DeepEqual(append([]string{}, x...), append([]string{}, y...))
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y interface{}
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	if m, ok := x.(map[string]interface{}); ok && len(m) == 0 {
		x = nil
	}
	if m, ok := y.(map[string]interface{}); ok && len(m) == 0 {
		y = nil
	}
	return reflect.DeepEqual(x, y)
}

// endsAsAsked reports whether a machine's grant ends when the request made at
// the time at asked. A grant states its end to the whole second, so an end
// asked for more finely is cut to it, never lengthened. A request to borrow
// that names no end leaves it to the Identity Agent, up to LongestBorrowed: a
// borrowed machine's grant always has one. A request to keep that names none is
// given none.
func endsAsAsked(cred acdc, expiresAt json.RawMessage, at time.Time) bool {
	var asked string // stays empty for null, as for a field left out
	if len(expiresAt) > 0 && json.Unmarshal(expiresAt, &asked) != nil {
		return false
	}
	asked = strings.TrimSpace(asked)
	granted, borrowed := stringAttr(cred.A, "valid_until"), stringAttr(cred.A, "grade") == "scoped"
	if granted == "" {
		return asked == "" && !borrowed
	}
	end, err := time.Parse(time.RFC3339, granted)
	if err != nil {
		return false
	}
	if asked == "" {
		// The Identity Agent counts from its own clock, which may run ahead.
		return borrowed && !end.After(at.Add(LongestBorrowed+Skew))
	}
	want, err := time.Parse(time.RFC3339, asked)
	return err == nil && (end.Equal(want) || end.Equal(want.Truncate(time.Second)))
}

// ControllerRequest is what a machine's signed request string says.
type ControllerRequest struct {
	Controller, Method, Path, Stamp string
	// IdentityAgent is the Identity Agent the request was signed for.
	IdentityAgent string
	// NamesIdentityAgent says the request is in the second form, which names
	// the Identity Agent it was for. The first form names none, and is read
	// only so a record or credential made before requests named their
	// Identity Agent still checks.
	NamesIdentityAgent bool
	// Origin is the origin (scheme://host:port) the machine meant to reach, in
	// the third form. The first two name none, so a request in either could be
	// relayed through any other address.
	Origin string
	// BodyDigest is the digest of the request's body.
	BodyDigest string
}

// ReadControllerRequest reads the string a machine signed for a request: the
// one reading of it for every check of a machine's request.
func ReadControllerRequest(signed string) (ControllerRequest, error) {
	lines := strings.Split(signed, "\n")
	switch {
	case len(lines) == 11 && lines[0] == "IA-CONTROLLER-REQ-V3":
		return ControllerRequest{Controller: lines[1], IdentityAgent: lines[2], NamesIdentityAgent: true, Origin: lines[3], Method: lines[4], Path: lines[5], Stamp: lines[6], BodyDigest: lines[10]}, nil
	case len(lines) == 10 && lines[0] == "IA-CONTROLLER-REQ-V2":
		return ControllerRequest{Controller: lines[1], IdentityAgent: lines[2], NamesIdentityAgent: true, Method: lines[3], Path: lines[4], Stamp: lines[5], BodyDigest: lines[9]}, nil
	case len(lines) == 9 && lines[0] == "IA-CONTROLLER-REQ-V1":
		return ControllerRequest{Controller: lines[1], Method: lines[2], Path: lines[3], Stamp: lines[4], BodyDigest: lines[8]}, nil
	}
	return ControllerRequest{}, fmt.Errorf("the signed string is not a machine's request")
}
