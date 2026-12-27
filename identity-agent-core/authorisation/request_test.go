package authorisation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/schemas"

	keri "github.com/grapeid/keri-go"
)

const (
	org      = "EOrganisation0123456789ABCDEFGHIJKLMNOPQRSTU"
	registry = "ERegistry0123456789ABCDEFGHIJKLMNOPQRSTUVWXY"
	agentAID = "EAgent0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZab"
	telTime  = "2006-01-02T15:04:05.000000-07:00"
)

// world is a machine with a Controller Grant, and what it signs.
type world struct {
	t       *testing.T
	seed    []byte
	machine string
	key     string
	grant   []byte
	said    string
	log     [][]byte
	issued  time.Time
	// body is the body of the request last signed, which the issuer keeps.
	body string
	// issuer, when set, issues what is built next instead of the organisation.
	issuer string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w := &world{t: t, seed: priv.Seed(), machine: iacrypto.NonTransferableAIDQB64(pub), key: iacrypto.VerkeyQB64(pub)}
	w.issued = time.Now().UTC().Add(-time.Hour)
	w.grant, w.said = w.build(schemas.ControllerGrant.Schema.SAID, w.machine, w.issued, map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "enrolled",
	}, nil)
	iss, err := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: w.said, Registry: registry, DT: w.issued.Format(telTime)})
	if err != nil {
		t.Fatal(err)
	}
	w.log = [][]byte{iss}
	return w
}

func (w *world) build(schema, holder string, at time.Time, attrs map[string]interface{}, edges map[string]interface{}) ([]byte, string) {
	w.t.Helper()
	data := map[string]interface{}{"d": "", "i": holder, "dt": at.Format(telTime)}
	for k, v := range attrs {
		data[k] = v
	}
	raw, _ := json.Marshal(data)
	issuer := w.issuer
	if issuer == "" {
		issuer = org
	}
	in := keri.CredentialInput{SchemaSAID: schema, Issuer: issuer, Recipient: holder, Registry: registry, Data: raw}
	if edges != nil {
		in.Source, _ = json.Marshal(edges)
	}
	acdc, err := keri.BuildCredential(in)
	if err != nil {
		w.t.Fatal(err)
	}
	c, err := keri.VerifyCredential(acdc)
	if err != nil {
		w.t.Fatal(err)
	}
	return acdc, c.SAID
}

// signs is the request the machine signs, as a controller request is signed.
func (w *world) signs(method, path, body string, at time.Time) map[string]interface{} {
	signed := strings.Join([]string{"IA-CONTROLLER-REQ-V1", w.machine, method, path, at.Format(time.RFC3339),
		"", "", "0", iacrypto.Blake3QB64Must([]byte(body))}, "\n")
	sig, err := login.SignString(signed, w.seed)
	if err != nil {
		w.t.Fatal(err)
	}
	asked, err := Asked(body)
	if err != nil {
		w.t.Fatal(err)
	}
	w.body = body
	return map[string]interface{}{"kind": "controller", "signer": w.machine, "signed": signed, "signature": sig, "asked": asked}
}

func (w *world) edge() map[string]interface{} {
	return map[string]interface{}{"authorised_by": map[string]interface{}{"n": w.said, "s": schemas.ControllerGrant.Schema.SAID}}
}

// aGrant is an AI agent grant issued now for a request made a minute ago.
func (w *world) aGrant(req map[string]interface{}, capabilities []string, about string) []byte {
	attrs := map[string]interface{}{"asset_type": "ai_agent", "name": "Research assistant", "capabilities": capabilities, "request": req}
	if about != "" {
		attrs["about"] = about
	}
	acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs, w.edge())
	return acdc
}

func (w *world) check(cred []byte) error {
	return Check(Input{Credential: cred, Grant: w.grant, GrantLog: w.log, Body: w.body, HaveBody: true})
}

// checkKnowing checks cred with the assets the route would know.
func (w *world) checkKnowing(cred []byte, assets map[string]ExpectedAsset) error {
	return Check(Input{Credential: cred, Grant: w.grant, GrantLog: w.log, Body: w.body, HaveBody: true,
		Asset: func(id, _ string) (ExpectedAsset, bool) { a, ok := assets[id]; return a, ok }})
}

var (
	knownAgent = map[string]ExpectedAsset{"agent-1": {PairwiseAID: agentAID, Kind: AssetKindAIAgent}}
	knownApp   = map[string]ExpectedAsset{"app-1": {PairwiseAID: agentAID, Kind: AssetKindApp}}
)

// bodyOf is a body credential of the given schema, held by holder, issued on a
// request approving machine body-1 under the asset path names.
func (w *world) bodyOf(schema, holder, path string) []byte {
	req := w.signs("POST", path+"/bodies/body-1/approve", "", ago(time.Minute))
	assetType := "ai_agent"
	if schema == schemas.AppBody.Schema.SAID {
		assetType = "app"
	}
	acdc, _ := w.build(schema, holder, time.Now().UTC(), map[string]interface{}{
		"asset_type": assetType, "name": "Thing", "host": "BHost", "verkey": "DKey",
		"keys_digest": "EDigest", "grade": "software", "request": req, "about": "body-1",
	}, w.edge())
	return acdc
}

func ago(d time.Duration) time.Time { return time.Now().UTC().Add(-d) }

const capBody = `{"capabilities":["system.info.read"]}`

func TestARequestThatHoldsPasses(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err != nil {
		t.Fatalf("a request that holds was refused: %v", err)
	}
	prov := w.signs("POST", "/api/mcp/agents", `{"name":"Research assistant","capabilities":["system.info.read"]}`, ago(time.Minute))
	if err := w.check(w.aGrant(prov, []string{"system.info.read"}, "")); err != nil {
		t.Fatalf("a provisioning request that holds was refused: %v", err)
	}
}

func TestTheRequestMustBeTheOneSigned(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	wider := `{"capabilities":["system.info.read","infra.zone.list"]}`
	req["asked"], _ = Asked(wider)
	cred := w.aGrant(req, []string{"system.info.read", "infra.zone.list"}, "agent-1")
	w.body = wider
	if err := w.check(cred); err == nil {
		t.Fatal("a body other than the one signed was accepted")
	}
	w.body = capBody
	if err := w.check(cred); err == nil {
		t.Fatal("a credential asking for more than the signed body asked for was accepted")
	}
}

func TestTheSignatureMustBeTheGrantsKey(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	req["signature"], _ = login.SignString(req["signed"].(string), other.Seed())
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a signature by another key was accepted")
	}
}

func TestTheSignerMustHoldTheGrant(t *testing.T) {
	w := newWorld(t)
	stranger := newWorld(t)
	req := stranger.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request signed by a machine that does not hold the grant was accepted")
	}
}

func TestTheEdgeMustNameTheGrantGiven(t *testing.T) {
	w := newWorld(t)
	other := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	if err := Check(Input{Credential: cred, Grant: other.grant, GrantLog: other.log, Body: w.body, HaveBody: true}); err == nil {
		t.Fatal("a grant other than the one the edge names was accepted")
	}
}

func TestWhatWasGrantedMustBeWhatWasAskedFor(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read", "infra.zone.list"}, "agent-1")); err == nil {
		t.Fatal("more capabilities than were asked for were accepted")
	}
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-2")); err == nil {
		t.Fatal("a grant to another AI agent than the one asked about was accepted")
	}
	prov := w.signs("POST", "/api/mcp/agents", `{"name":"Someone else","capabilities":["system.info.read"]}`, ago(time.Minute))
	if err := w.check(w.aGrant(prov, []string{"system.info.read"}, "")); err == nil {
		t.Fatal("a grant to an AI agent named differently from the one asked for was accepted")
	}
	limited := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", `{"capabilities":["system.info.read"],"resource_constraints":{"system.info.read":{"host":["a"]}}}`, ago(time.Minute))
	if err := w.check(w.aGrant(limited, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a grant without the limits that were asked for was accepted")
	}
}

func TestTheRequestMustComeBeforeTheIssueAndAfterTheGrant(t *testing.T) {
	w := newWorld(t)
	late := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, time.Now().UTC().Add(2*Skew))
	if err := w.check(w.aGrant(late, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request made after the credential was issued was accepted")
	}
	stale := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(2*Skew))
	if err := w.check(w.aGrant(stale, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request made long before the credential was issued was accepted")
	}
	// A grant dated after the request it is said to have authorised.
	w.issued = time.Now().UTC().Add(time.Hour)
	w.grant, w.said = w.build(schemas.ControllerGrant.Schema.SAID, w.machine, w.issued, map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "enrolled",
	}, nil)
	iss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: w.said, Registry: registry, DT: w.issued.Format(telTime)})
	w.log = [][]byte{iss}
	early := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(early, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request made before the machine was granted was accepted")
	}
}

func TestARevokedGrantAuthorisesNothingIssuedAfter(t *testing.T) {
	w := newWorld(t)
	iss, _ := keri.VerifyTELEvent(w.log[0])
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	revokedEarlier, _ := keri.BuildRevocation(keri.RevocationInput{CredentialSAID: w.said, Registry: registry, PriorISSSAID: iss.SAID,
		DT: ago(30 * time.Second).Add(-time.Minute).Format(telTime)})
	if err := Check(Input{Credential: cred, Grant: w.grant, GrantLog: [][]byte{w.log[0], revokedEarlier}, Body: w.body, HaveBody: true}); err == nil {
		t.Fatal("a credential issued after its grant was revoked was accepted")
	}
	revokedLater, _ := keri.BuildRevocation(keri.RevocationInput{CredentialSAID: w.said, Registry: registry, PriorISSSAID: iss.SAID,
		DT: time.Now().UTC().Add(time.Hour).Format(telTime)})
	if err := Check(Input{Credential: cred, Grant: w.grant, GrantLog: [][]byte{w.log[0], revokedLater}, Body: w.body, HaveBody: true}); err != nil {
		t.Fatalf("a grant revoked after the credential was issued withdrew it: %v", err)
	}
}

func TestABodyApprovalMustNameTheMachineApproved(t *testing.T) {
	w := newWorld(t)
	approve := func(bid, about string) []byte {
		req := w.signs("POST", "/api/mcp/agents/agent-1/bodies/"+bid+"/approve", "", ago(time.Minute))
		acdc, _ := w.build(schemas.AIAgentBody.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
			"asset_type": "ai_agent", "name": "Research assistant", "host": "BHost", "verkey": "DKey",
			"keys_digest": "EDigest", "grade": "software", "request": req, "about": about,
		}, w.edge())
		return acdc
	}
	if err := w.checkKnowing(approve("body-1", "body-1"), knownAgent); err != nil {
		t.Fatalf("a body approval that holds was refused: %v", err)
	}
	if err := w.checkKnowing(approve("body-1", "body-2"), knownAgent); err == nil {
		t.Fatal("a body credential for another machine than the one approved was accepted")
	}
}

// An app's body is approved by the same request as an AI agent's, and a body
// credential for another machine than the one approved is refused for an app too.
func TestAnAppBodyIsApprovedByTheSameRequest(t *testing.T) {
	w := newWorld(t)
	approve := func(bid, about string) []byte {
		req := w.signs("POST", "/api/mcp/agents/app-1/bodies/"+bid+"/approve", "", ago(time.Minute))
		acdc, _ := w.build(schemas.AppBody.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
			"asset_type": "app", "name": "Task console", "host": "BHost", "verkey": "DKey",
			"keys_digest": "EDigest", "grade": "software", "request": req, "about": about,
		}, w.edge())
		return acdc
	}
	if err := w.checkKnowing(approve("body-1", "body-1"), knownApp); err != nil {
		t.Fatalf("an app body approval that holds was refused: %v", err)
	}
	if err := w.checkKnowing(approve("body-1", "body-2"), knownApp); err == nil {
		t.Fatal("an app body credential for another machine than the one approved was accepted")
	}
}

// A body credential is the named asset's: held by its pairwise AID.
func TestABodyApprovalIsForTheAssetThePathNames(t *testing.T) {
	w := newWorld(t)
	other := "EOther0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZa"
	if err := w.checkKnowing(w.bodyOf(schemas.AIAgentBody.Schema.SAID, agentAID, "/api/mcp/agents/agent-1"), knownAgent); err != nil {
		t.Fatalf("a body credential held by the asset the path names was refused: %v", err)
	}
	if err := w.checkKnowing(w.bodyOf(schemas.AIAgentBody.Schema.SAID, other, "/api/mcp/agents/agent-1"), knownAgent); err == nil {
		t.Fatal("a body credential held by another asset than the path names was accepted")
	}
	if err := w.checkKnowing(w.bodyOf(schemas.AppBody.Schema.SAID, other, "/api/mcp/agents/app-1"), knownApp); err == nil {
		t.Fatal("an App Body held by another asset than the path names was accepted")
	}
}

// An approval made for an AI agent does not back an App Body, nor the reverse.
func TestABodyApprovalIsOfTheKindOfAssetThePathNames(t *testing.T) {
	w := newWorld(t)
	if err := w.checkKnowing(w.bodyOf(schemas.AppBody.Schema.SAID, agentAID, "/api/mcp/agents/agent-1"), knownAgent); err == nil {
		t.Fatal("an App Body was accepted on the approval of an AI agent's machine")
	}
	if err := w.checkKnowing(w.bodyOf(schemas.AIAgentBody.Schema.SAID, agentAID, "/api/mcp/agents/app-1"), knownApp); err == nil {
		t.Fatal("an AI Agent Body was accepted on the approval of an app's machine")
	}
}

// With nobody to say which asset the path names, a body approval is refused.
func TestABodyApprovalWithNoExpectedAssetIsRefused(t *testing.T) {
	w := newWorld(t)
	cred := w.bodyOf(schemas.AIAgentBody.Schema.SAID, agentAID, "/api/mcp/agents/agent-1")
	if err := w.check(cred); err == nil {
		t.Fatal("a body approval was accepted with no way to know the asset it was for")
	}
}

// An asset the lookup does not know, or knows without an identifier or a kind
// that has a body, is refused rather than passed.
func TestABodyApprovalForAnAssetNotKnownIsRefused(t *testing.T) {
	w := newWorld(t)
	cred := w.bodyOf(schemas.AIAgentBody.Schema.SAID, agentAID, "/api/mcp/agents/agent-1")
	for name, assets := range map[string]map[string]ExpectedAsset{
		"unknown":    {},
		"no AID":     {"agent-1": {Kind: AssetKindAIAgent}},
		"other kind": {"agent-1": {PairwiseAID: agentAID, Kind: "domain"}},
	} {
		if err := w.checkKnowing(cred, assets); err == nil {
			t.Fatalf("a body approval was accepted for an asset that was %s", name)
		}
	}
}

func TestAnOwnersRequestIsCheckedAgainstTheOwnersKey(t *testing.T) {
	w := newWorld(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed := strings.Join([]string{"IA-REQ-V1", "PUT", "/api/mcp/agents/agent-1/capabilities", ago(time.Minute).Format(time.RFC3339),
		iacrypto.Blake3QB64Must([]byte(capBody))}, "\n")
	sig, _ := login.SignString(signed, priv.Seed())
	asked, _ := Asked(capBody)
	req := map[string]interface{}{"kind": "owner", "signer": org, "signed": signed, "signature": sig, "asked": asked}
	acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
		"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{"system.info.read"}, "request": req, "about": "agent-1",
	}, nil)
	if err := Check(Input{Credential: acdc, OwnerKey: iacrypto.VerkeyQB64(pub), Body: capBody, HaveBody: true}); err != nil {
		t.Fatalf("the owner's own request was refused: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := Check(Input{Credential: acdc, OwnerKey: iacrypto.VerkeyQB64(other), Body: capBody, HaveBody: true}); err == nil {
		t.Fatal("an owner's request was accepted against another key")
	}
}

func TestACredentialWithNoRequestSaysSo(t *testing.T) {
	w := newWorld(t)
	acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
		"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{},
	}, nil)
	if err := Check(Input{Credential: acdc}); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("a credential with no request read as %v", err)
	}
}

func TestAnAlteredCredentialIsRefused(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	altered := []byte(strings.Replace(string(cred), "Research assistant", "Research assistanT", 1))
	if err := w.check(altered); err == nil {
		t.Fatal("an altered credential was accepted")
	}
}

// The string must name the machine that signed it.
func TestTheSignedStringMustNameItsSigner(t *testing.T) {
	w := newWorld(t)
	other := newWorld(t)
	signed := strings.Join([]string{"IA-CONTROLLER-REQ-V1", other.machine, "PUT", "/api/mcp/agents/agent-1/capabilities",
		ago(time.Minute).Format(time.RFC3339), "", "", "0", iacrypto.Blake3QB64Must([]byte(capBody))}, "\n")
	sig, _ := login.SignString(signed, w.seed)
	asked, _ := Asked(capBody)
	w.body = capBody
	req := map[string]interface{}{"kind": "controller", "signer": w.machine, "signed": signed, "signature": sig, "asked": asked}
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a string naming another machine was accepted from this one")
	}
}

// Another grant of the same machine is still not the grant the edge names.
func TestAnotherGrantOfTheSameMachineIsNotTheOneNamed(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	second, said := w.build(schemas.ControllerGrant.Schema.SAID, w.machine, w.issued.Add(time.Second), map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "enrolled",
	}, nil)
	iss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: said, Registry: registry, DT: w.issued.Format(telTime)})
	if err := Check(Input{Credential: cred, Grant: second, GrantLog: [][]byte{iss}, Body: w.body, HaveBody: true}); err == nil {
		t.Fatal("a grant other than the one the edge names was accepted")
	}
}

// A grant held by another machine does not authorise this one, even naming
// the same key.
func TestAGrantHeldByAnotherMachineDoesNotCount(t *testing.T) {
	w := newWorld(t)
	other := newWorld(t)
	w.grant, w.said = w.build(schemas.ControllerGrant.Schema.SAID, other.machine, w.issued, map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "enrolled",
	}, nil)
	iss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: w.said, Registry: registry, DT: w.issued.Format(telTime)})
	w.log = [][]byte{iss}
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request was accepted on a grant held by another machine")
	}
}

// The edge must name a Controller Grant.
func TestTheEdgeMustNameAControllerGrant(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	attrs := map[string]interface{}{"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{"system.info.read"}, "request": req, "about": "agent-1"}
	cred, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs,
		map[string]interface{}{"authorised_by": map[string]interface{}{"n": w.said, "s": schemas.AIAgentGrant.Schema.SAID}})
	if err := w.check(cred); err == nil {
		t.Fatal("an edge naming a credential as something other than a Controller Grant was accepted")
	}
}

// A credential issued on a machine's request that names no grant at all rests
// on nothing a machine was given.
func TestAMachinesRequestWithNoEdgeIsRefused(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	attrs := map[string]interface{}{"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{"system.info.read"}, "request": req, "about": "agent-1"}
	cred, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs, nil)
	if err := w.check(cred); err == nil || !strings.Contains(err.Error(), "no edge") {
		t.Fatalf("a machine's request naming no grant was accepted: %v", err)
	}
}

// What a credential rests on is read from what verified: the grant its edge
// names, and whether the owner signed its request.
func TestWhatACredentialRestsOnIsReadFromIt(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	verified, err := keri.VerifyCredential(w.aGrant(req, []string{"system.info.read"}, "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := WhatItRestsOn(verified)
	if err != nil || r.Grant != w.said || r.GrantSchema != schemas.ControllerGrant.Schema.SAID || r.OwnerSigned {
		t.Fatalf("a machine's grant read as %+v, %v", r, err)
	}
	owned, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(),
		map[string]interface{}{"request": map[string]interface{}{"kind": "owner"}}, nil)
	verified, err = keri.VerifyCredential(owned)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := WhatItRestsOn(verified); err != nil || !r.OwnerSigned || r.Grant != "" {
		t.Fatalf("an owner-signed credential read as %+v, %v", r, err)
	}
}

// A request made after the machine's grant lapsed authorises nothing.
func TestARequestAfterTheGrantLapsedAuthorisesNothing(t *testing.T) {
	w := newWorld(t)
	w.grant, w.said = w.build(schemas.ControllerGrant.Schema.SAID, w.machine, w.issued, map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "scoped",
		"valid_until": ago(10 * time.Minute).Format(time.RFC3339),
	}, nil)
	iss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: w.said, Registry: registry, DT: w.issued.Format(telTime)})
	w.log = [][]byte{iss}
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request made after the grant lapsed was accepted")
	}
}

// A grant issued by someone other than the credential's issuer authorises
// nothing it issued.
func TestTheGrantMustBeTheIssuersOwn(t *testing.T) {
	w := newWorld(t)
	w.issuer = "EAnotherIssuer0123456789ABCDEFGHIJKLMNOPQRS"
	w.grant, w.said = w.build(schemas.ControllerGrant.Schema.SAID, w.machine, w.issued, map[string]interface{}{
		"asset_type": "controller", "name": "the laptop", "label": "the laptop", "public_key": w.key, "grade": "enrolled",
	}, nil)
	w.issuer = ""
	iss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: w.said, Registry: registry, DT: w.issued.Format(telTime)})
	w.log = [][]byte{iss}
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a grant issued by someone else was accepted")
	}
}

// Without the body, everything else is checked and the link to what was
// signed is reported as not shown.
func TestWithoutTheBodyTheLinkToWhatWasSignedIsNotShown(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	if err := Check(Input{Credential: cred, Grant: w.grant, GrantLog: w.log}); !errors.Is(err, ErrBodyWithheld) {
		t.Fatalf("a check without the body read as %v", err)
	}
	if d, err := RequestDigest(cred); err != nil || d != iacrypto.Blake3QB64Must([]byte(req["signed"].(string))) {
		t.Fatalf("the request's digest: %q %v", d, err)
	}
}

// keyLog is an issuer's key log in which each given transaction event is
// sealed by its own interaction, in the order given.
func keyLog(t *testing.T, events ...[]byte) [][]byte {
	t.Helper()
	var out [][]byte
	for i, raw := range events {
		ev, err := keri.VerifyTELEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]interface{}{"t": "ixn", "s": strconv.FormatInt(int64(i+1), 16),
			"a": []map[string]interface{}{{"i": ev.Subject, "s": strconv.FormatInt(int64(ev.SN), 16), "d": ev.SAID}}})
		out = append(out, b)
	}
	return out
}

// With the issuer's key log, the order of issue and revocation is read from
// where each is anchored, whatever times the events assert.
func TestTheKeyLogDecidesTheOrder(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	cred := w.aGrant(req, []string{"system.info.read"}, "agent-1")
	c, _ := keri.VerifyCredential(cred)
	credIss, _ := keri.BuildIssuance(keri.IssuanceInput{CredentialSAID: c.SAID, Registry: registry, DT: time.Now().UTC().Format(telTime)})
	gIss, _ := keri.VerifyTELEvent(w.log[0])
	// Revoked, by its own say-so, an hour after the credential, but anchored
	// before it.
	rev, _ := keri.BuildRevocation(keri.RevocationInput{CredentialSAID: w.said, Registry: registry, PriorISSSAID: gIss.SAID,
		DT: time.Now().UTC().Add(time.Hour).Format(telTime)})
	check := func(kel [][]byte) error {
		return Check(Input{Credential: cred, Grant: w.grant, GrantLog: [][]byte{w.log[0], rev}, Body: w.body, HaveBody: true,
			IssuerKEL: kel, CredentialLog: [][]byte{credIss}})
	}
	if err := check(keyLog(t, w.log[0], rev, credIss)); err == nil {
		t.Fatal("a credential anchored after its grant's revocation was accepted")
	}
	if err := check(keyLog(t, w.log[0], credIss, rev)); err != nil {
		t.Fatalf("a credential anchored before its grant's revocation was refused: %v", err)
	}
	if err := check(keyLog(t, credIss, w.log[0], rev)); err == nil {
		t.Fatal("a credential anchored before its grant was issued was accepted")
	}
	if err := check(keyLog(t, w.log[0], rev)); err == nil {
		t.Fatal("a credential whose issue is not anchored was accepted")
	}
}

// What the credential says was asked for may not add to what the body asked.
func TestTheCredentialMayNotAddToWhatWasAsked(t *testing.T) {
	w := newWorld(t)
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	asked := req["asked"].(map[string]json.RawMessage)
	asked["nonce"] = json.RawMessage(`"n-added-later"`)
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a credential claiming more was asked than the body asked was accepted")
	}
}

// A machine's grant rests on a request to grant that machine, with that key,
// label and grade, and on no other.
func TestAMachinesGrantMustBeTheOneAskedFor(t *testing.T) {
	w := newWorld(t)
	const machine = "BMachineAID0000000000000000000000000000000"
	body := `{"controller_aid":"` + machine + `","public_key":"DKey","label":"Desk","grade":"enrolled"}`
	grant := func(holder string, attrs map[string]interface{}) []byte {
		req := w.signs("POST", "/api/controllers", body, ago(time.Minute))
		a := map[string]interface{}{"asset_type": "controller", "name": "Desk", "label": "Desk", "public_key": "DKey", "grade": "enrolled", "request": req}
		for k, v := range attrs {
			a[k] = v
		}
		cred, _ := w.build(schemas.ControllerGrant.Schema.SAID, holder, time.Now().UTC(), a, w.edge())
		return cred
	}
	w.body = body
	if err := w.check(grant(machine, nil)); err != nil {
		t.Fatalf("a machine's grant that rests on its request was refused: %v", err)
	}
	if err := w.check(grant("BAnotherMachine000000000000000000000000000", nil)); err == nil {
		t.Fatal("a grant to another machine than was asked for was accepted")
	}
	for _, f := range []string{"public_key", "grade", "label"} {
		if err := w.check(grant(machine, map[string]interface{}{f: "other"})); err == nil {
			t.Fatalf("a grant with another %s than was asked for was accepted", f)
		}
	}
}

// A machine's grant names the signer and end the request asked for, and
// compares its label and key as written, spaces aside.
func TestAMachinesGrantHasTheSignerAndEndAskedFor(t *testing.T) {
	w := newWorld(t)
	const machine = "BMachineAID0000000000000000000000000000000"
	end := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	body := `{"controller_aid":"` + machine + `","public_key":" DKey ","label":"Desk ","grade":"enrolled","signer":"ESigner","expires_at":"` + end.Format(time.RFC3339) + `"}`
	grant := func(attrs map[string]interface{}) []byte {
		req := w.signs("POST", "/api/controllers", body, ago(time.Minute))
		a := map[string]interface{}{"asset_type": "controller", "name": "Desk", "label": "Desk", "public_key": "DKey", "grade": "enrolled",
			"signer": "ESigner", "valid_until": end.Format(time.RFC3339), "request": req}
		for k, v := range attrs {
			a[k] = v
		}
		cred, _ := w.build(schemas.ControllerGrant.Schema.SAID, machine, time.Now().UTC(), a, w.edge())
		return cred
	}
	w.body = body
	if err := w.check(grant(nil)); err != nil {
		t.Fatalf("a grant with the signer and end asked for was refused: %v", err)
	}
	if err := w.check(grant(map[string]interface{}{"signer": "EOther"})); err == nil {
		t.Fatal("a grant naming another signer than asked was accepted")
	}
	if err := w.check(grant(map[string]interface{}{"valid_until": end.Add(time.Hour).Format(time.RFC3339)})); err == nil {
		t.Fatal("a grant ending later than asked was accepted")
	}
}

// Which end a machine's grant may have for the end its request names, or
// leaves open.
func TestAGrantEndsAsItsRequestAskedOrAsABorrowedOneMay(t *testing.T) {
	const machine = "BMachineAID0000000000000000000000000000000"
	asked := ago(time.Minute).Truncate(time.Second)
	end := asked.Add(48 * time.Hour)
	longest := asked.Add(LongestBorrowed)
	quoted := func(s string) string { return `"` + s + `"` }
	for name, c := range map[string]struct {
		grade, asks string
		ends        time.Time
		ok          bool
	}{
		"borrowed, no end named":                         {"scoped", "", longest, true},
		"borrowed, no end named, a shorter one given":    {"scoped", "", end, true},
		"borrowed, no end named, by a clock ahead":       {"scoped", "", longest.Add(Skew), true},
		"borrowed, no end named, longer than may be":     {"scoped", "", longest.Add(Skew + time.Second), false},
		"borrowed, no end named, none given":             {"scoped", "", time.Time{}, false},
		"kept, no end named, none given":                 {"enrolled", "", time.Time{}, true},
		"kept, no end named, one given":                  {"enrolled", "", end, false},
		"borrowed, the end named":                        {"scoped", quoted(end.Format(time.RFC3339)), end, true},
		"borrowed, the end named with parts of a second": {"scoped", quoted(end.Add(400 * time.Millisecond).Format(time.RFC3339Nano)), end, true},
		"borrowed, a second longer than the end named":   {"scoped", quoted(end.Add(400 * time.Millisecond).Format(time.RFC3339Nano)), end.Add(time.Second), false},
		"borrowed, longer than the end named":            {"scoped", quoted(end.Format(time.RFC3339)), end.Add(time.Hour), false},
		"borrowed, shorter than the end named":           {"scoped", quoted(end.Format(time.RFC3339)), end.Add(-time.Hour), false},
		"borrowed, an end named and none given":          {"scoped", quoted(end.Format(time.RFC3339)), time.Time{}, false},
		"borrowed, an end named that cannot be read":     {"scoped", `"tomorrow"`, end, false},
		"borrowed, a number named as the end":            {"scoped", "1767000000", end, false},
		"borrowed, null named as the end":                {"scoped", "null", end, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			body := `{"controller_aid":"` + machine + `","public_key":"DKey","label":"Desk","grade":"` + c.grade + `"`
			if c.asks != "" {
				body += `,"expires_at":` + c.asks
			}
			body += "}"
			a := map[string]interface{}{"asset_type": "controller", "name": "Desk", "label": "Desk", "public_key": "DKey", "grade": c.grade,
				"request": w.signs("POST", "/api/controllers", body, asked)}
			if !c.ends.IsZero() {
				a["valid_until"] = c.ends.Format(time.RFC3339)
			}
			cred, _ := w.build(schemas.ControllerGrant.Schema.SAID, machine, time.Now().UTC(), a, w.edge())
			w.body = body
			if err := w.check(cred); (err == nil) != c.ok {
				t.Fatalf("want accepted %v, got %v", c.ok, err)
			}
		})
	}
}

// A registry with backers is not one the device signs: its state would be set
// by parties the owner is not shown.
func TestARegistryWithBackersIsNotSigned(t *testing.T) {
	vcp, err := keri.BuildRegistryInception(keri.RegistryInput{Issuer: "EIssuer000000000000000000000000000000000000", Nonce: "0AAx", Toad: 1, Backers: []string{iacrypto.NonTransferableAIDQB64(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WhatSigningRegisters(nil, vcp); err == nil || !strings.Contains(err.Error(), "backers") {
		t.Fatalf("a registry with backers: %v", err)
	}
}

// signsFor is signs in the form every Identity Agent now admits, which names
// the Identity Agent the request was for.
func (w *world) signsFor(target, method, path, body string, at time.Time) map[string]interface{} {
	signed := strings.Join([]string{"IA-CONTROLLER-REQ-V2", w.machine, target, method, path, at.Format(time.RFC3339),
		"", "", "0", iacrypto.Blake3QB64Must([]byte(body))}, "\n")
	sig, err := login.SignString(signed, w.seed)
	if err != nil {
		w.t.Fatal(err)
	}
	asked, err := Asked(body)
	if err != nil {
		w.t.Fatal(err)
	}
	w.body = body
	return map[string]interface{}{"kind": "controller", "signer": w.machine, "signed": signed, "signature": sig, "asked": asked}
}

// A request that names the issuer holds; one signed for another Identity Agent
// authorised nothing at this one, however valid its signature.
func TestARequestMustNameTheIdentityAgentThatIssued(t *testing.T) {
	w := newWorld(t)
	req := w.signsFor(org, "PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err != nil {
		t.Fatalf("a request naming the issuer was refused: %v", err)
	}
	other := w.signsFor("EAnotherIdentityAgent0123456789ABCDEFGHIJKLM", "PUT",
		"/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(other, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request signed for another Identity Agent was taken as authorising this one's credential")
	}
}

// A request in the form that names an Identity Agent but names none was for no
// Identity Agent, and authorises nothing at this one.
func TestARequestNamingNoIdentityAgentInTheSecondFormIsRefused(t *testing.T) {
	w := newWorld(t)
	req := w.signsFor("", "PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(w.aGrant(req, []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a second-form request naming no Identity Agent was taken as authorising this one's credential")
	}
}

// An owner's request in the current form names the Identity Agent it was for,
// which must be the credential's issuer.
func TestAnOwnersRequestMustNameTheIssuer(t *testing.T) {
	w := newWorld(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	grantFor := func(target string) []byte {
		signed := strings.Join([]string{"IA-REQ-V2", target, "PUT", "/api/mcp/agents/agent-1/capabilities",
			ago(time.Minute).Format(time.RFC3339), iacrypto.Blake3QB64Must([]byte(capBody))}, "\n")
		sig, _ := login.SignString(signed, priv.Seed())
		asked, _ := Asked(capBody)
		req := map[string]interface{}{"kind": "owner", "signer": org, "signed": signed, "signature": sig, "asked": asked}
		acdc, _ := w.build(schemas.AIAgentGrant.Schema.SAID, agentAID, time.Now().UTC(), map[string]interface{}{
			"asset_type": "ai_agent", "name": "Research assistant", "capabilities": []string{"system.info.read"}, "request": req, "about": "agent-1",
		}, nil)
		return acdc
	}
	if err := Check(Input{Credential: grantFor(org), OwnerKey: iacrypto.VerkeyQB64(pub), Body: capBody, HaveBody: true}); err != nil {
		t.Fatalf("an owner's request naming the issuer was refused: %v", err)
	}
	if err := Check(Input{Credential: grantFor("EAnotherIdentityAgent0123456789ABCDEFGHIJKLM"), OwnerKey: iacrypto.VerkeyQB64(pub),
		Body: capBody, HaveBody: true}); err == nil {
		t.Fatal("an owner's request signed for another Identity Agent was taken as authorising this one's credential")
	}
}

// The path an approval is made at is the one the route is mounted at.
func TestABodyApprovalIsAtThePathTheRouteMounts(t *testing.T) {
	w := newWorld(t)
	for _, path := range []string{"/api/mcp/agents/agent-1", "/x/mcp/agents/agent-1", "/api/other/agents/agent-1", "/api/mcp/apps/agent-1"} {
		err := w.checkKnowing(w.bodyOf(schemas.AIAgentBody.Schema.SAID, agentAID, path), knownAgent)
		if (path == "/api/mcp/agents/agent-1") != (err == nil) {
			t.Errorf("a body approval at %s: %v", path, err)
		}
	}
}

// An App Grant rests on a request to grant an app, at POST /api/hosted-apps: what it
// grants is what was asked for, and no AI agent request is turned into one.
func TestAnAppGrantMustBeWhatWasAskedFor(t *testing.T) {
	w := newWorld(t)
	grant := func(req map[string]interface{}, name string, capabilities []string, about string) []byte {
		attrs := map[string]interface{}{"asset_type": "app", "name": name, "capabilities": capabilities, "request": req}
		if about != "" {
			attrs["about"] = about
		}
		acdc, _ := w.build(schemas.AppGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs, w.edge())
		return acdc
	}
	prov := w.signs("POST", "/api/hosted-apps", `{"name":"Task console","capabilities":["system.info.read"]}`, ago(time.Minute))
	if err := w.check(grant(prov, "Task console", []string{"system.info.read"}, "")); err != nil {
		t.Fatalf("a provisioning request for an app that holds was refused: %v", err)
	}
	if err := w.check(grant(prov, "Another name", []string{"system.info.read"}, "")); err == nil {
		t.Fatal("a grant to an app named differently from the one asked for was accepted")
	}
	if err := w.check(grant(prov, "Task console", []string{"system.info.read", "infra.zone.list"}, "")); err == nil {
		t.Fatal("more capabilities than were asked for were accepted")
	}
	// The route is bound: the same request at any other path grants no app.
	for _, c := range [][2]string{{"POST", "/api/apps"}, {"PUT", "/api/apps/app-1/capabilities"}, {"PUT", "/api/hosted-apps/app-1/capabilities"}, {"POST", "/api/hosted-apps/x"}, {"POST", "/api/mcp/agents"}} {
		req := w.signs(c[0], c[1], `{"name":"Task console","capabilities":["system.info.read"]}`, ago(time.Minute))
		if err := w.check(grant(req, "Task console", []string{"system.info.read"}, "")); err == nil {
			t.Errorf("%s %s was accepted as the request for an app's grant", c[0], c[1])
		}
	}
	limited := w.signs("POST", "/api/hosted-apps", `{"name":"Task console","capabilities":["system.info.read"],"resource_constraints":{"system.info.read":{"host":["a"]}}}`, ago(time.Minute))
	if err := w.check(grant(limited, "Task console", []string{"system.info.read"}, "")); err == nil {
		t.Fatal("a grant without the limits that were asked for was accepted")
	}
	// An AI agent's request grants no app anything.
	agentReq := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(grant(agentReq, "Task console", []string{"system.info.read"}, "agent-1")); err == nil {
		t.Fatal("a request to grant an AI agent was accepted as the grant of an app")
	}
	// And an app's request grants no AI agent anything.
	if err := w.check(w.aGrant(prov, []string{"system.info.read"}, "")); err == nil {
		t.Fatal("a request to grant an app was accepted as the grant of an AI agent")
	}
}

// An App Grant that changes what an existing app may do rests on a request to
// PUT /api/hosted-apps/{asset}/capabilities, and is about that asset: a request
// about one app is not the grant of another, and the capabilities and limits
// asked for are the ones granted.
func TestAnAppGrantThatChangesAnAppIsBoundToThatApp(t *testing.T) {
	w := newWorld(t)
	grant := func(req map[string]interface{}, capabilities []string, about string) []byte {
		attrs := map[string]interface{}{"asset_type": "app", "name": "Task console", "capabilities": capabilities, "request": req}
		if about != "" {
			attrs["about"] = about
		}
		acdc, _ := w.build(schemas.AppGrant.Schema.SAID, agentAID, time.Now().UTC(), attrs, w.edge())
		return acdc
	}
	asked := `{"capabilities":["system.info.read","ai_agent.watch_feed"]}`
	req := w.signs("PUT", "/api/hosted-apps/app-1/capabilities", asked, ago(time.Minute))
	both := []string{"system.info.read", "ai_agent.watch_feed"}
	if err := w.check(grant(req, both, "app-1")); err != nil {
		t.Fatalf("a request to change an app's grant, for that app, was refused: %v", err)
	}
	if err := w.check(grant(req, both, "app-2")); err == nil {
		t.Fatal("a request about one app was accepted as the grant of another")
	}
	if err := w.check(grant(req, both, "")); err == nil {
		t.Fatal("a grant that names no app was accepted as the change of one")
	}
	if err := w.check(grant(req, append([]string{"infra.zone.list"}, both...), "app-1")); err == nil {
		t.Fatal("more capabilities than were asked for were accepted")
	}
	// The route is the app's own: not an AI agent's, and not another method.
	for _, c := range [][2]string{{"POST", "/api/hosted-apps/app-1/capabilities"}, {"PUT", "/api/hosted-apps/app-1/revoke"}, {"PUT", "/api/mcp/agents/app-1/capabilities"}} {
		other := w.signs(c[0], c[1], asked, ago(time.Minute))
		if err := w.check(grant(other, both, "app-1")); err == nil {
			t.Errorf("%s %s was accepted as a request to change an app's grant", c[0], c[1])
		}
	}
}

// A grant issued under the 1.1.0 version of the AI agent grant is still checked
// against what was asked for, so a conversation bundle that holds one verifies.
func TestAnOlderAIAgentGrantIsStillCheckedAgainstTheRequest(t *testing.T) {
	w := newWorld(t)
	older := func(req map[string]interface{}, capabilities []string) []byte {
		attrs := map[string]interface{}{"asset_type": "ai_agent", "name": "Research assistant", "capabilities": capabilities, "request": req, "about": "agent-1"}
		acdc, _ := w.build(schemas.AIAgentGrantV11.Schema.SAID, agentAID, time.Now().UTC(), attrs, w.edge())
		return acdc
	}
	req := w.signs("PUT", "/api/mcp/agents/agent-1/capabilities", capBody, ago(time.Minute))
	if err := w.check(older(req, []string{"system.info.read"})); err != nil {
		t.Fatalf("a 1.1.0 grant that holds was refused: %v", err)
	}
	if err := w.check(older(req, []string{"system.info.read", "infra.zone.list"})); err == nil {
		t.Fatal("a 1.1.0 grant with more than was asked for was accepted")
	}
	other := w.signs("PUT", "/api/mcp/agents/agent-2/capabilities", capBody, ago(time.Minute))
	if err := w.check(older(other, []string{"system.info.read"})); err == nil {
		t.Fatal("a 1.1.0 grant about another AI agent than the request named was accepted")
	}
}
