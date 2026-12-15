package authorisation

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"identity-agent-core/agentbody"
	"identity-agent-core/agentmessage"
	"identity-agent-core/agentpeer"
	"identity-agent-core/schemas"

	keri "github.com/grapeid/keri-go"
)

// A request an AI agent's body made.
//
// An AI agent whose grant holds agent.create creates AI agents, and sets their
// repositories, over its body's own signed channel (ADR-045, Amendment 3). The
// grant issued for the AI agent it created rests on that request: the request
// kind is "ai_agent_body", and its signer is the machine, the body, that signed
// it. What the grant's authority then names is two credentials and a string:
//
//   - the creator's AI Agent Grant, the credential its authorised_by edge
//     names, which must hold agent.create and have been in force when the
//     request was made;
//   - the creator's body credential, the one that says the signing machine's
//     key speaks as the creator, in force at the same time;
//   - the string the body signed, in the form agentbody.SignedRequest.Bytes
//     writes, which names the Identity Agent it was for, the body, the method
//     and target, the time, and the digest of the request's body.
//
// What it vouches for is the same as for any request: that the creator asked for
// this AI agent, by that name, with those capabilities and limits. It also
// vouches that the AI agent created is no more powerful than its creator: it
// holds only capabilities the creator's grant holds, and where the creator's
// grant limits the values of an argument, its own limit is within that, it may
// open conversations only where and as often as its creator may, and where the
// creator's grant lapses, its own lapses no later. What it
// does not vouch for is any count or resource limit on how many AI agents the
// creator may create, or how much they may use: the core does not enforce
// those, and the party that issues the creator's grant does (ADR-045,
// Amendment 3).

// KindAIAgentBody is the kind of a request an AI agent's body signed.
const KindAIAgentBody = "ai_agent_body"

// The routes a body signs a request to that grant something to an AI agent.
const (
	// CreateAIAgentPath is where a body asks for an AI agent to be created.
	CreateAIAgentPath = "/api/agent-host/agents"
)

// capabilityCreate is the capability that lets an AI agent create AI agents.
const capabilityCreate = "agent.create"

// The limits on messaging that fail closed, which withinCreator reads as such.
const (
	capabilityMessageSend = agentmessage.CapabilityMessageAgent
	capabilityMessageOpen = agentmessage.CapabilityMessageOpen
	capabilityMessagePeer = agentpeer.CapabilityMessagePeer
	argPerHour            = "per_hour"
	argContact            = agentpeer.ConstraintContact
)

// opensAtAll says whether a count of openings per hour lets any conversation
// open, as agentmessage reads it: a whole number from 1 to the most allowed.
func opensAtAll(n float64) bool {
	return n >= 1 && n <= agentmessage.MaxOpeningsPerHour && n == float64(int64(n))
}

// BodyRequest is what a body's signed request string says.
type BodyRequest struct {
	// IdentityAgent is the Identity Agent the request was for.
	IdentityAgent string
	// Host is the body that signed it.
	Host                  string
	Method, Target, Stamp string
	// BodyDigest is the digest of the request's body.
	BodyDigest string
}

// ReadBodyRequest reads the string a body signed for a request: the one
// reading of it, whose form agentbody.SignedRequest.Bytes writes.
func ReadBodyRequest(signed string) (BodyRequest, error) {
	lines := strings.Split(signed, "\n")
	if len(lines) != 11 || lines[0] != "IA-BODY-REQ-V3" {
		return BodyRequest{}, fmt.Errorf("the signed string is not an AI agent body's request")
	}
	return BodyRequest{IdentityAgent: lines[1], Host: lines[2], Method: lines[3], Target: lines[4], Stamp: lines[5], BodyDigest: lines[7]}, nil
}

// checkCreator checks a body's request against the creator's grant and the
// creator's body credential.
func checkCreator(in Input, cred acdc, rests RestsOn, req request, br BodyRequest, issuedAt time.Time) error {
	if cred.Schema != schemas.AIAgentGrant.Schema.SAID {
		return fmt.Errorf("a request an AI agent's body made authorises only a grant of the version that admits it")
	}
	if rests.Grant == "" && rests.GrantSchema == "" {
		return fmt.Errorf("an AI agent body's request with no edge to its creator's grant")
	}
	switch rests.GrantSchema {
	case schemas.AIAgentGrant.Schema.SAID, schemas.AIAgentGrantV11.Schema.SAID, schemas.AIAgentGrantV1.Schema.SAID:
	default:
		return fmt.Errorf("the edge names a credential that is not an AI Agent Grant")
	}
	g, err := keri.VerifyCredential(in.Grant)
	if err != nil {
		return fmt.Errorf("the creator's grant does not verify: %w", err)
	}
	if g.SAID != rests.Grant {
		return fmt.Errorf("the grant given is %s, not the %s the edge names", g.SAID, rests.Grant)
	}
	var grant acdc
	if err := json.Unmarshal(in.Grant, &grant); err != nil {
		return err
	}
	if grant.Schema != rests.GrantSchema {
		return fmt.Errorf("the grant given is not of the schema the edge names")
	}
	if grant.Issuer != cred.Issuer {
		return fmt.Errorf("the creator's grant was issued by %s, the credential by %s", grant.Issuer, cred.Issuer)
	}
	creator := stringAttr(grant.A, "i")
	if creator == "" || creator == stringAttr(cred.A, "i") {
		return fmt.Errorf("an AI agent's grant does not rest on its own request")
	}
	var caps []string
	if err := json.Unmarshal(grant.A["capabilities"], &caps); err != nil {
		return fmt.Errorf("the creator's capabilities are unreadable")
	}
	holds := false
	for _, c := range caps {
		holds = holds || c == capabilityCreate
	}
	// A creator that cannot create is refused as not asked for, once the
	// request is known to be its own (below).
	var cannotCreate error
	if !holds {
		cannotCreate = fmt.Errorf("the creator's grant does not hold %s", capabilityCreate)
	}

	b, err := keri.VerifyCredential(in.CreatorBody)
	if err != nil {
		return fmt.Errorf("the creator's body credential does not verify: %w", err)
	}
	var body acdc
	if err := json.Unmarshal(in.CreatorBody, &body); err != nil {
		return err
	}
	if body.Schema != schemas.AIAgentBody.Schema.SAID && body.Schema != schemas.AIAgentBodyV1.Schema.SAID {
		return fmt.Errorf("the body credential given is not an AI agent's body")
	}
	if body.Issuer != cred.Issuer {
		return fmt.Errorf("the creator's body was approved by %s, the credential issued by %s", body.Issuer, cred.Issuer)
	}
	if stringAttr(body.A, "i") != creator {
		return fmt.Errorf("the body credential is for %s, the grant is %s's", stringAttr(body.A, "i"), creator)
	}
	host, verkey := stringAttr(body.A, "host"), stringAttr(body.A, "verkey")
	if host != req.Signer || host != br.Host {
		return fmt.Errorf("the request was signed by %s, but the creator's body is %s", req.Signer, host)
	}
	if err := agentbody.Verify(host, verkey, req.Signature, []byte(req.Signed)); err != nil {
		return fmt.Errorf("the request is not signed by the creator's body: %w", err)
	}
	if err := checkStanding(in, cred, standing{what: "the creator's grant", said: g.SAID, attrs: grant.A, log: in.GrantLog}, br.Stamp, issuedAt); err != nil {
		return err
	}
	if err := checkStanding(in, cred, standing{what: "the creator's body credential", said: b.SAID, attrs: body.A, log: in.CreatorBodyLog}, br.Stamp, issuedAt); err != nil {
		return err
	}
	// Compared last, once the request is known to be the creator's and the
	// creator's credentials stood, so a refusal that tells what the creator's
	// grant allows is given only to the creator's own request.
	if cannotCreate != nil {
		return notAsked{cannotCreate}
	}
	if err := withinCreator(grant.A, cred.A); err != nil {
		var bad creatorUnreadable
		if errors.As(err, &bad) {
			return err
		}
		return notAsked{err}
	}
	return nil
}

// creatorUnreadable is a creator's grant this Identity Agent issued that cannot
// be read: a fault in what it holds, not in what was asked.
type creatorUnreadable struct{ error }

func (e creatorUnreadable) Unwrap() error { return e.error }

// grantUnreadable is a grant being issued that cannot be read: a fault in what
// the issuer built, not in what was asked, so it is never ErrNotAsked.
type grantUnreadable struct{ error }

func (e grantUnreadable) Unwrap() error { return e.error }

// withinCreator checks that what a created AI agent's grant gives is within
// what its creator's grant gives: every capability is one the creator holds,
// and for every argument the creator's grant limits to some values, the created
// grant limits it to some of those. A list the creator has and the created
// grant leaves off is wider, and refused. Where leaving a limit off means none
// rather than any, as for opening conversations and for messaging another
// Identity Agent's AI agents, the created grant may not state what its
// creator's leaves off (see below). A grant that lasts longer is refused too: where the creator's grant
// lapses, the created grant must lapse too, no later, or the AI agent would
// outlive its creator. A list of values that is empty is refused
// in either grant, as the schema refuses it.
func withinCreator(creator, created map[string]json.RawMessage) error {
	var held, given []string
	if err := json.Unmarshal(creator["capabilities"], &held); err != nil {
		return creatorUnreadable{fmt.Errorf("the creator's capabilities are unreadable")}
	}
	if err := json.Unmarshal(created["capabilities"], &given); err != nil {
		return fmt.Errorf("the capabilities of the AI agent created are unreadable")
	}
	holds := map[string]bool{}
	for _, c := range held {
		holds[c] = true
	}
	for _, c := range given {
		if !holds[c] {
			return fmt.Errorf("the AI agent created would hold %s, which its creator's grant does not", c)
		}
	}
	if _, ok := creator["valid_until"]; ok {
		ends, err := timeAttr(creator, "valid_until")
		if err != nil {
			return creatorUnreadable{fmt.Errorf("the creator's grant says when it lapses unreadably")}
		}
		if _, ok := created["valid_until"]; !ok {
			return fmt.Errorf("the AI agent created has no end, but its creator's grant lapses at %s", ends.Format(time.RFC3339))
		}
		own, err := timeAttr(created, "valid_until")
		if err != nil {
			return fmt.Errorf("the AI agent created says when it lapses unreadably")
		}
		if own.After(ends) {
			return fmt.Errorf("the AI agent created lapses at %s, after its creator's grant lapses at %s", own.Format(time.RFC3339), ends.Format(time.RFC3339))
		}
	}
	creatorLimits, err := readLimits(creator["resource_constraints"])
	if err != nil {
		return creatorUnreadable{fmt.Errorf("the creator's limits are unreadable: %w", err)}
	}
	createdLimits, err := readLimits(created["resource_constraints"])
	if err != nil {
		return fmt.Errorf("the limits of the AI agent created are unreadable: %w", err)
	}
	for _, c := range given {
		for arg, allowed := range creatorLimits.lists[c] {
			own, ok := createdLimits.lists[c][arg]
			if !ok {
				return fmt.Errorf("the AI agent created has no limit on %s of %s, which its creator's grant limits", arg, c)
			}
			set := map[string]bool{}
			for _, v := range allowed {
				set[v] = true
			}
			for _, v := range own {
				if !set[v] {
					return fmt.Errorf("the AI agent created may use %q for %s of %s, which its creator's grant does not allow", v, arg, c)
				}
			}
		}
	}
	// The one number a grant carries is how many conversations its AI agent
	// may open in an hour. Opening fails closed (agentmessage.CheckOpeningGrant):
	// with no count, or one that is not a whole number from 1 to the most
	// allowed, nothing opens, and an opening toward an AI agent this Identity
	// Agent holds needs agent.message.send's "to" named outright. So the AI agent
	// created may state a count only where its creator's grant states one that
	// opens and its own is no higher; it may not put a list where its creator's
	// grant puts that number; and with a count, it may not name whom it opens
	// toward where its creator's grant names nobody, which for its creator
	// means toward nobody.
	if _, ok := createdLimits.lists[capabilityMessageOpen][argPerHour]; ok {
		if _, number := creatorLimits.numbers[capabilityMessageOpen][argPerHour]; number {
			return fmt.Errorf("the AI agent created lists values for %s of %s, which its creator's grant limits by a number", argPerHour, capabilityMessageOpen)
		}
	}
	if own, ok := createdLimits.numbers[capabilityMessageOpen][argPerHour]; ok {
		ceiling, stated := creatorLimits.numbers[capabilityMessageOpen][argPerHour]
		if !stated || !opensAtAll(ceiling) {
			return fmt.Errorf("the AI agent created may open conversations, which its creator's grant does not let its creator do")
		}
		if own > ceiling {
			return fmt.Errorf("the AI agent created may open %v conversations an hour, above its creator's %v", own, ceiling)
		}
		if _, named := createdLimits.lists[capabilityMessageSend]["to"]; named {
			if _, creatorNamed := creatorLimits.lists[capabilityMessageSend]["to"]; !creatorNamed {
				return fmt.Errorf("the AI agent created may open conversations toward the AI agents it names, and its creator's grant names none it may open toward")
			}
		}
	}
	// Messaging another Identity Agent's AI agents fails closed too
	// (agentpeer.CheckPeerGrant): a grant that names no contact reaches none. So
	// the AI agent created may not name contacts where its creator's grant
	// names none.
	if _, named := createdLimits.lists[capabilityMessagePeer][argContact]; named {
		if _, creatorNamed := creatorLimits.lists[capabilityMessagePeer][argContact]; !creatorNamed {
			return fmt.Errorf("the AI agent created may message contacts at another Identity Agent, and its creator's grant names none it may")
		}
	}
	return nil
}

// grantLimits is a grant's limits read: per entry, per argument, either a list
// of the values it may use or, for the count of openings, a number.
type grantLimits struct {
	lists   map[string]map[string][]string
	numbers map[string]map[string]float64
}

// readLimits reads a grant's limits, which hold per entry, per argument, a
// non-empty list of text, or, for per_hour of agent.message.open alone, a
// number (ADR-047; the grant schema does not yet describe that number): {"code.repository.read": {"repository":
// ["acme/docs"]}, "agent.message.open": {"per_hour": 6}}. A list that is empty
// or null, or anything else, is refused. It reads every entry, because the
// created grant must be within its creator's in every one; a request for
// repositories reads only the GitHub entries (repositoryLimits).
func readLimits(raw json.RawMessage) (grantLimits, error) {
	out := grantLimits{lists: map[string]map[string][]string{}, numbers: map[string]map[string]float64{}}
	if len(raw) == 0 {
		return out, nil
	}
	var all map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return out, fmt.Errorf("each limit is per argument")
	}
	for c, args := range all {
		for arg, v := range args {
			var values []string
			if err := json.Unmarshal(v, &values); err == nil {
				if len(values) == 0 { // an empty list, or null
					return out, fmt.Errorf("%s of %s lists no values: a limit names at least one", arg, c)
				}
				if out.lists[c] == nil {
					out.lists[c] = map[string][]string{}
				}
				out.lists[c][arg] = values
				continue
			}
			var n float64
			if err := json.Unmarshal(v, &n); err == nil && c == capabilityMessageOpen && arg == argPerHour {
				if out.numbers[c] == nil {
					out.numbers[c] = map[string]float64{}
				}
				out.numbers[c][arg] = n
				continue
			}
			return out, fmt.Errorf("%s of %s is not a list of values, nor the count of conversations %s of %s", arg, c, argPerHour, capabilityMessageOpen)
		}
	}
	return out, nil
}
