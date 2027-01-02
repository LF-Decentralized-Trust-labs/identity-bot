package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/endpointrecord"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"

	keri "github.com/grapeid/keri-go"
)

// Recognising a request from a machine this identity authorised.
//
// The shape is the owner-signature path with one substitution: the key a
// signature is checked against comes from the grant rather than from the owner
// authority. Everything that makes that path safe is kept — the request is
// signed over its own method, path and body, the timestamp bounds the window,
// and a signature is spent once so a captured one cannot be replayed.
//
// WHAT IT NEVER DOES IS SIGN AS THE IDENTITY. A controller signs as ITSELF, with
// the key that never left it, and asks the agent to act. The agent performs its
// own key operations, always. That is why revoking a grant is enough to stop a
// machine: it never held anything of the identity's to keep.

const (
	headerControllerAID       = "X-IA-Controller-AID"
	headerControllerSig       = "X-IA-Controller-Sig"
	headerControllerTimestamp = "X-IA-Controller-Timestamp"
	// headerControllerFor names the Identity Agent the request is meant for, by
	// its identifier. It is inside the signature, and an Identity Agent refuses
	// a request that names anybody but itself — see theIdentityAgentItNames.
	headerControllerFor = "X-IA-Controller-For"
	// headerControllerOrigin names the origin (scheme://host:port) the machine
	// meant to reach. It is inside the signature, and an Identity Agent refuses
	// a request that names an origin that is not one of its own — see
	// theOriginItNames.
	headerControllerOrigin = "X-IA-Controller-Origin"

	// How well the person was authenticated, and who says so.
	//
	// The controller CARRIES these; it does not get to make them up. The level is
	// established on the device holding this identity's root key, which signs the
	// statement, and headerAuthLevelVouchedBy is that signature. Without it the
	// level counts as nothing measured — see theAuthenticationSomebodyVouchedFor
	// for why a machine may not score itself.
	//
	// The first three are bound into the request signature, so nothing in the
	// middle can alter them in flight. The vouching signature is not: stripping
	// it downgrades the level to nothing measured, which then disagrees with the
	// level inside the signed string, and the request is refused as a mismatch.
	// The outcome is the same and the mechanism is not, which is worth saying
	// rather than leaving a reader to assume all four are covered the same way.
	//
	// Either way this is defence in depth, not the thing that makes
	// them trustworthy.
	headerControllerAuthLevel = "X-IA-Controller-Auth-Level"
	headerControllerAuthAt    = "X-IA-Controller-Auth-At"
	headerControllerAuthScore = "X-IA-Controller-Auth-Score"
	headerAuthLevelVouchedBy  = "X-IA-Auth-Level-Vouched-By"
)

// canonicalAuthLevelStatement is what the device holding the root key signs when
// it says how well somebody was authenticated.
//
// Bound to ONE controller, so a statement made for the laptop cannot be relayed
// by a different machine. Bound to ONE Identity Agent, so a statement made for
// the laptop's work on one identity cannot be relayed to another Identity Agent
// whose root device is the same. Bound to the moment, so freshness means something. Its
// own first line so it can never be confused with a request signature.
//
// It is not bound to a single request, and that is a real choice: the person
// authenticates on their phone and then works at the laptop, so the statement
// covers a short window rather than one action. What that costs is that a
// controller compromised DURING the window can spend it on something other than
// what the person had in mind — which is the argument for binding the highest
// actions to a specific one, and is left open deliberately.
func canonicalAuthLevelStatement(
	agentAID, controllerAID string, level authprovider.Level, at time.Time, score int,
) string {
	return authprovider.CanonicalAuthLevelStatement(agentAID, controllerAID, level, at, score)
}

// controllerContextKey carries which machine acted, for anything downstream that
// needs to record it.
//
// An action taken from an authorised laptop and one taken by the owner at their
// own device are not the same event, and an audit trail that cannot tell them
// apart cannot answer the question somebody asks after a machine is stolen:
// what did it do. Its own type so nothing else can collide with it.
type controllerContextKey struct{}

// TheControllerThatAsked names the machine that signed this request, if one did.
//
// Empty for the owner acting directly, which is the honest answer rather than a
// default — nothing acted for them.
func TheControllerThatAsked(r *http.Request) (ControllerGrant, bool) {
	g, ok := r.Context().Value(controllerContextKey{}).(ControllerGrant)
	return g, ok
}

// controllerActsForTheOwner serves this request if an authorised machine signed
// it and the action is within what the person at that machine has proved.
//
// Reports whether it answered — either by serving or by refusing. False means
// no machine signed this, and the caller should carry on trying whatever else
// might stand in for the owner.
//
// A machine the owner authorised acts for them on everything except the
// owner-only list, and every action it may do passes the one check shared with
// AI agents' capability calls: the person's identity score against the action's
// minimum, then whether they may do it (what_a_controller_may_reach.go).
func (s *CoreServer) controllerActsForTheOwner(
	w http.ResponseWriter, r *http.Request, pattern string, next http.Handler,
) bool {
	grant, _, err := s.theControllerBehindIf(r, func(grant ControllerGrant, vouched authprovider.Result) error {
		// Asked once the signature has verified and the grant is shown to
		// stand, and before a declared body is read: whether this machine may
		// use this route depends on the route and the headers, never on the
		// body, so a route it may not use costs no read of a body it declared.
		if why, closed := s.isForThePersonHere(r.Method, pattern); closed {
			return aControllerRefusedHere{
				code:    reasonOwnerOnly,
				message: "this machine may act for you, but " + why,
			}
		}
		authenticated := howSureWeAreItIsThem(vouched, time.Now().UTC())
		if ok, why := mayThisControllerDoThis(
			r.Method, pattern, grant.ControllerAID, authenticated); !ok {
			code := whyAControllerWasRefused(r.Method, pattern, authenticated)
			// A statement was sent, and whose key it is checked against could
			// not be read: the person may have proved enough.
			if code == reasonScoreTooLow && !vouched.Measured && r.Header.Get(headerAuthLevelVouchedBy) != "" {
				if _, kerr := s.theKeyEntitledToVouch(); errors.As(kerr, new(aGrantNotRead)) {
					return kerr
				}
			}
			return aControllerRefusedHere{
				code:    code,
				message: "this machine may act for you, but " + why,
			}
		}
		return nil
	})
	if err != nil {
		var refused aControllerRefusedHere
		if errors.As(err, &refused) {
			denyAuthorizationBecause(w, refused.code, refused.message)
			return true
		}
		// A body is not a signature: say so, as the owner path does.
		if refuseTheBody(w, err) {
			return true
		}
		// Nor is a check that could not be made a refusal of this machine.
		if refuseWhatCouldNotBeRead(w, err) {
			return true
		}
		// A request carrying no controller headers at all is simply not from a
		// controller, and the caller carries on trying whatever else might stand
		// in for the owner. Anything else IS a controller and was refused for a
		// reason the person needs, so say it here rather than letting them fall
		// through to "sign the request with the owner key" — advice a controller
		// cannot act on, since by design it has no owner key.
		//
		// It also mattered for faults: an unreadable grants file gave every
		// authorised machine the same misleading line, with nothing reporting
		// that anything was wrong.
		if errors.Is(err, errNotFromAController) {
			return false
		}
		denyAuthorization(w, err.Error())
		return true
	}
	s.noteThatItWasSeen(r, grant)
	// Carried forward so what this machine did is attributable to it rather than
	// to the owner.
	next.ServeHTTP(w, r.WithContext(
		context.WithValue(r.Context(), controllerContextKey{}, grant)))
	return true
}

// aControllerRefusedHere is the refusal for a machine that proved it is that
// machine and whose grant stands, but which may not do this action. It is
// raised only after the signature verified, so saying the machine may act for
// the owner is always true here.
type aControllerRefusedHere struct{ code, message string }

func (e aControllerRefusedHere) Error() string { return e.message }

// errNotFromAController means no machine claimed this request, which is the
// ordinary case for every other caller and not a fault.
//
// Distinct from the other refusals because it is the only one where the right
// thing to do is carry on and try something else. The rest describe a machine
// that IS a controller and could not be admitted, and each of those needs
// different action from the person.
var errNotFromAController = errors.New("this request is not from a controller")

// theControllerBehind identifies the machine that signed this request, if a
// machine did and its grant still stands.
//
// The error says which of those failed, because "not a controller" and "your
// authorisation ran out" need different things from the person.
func (s *CoreServer) theControllerBehind(r *http.Request) (ControllerGrant, authprovider.Result, error) {
	return s.theControllerBehindIf(r, nil)
}

// theControllerBehindIf is theControllerBehind with a check run once the
// signature has verified and the grant is shown to stand, and before a body
// the request declared (X-IA-Body-Digest) is read. An error from it refuses the
// request as it stands. Nil checks nothing.
//
// UNTIL THE SIGNATURE VERIFIES, A MACHINE ON THE LIST IS ANSWERED EXACTLY AS
// ONE THAT IS NOT. Every refusal before that point is either one that depends
// only on the request itself (its headers, the size of its body), given the
// same way whoever it names, or the one refusal an unproven caller always gets
// (theRefusalForAnUnprovenMachine). Nothing that depends on the grant, on the
// route the machine may use, or on where the request was signed for is said
// until the caller has shown it holds the machine's key.
func (s *CoreServer) theControllerBehindIf(
	r *http.Request, beforeTheBody func(ControllerGrant, authprovider.Result) error,
) (ControllerGrant, authprovider.Result, error) {
	var none ControllerGrant
	unmeasured := authprovider.Unmeasured("this machine reported no authentication")

	aid := strings.TrimSpace(r.Header.Get(headerControllerAID))
	sig := strings.TrimSpace(r.Header.Get(headerControllerSig))
	stamp := strings.TrimSpace(r.Header.Get(headerControllerTimestamp))
	if aid == "" || sig == "" {
		return none, unmeasured, errNotFromAController
	}
	if stamp == "" {
		return none, unmeasured, fmt.Errorf(
			"a signed request must carry %s", headerControllerTimestamp)
	}
	signedAt, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return none, unmeasured, fmt.Errorf("%s must be RFC3339", headerControllerTimestamp)
	}
	now := time.Now().UTC()
	if diff := now.Sub(signedAt); diff > signedRequestWindow || diff < -signedRequestWindow {
		return none, unmeasured, fmt.Errorf(
			"this request was signed outside the %s window", signedRequestWindow)
	}

	// Who owned this identity is read before any of the body is. Where the
	// digest is not declared the body is read before the signature is checked,
	// so it is read here, whether or not the machine is on the list.
	waits, declares := hasABody(r), len(r.Header.Values(headerBodyDigest)) > 0
	var letIn aMachineLetIn
	if waits && !declares {
		letIn.owners, letIn.ownersNotRead = s.whoOwnsThisIdentity()
	}

	// The grant decides whether this machine is anybody, and is looked up
	// first only because its key is what the signature is checked against.
	//
	// Admitting still requires the signature to verify against the key the GRANT
	// records, below — reaching this point proves nothing. What the refusal is
	// allowed to SAY depends on proof too: an unproven caller gets the same
	// answer whether or not the machine it names is on the list, and only a
	// caller that demonstrates it holds this machine's key learns which of the
	// reasons applies.
	grant, live, err := s.controllers().Live(aid, now)
	if err != nil {
		return none, unmeasured, aGrantNotRead{fmt.Errorf(
			"which machines may act for this identity could not be read, so none were admitted: %w", err), err}
	}
	if !live {
		// The refusal is the same either way; only what it SAYS depends on
		// whether the caller can prove it is the machine it claims to be. See
		// why_a_machine_was_not_admitted.go — nothing there can admit anybody.
		return none, unmeasured, s.whyThisMachineWasNotAdmitted(r, aid, sig, stamp, now)
	}

	letIn.grant = grant

	// Built the same way, and refused for the same reasons, as for a machine
	// not on the list (thisRequestWasSignedBy). A request signed for another
	// Identity Agent or address still yields the string it signed, and is told
	// so only once that signature verifies, below.
	signed, asserted, err := s.theStringThisMachineSigned(r, aid, stamp, now)
	var elsewhere signedForSomewhereElse
	if err != nil && !errors.As(err, &elsewhere) {
		return none, unmeasured, err
	}

	// The key is NOT decoded here any more. A machine's key is P-256 where an
	// identity's is Ed25519, and the published form says which -- so the form is
	// carried to the verifier, which asks once, rather than being flattened to
	// raw bytes that no longer say what they are.
	//
	// A signature that does not verify, or cannot be checked, gets the refusal
	// a machine that is not on the list gets. That is also what a tampered
	// authentication level lands on, since the level is inside the signed
	// string.
	if grant.PublicKey == "" {
		return none, unmeasured, theRefusalForAnUnprovenMachine()
	}
	ok, verr := iacrypto.VerifyMachineSignature(grant.PublicKey, sig, []byte(signed))
	if verr != nil || !ok {
		return none, unmeasured, theRefusalForAnUnprovenMachine()
	}
	if elsewhere.err != nil {
		return none, unmeasured, elsewhere
	}

	// Verified, so spent NOW -- before any of the body is read, for the reasons
	// given where the owner path does the same: a mismatched body burns the
	// signature, so a captured request cannot be resent to make the agent read
	// again, and parallel resends cannot all be read before the first spends it.
	// Checked after the signature verifies so a bad signature cannot burn a good
	// one by presenting it first.
	if rememberSignature(sig, now) {
		return none, unmeasured, fmt.Errorf("this signed request has already been used")
	}

	if waits && declares {
		letIn.owners, letIn.ownersNotRead = s.whoOwnsThisIdentity()
	}

	// Proved to be this machine, so now held to the key log as the identity's
	// witnesses hold it. After the signature so that only the machine itself
	// learns why, and so nobody unproven makes this Identity Agent ask its
	// witnesses anything. Bringing the log level can remove this very machine,
	// so its grant is read again and is the one carried forward.
	if err := s.theLogKeptHereIsLevel(); err != nil {
		return none, unmeasured, s.refusedWhileNotLevel(aid, err)
	}
	grant, live, err = s.controllers().Live(aid, now)
	if err != nil {
		return none, unmeasured, aGrantNotRead{fmt.Errorf(
			"which machines may act for this identity could not be read, so none were admitted: %w", err), err}
	}
	if !live {
		return none, unmeasured, s.whyThisMachineWasNotAdmitted(r, aid, sig, stamp, now)
	}

	// A row in the file is not enough on its own: what the identity signed
	// for this machine has to stand too. Refused here, before any route runs,
	// so that no route has to remember to ask, and only after the signature
	// verifies, so that nobody but the machine can make this Identity Agent
	// read its credentials, and the reason is told only to the machine. Only
	// what positively shows the grant no longer stands refuses; see
	// theGrantDoesNotStand.
	if why := s.theGrantDoesNotStand(grant); why != nil {
		return none, unmeasured, noLongerAuthorised(why)
	}

	// Signed by the machine, and its grant stands: only now is it told whether
	// it may use this route, and that refusal still comes before a declared
	// body is read.
	if beforeTheBody != nil {
		if err := beforeTheBody(grant, asserted); err != nil {
			return none, unmeasured, err
		}
	}

	// Signed by the machine, so a declared body is read now and must be the one
	// signed.
	if err := theBodyAMachineSigned(r); err != nil {
		return none, unmeasured, err
	}
	if waits {
		if err := s.theMachineStillStands(letIn); err != nil {
			return none, unmeasured, endedMeanwhile(err)
		}
		// How sure we are of the person ends too.
		if beforeTheBody != nil {
			if err := beforeTheBody(grant, asserted); err != nil {
				return none, unmeasured, err
			}
		}
	}
	return grant, asserted, nil
}

// theStringThisMachineSigned builds (reading the body, and putting it back, only for a request without X-IA-Body-Digest)
// the exact string a controller's signature covers.
//
// ONE PLACE KNOWS WHAT A CONTROLLER SIGNS. Two paths need it — admitting a
// machine, and deciding how much a refusal is allowed to say — and the only
// thing that legitimately differs between them is which key they check against.
// Everything up to that point is the same steps in the same order, and written
// twice it drifts: a field added to the canonical string, or a change to the
// size limit, applied to one copy leaves the refusal path verifying a different
// string from the admitting one. The symptom would be a machine that is admitted
// normally and given the wrong explanation when it is not — a wrong error
// message, which is close to the last thing anybody investigates.
//
// A body over the limit is REFUSED, never truncated. Truncating would hand the
// handler a shortened body and check the signature against that same shortened
// copy, so the two would agree and the request would succeed while silently
// doing something other than what was sent — a transfer, a policy, a list, cut
// off at the limit with nothing reporting it.
//
// PUT IT BACK ON EVERY PATH, INCLUDING THE REFUSALS. A refusal is not the end of
// the request: the caller turns it into "no controller signed this", and the
// middleware carries on to whatever else might stand in for the owner. If the
// body were left consumed, that next handler would serve a silently truncated
// request — the same failure this reads carefully to avoid, moved one layer out.
// Measured before the fix: 12,582,976 bytes sent, 63 still readable afterwards.
func (s *CoreServer) theStringThisMachineSigned(
	r *http.Request, aid, stamp string, now time.Time,
) (string, authprovider.Result, error) {
	// With X-IA-Body-Digest the string is built from the digest the machine
	// declared and no body is read here at all; theBodyAMachineSigned reads and
	// matches it once the signature has verified. Without it (an older client)
	// the body is read, at maxSignedBodyBytes only, and digested. The header
	// becomes required in a later version.
	digest, declared, err := theDigestTheRequestDeclares(r)
	if err != nil {
		return "", authprovider.Result{}, err
	}
	if !declared {
		body, err := readSignedBody(r)
		if err != nil {
			return "", authprovider.Result{}, err
		}
		digest = iacrypto.Blake3QB64Must(body)
	}
	// Named elsewhere is not a reason to stop building: the string is built
	// from what the request names, so the caller can check the signature over
	// it before saying where it was signed for.
	var elsewhere error
	target, err := s.theIdentityAgentItNames(r)
	if err != nil {
		if !errors.As(err, new(signedForSomewhereElse)) {
			return "", authprovider.Result{}, err
		}
		elsewhere = err
	}
	origin, err := s.theOriginItNames(r)
	if err != nil {
		if !errors.As(err, new(signedForSomewhereElse)) {
			return "", authprovider.Result{}, err
		}
		if elsewhere == nil {
			elsewhere = err
		}
	}

	asserted := s.theAuthenticationSomebodyVouchedFor(r, aid, now)
	// The signature covers the level as the machine sent it; what is acted on
	// carries the level derived from the score.
	signedAs := asserted
	if asserted.Measured {
		signedAs.Level = authprovider.Level(strings.TrimSpace(r.Header.Get(headerControllerAuthLevel)))
	}
	return canonicalControllerRequestOver(
		aid, target, origin, r.Method, r.URL.Path, stamp, signedAs, digest), asserted, elsewhere
}

// signedForSomewhereElse is a request signed for another Identity Agent, or for
// an address that is not one of this Identity Agent's own.
//
// Its own type because it is the one refusal in building the signed string that
// says something about this Identity Agent (its identifier, its addresses,
// whether it insists on an origin) rather than about the request: it is told
// only to a machine on the list whose signature over the string it named
// verifies against the key its grant records, and every other caller gets the
// refusal for an unproven machine. A machine not on the list is never told,
// because anybody can mint an identifier and sign for it.
type signedForSomewhereElse struct{ err error }

func (e signedForSomewhereElse) Error() string { return e.err.Error() }
func (e signedForSomewhereElse) Unwrap() error { return e.err }

// theBodyAMachineSigned reads the body of a request whose signature has
// verified and which declared its digest (X-IA-Body-Digest), bounded by the
// route and refused unless it is the body that was signed. Nothing to do for a
// request without the header: its body was read, at the default bound, to build
// the string that verified.
func theBodyAMachineSigned(r *http.Request) error {
	digest, declared, err := theDigestTheRequestDeclares(r)
	if err != nil || !declared {
		return err
	}
	return readTheBodyAgainst(r, digest)
}

// theIdentityAgentItNames is the Identity Agent a controller's request is meant
// for, refused unless it is this one.
//
// A REQUEST IS SIGNED FOR ONE IDENTITY AGENT. Without that, a request captured
// on its way to one Identity Agent could be presented, within the window, to a
// second that also holds a grant for the same machine: each keeps its own
// memory of spent signatures, so neither would know it had been used. Naming
// the target inside the signature makes the copy worthless anywhere else.
//
// One request is allowed to name nobody: a machine asking which identity it
// acts for, which is how it learns the identifier it will name from then on.
// That request changes nothing and answers the machine only with what its own
// grant there says, so a copy presented elsewhere tells the presenter what that
// other Identity Agent would tell the machine itself.
//
// An Identity Agent that has no identifier yet is named by nobody, so it
// accepts only a request that names nobody — and refuses those the moment it
// has one, which is what makes them worthless at a named Identity Agent.
func (s *CoreServer) theIdentityAgentItNames(r *http.Request) (string, error) {
	named := strings.TrimSpace(r.Header.Get(headerControllerFor))
	me, err := s.whoThisIdentityAgentIs()
	if err != nil {
		return "", err
	}
	switch {
	case named == me:
		return named, nil
	case named == "" && r.Method == http.MethodGet && r.URL.Path == controllerLearnsWhoItActsFor:
		return "", nil
	case named == "":
		return "", signedForSomewhereElse{fmt.Errorf(
			"a signed request must name the Identity Agent it is for in %s", headerControllerFor)}
	default:
		return named, signedForSomewhereElse{fmt.Errorf("this request was signed for a different Identity Agent")}
	}
}

// requireControllerOrigin reports whether X-IA-Controller-Origin is mandatory,
// set by REQUIRE_CONTROLLER_ORIGIN=1 (or true). It is OFF by default, which is
// the grace: a client built before the origin was signed sends no such header
// and is read in the V2 form, so it keeps working. A client that does send the
// header can never be read as V2, because the two forms are different strings.
//
// WHEN IT FLIPS. The default turns to on in step (d) of the rollout in ADR-062,
// the release after the apps start sending the origin, and the no-header path
// is removed with it; until then an operator can switch it on as soon as every
// app that reaches the agent sends the origin. Read at each request, so a test
// or an operator's restart is all it takes.
func requireControllerOrigin() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("REQUIRE_CONTROLLER_ORIGIN")))
	return v == "1" || v == "true"
}

// theOriginItNames is the origin a controller's request is meant for, refused
// unless it is one of this Identity Agent's own.
//
// A REQUEST IS SIGNED FOR ONE ADDRESS. Naming the Identity Agent in the
// signature already makes a copy worthless at a different Identity Agent, but
// not at a different address of the same one — and a plain reverse proxy is
// exactly that: a host the client was led to, which relays what it is sent and
// what comes back. A request signed for the proxy's origin is refused here,
// because the proxy's origin is not one of ours.
//
// The origin is the client's own statement of where it meant to go, so it is
// checked against what this agent knows about itself (its relay, tunnel, public
// URL, direct address and loopback), never against the Host header, which the
// forwarder chooses.
//
// No header is the older form, accepted for one version (requireControllerOrigin).
// A header that is present but not one origin in its one spelling is an error,
// never "absent": treating it as no header would let the sender pick the older
// form.
func (s *CoreServer) theOriginItNames(r *http.Request) (string, error) {
	values := r.Header.Values(headerControllerOrigin)
	if len(values) == 0 {
		if requireControllerOrigin() {
			return "", signedForSomewhereElse{fmt.Errorf(
				"a signed request must name the origin it is for in %s", headerControllerOrigin)}
		}
		return "", nil
	}
	if len(values) > 1 {
		return "", fmt.Errorf("%s must be sent once", headerControllerOrigin)
	}
	origin := values[0]
	if origin == "" {
		return "", fmt.Errorf("%s is empty", headerControllerOrigin)
	}
	if err := endpointrecord.CheckOrigin(origin); err != nil {
		return "", fmt.Errorf("%s: %w", headerControllerOrigin, err)
	}
	if !s.isOneOfThisAgentsOrigins(origin) {
		return origin, signedForSomewhereElse{fmt.Errorf(
			"this request was signed for %s, which is not an address of this Identity Agent", origin)}
	}
	return origin, nil
}

// isOneOfThisAgentsOrigins reports whether origin is an address this agent
// knows it is reached at.
func (s *CoreServer) isOneOfThisAgentsOrigins(origin string) bool {
	if s.EndpointService == nil {
		return false
	}
	for _, address := range s.EndpointService.OwnURLs() {
		if own, err := endpointrecord.OriginOf(address); err == nil && own == origin {
			return true
		}
	}
	return false
}

// controllerLearnsWhoItActsFor is the one route a controller may sign for
// without naming the Identity Agent, because it is how the controller learns
// the name.
const controllerLearnsWhoItActsFor = "/api/controller/agent"

// theAuthenticationSomebodyVouchedFor reads how well the person was
// authenticated, and accepts it only from somebody entitled to say.
//
// A MACHINE MAY NOT SCORE ITSELF. An authentication level is only worth what the
// software producing it can be held to: if the controller measures the person
// and reports the answer, then whoever runs modified software on that machine
// reports whatever they like, and every threshold in this package becomes a
// number the attacker chooses. Nobody is auditing what build is running there.
//
// So the level has to be established where the build can be attested. By default
// that is the device holding this identity's root key — in most cases a phone —
// and this agent already knows the key that device signs with. The controller
// RELAYS the statement; it does not make it. A machine that could attest its own
// build could make it too, but that is a decision about which devices qualify,
// and it is not this function's to take.
//
// Absence is Unmeasured rather than a low level, matching the provider seam: an
// agent that measured nothing must not be treated as one that measured and found
// little, or removing the provider would be a way past a gate.
func (s *CoreServer) theAuthenticationSomebodyVouchedFor(
	r *http.Request, controllerAID string, now time.Time,
) authprovider.Result {

	level := authprovider.Level(strings.TrimSpace(r.Header.Get(headerControllerAuthLevel)))
	at := strings.TrimSpace(r.Header.Get(headerControllerAuthAt))
	vouched := strings.TrimSpace(r.Header.Get(headerAuthLevelVouchedBy))
	if level == "" || at == "" {
		return authprovider.Unmeasured("nobody has said how well this person was authenticated")
	}
	when, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return authprovider.Unmeasured("when the person was checked was reported unreadably")
	}
	if !level.Known() {
		// A level this build does not define is not a level. Treated as nothing
		// measured, so a newer device inventing a name cannot clear a gate on an
		// older agent.
		return authprovider.Unmeasured(
			"an authentication level this agent does not recognise was reported")
	}
	score, _ := strconv.Atoi(strings.TrimSpace(r.Header.Get(headerControllerAuthScore)))

	// The statement has to be signed by the device that made it. Unsigned, this
	// is the controller scoring itself, which is worth nothing.
	if vouched == "" {
		return authprovider.Unmeasured(
			"this machine reported an authentication level with nothing vouching for it, " +
				"and a machine may not score itself")
	}
	// WHOSE KEY THIS IS CHECKED AGAINST MATTERS AS MUCH AS THE CHECK.
	//
	// Not ownerAuthority(), which is right for deciding whether a request came
	// from the owner and wrong here. Two of its answers are derived from state a
	// request can write — the agent's own identity record, and the contact the
	// owner's key is resolved from — so a caller who could reach either could
	// install the key that vouches for it and then vouch for itself at the
	// strongest level. That is not hypothetical: it was reachable on this branch
	// at no authentication level at all, because a controller is permitted by
	// default and neither route was named.
	//
	// Those routes are closed to controllers now. This is the second lock, and
	// it is the one that does not depend on having thought of every route.
	key, kerr := s.theKeyEntitledToVouch()
	if kerr != nil {
		return authprovider.Unmeasured(
			"this agent knows of no device entitled to say how well somebody was authenticated")
	}
	pub, err := login.DecodeVerkey(key)
	if err != nil {
		return authprovider.Unmeasured("the key of the device that vouches is unusable")
	}
	// A statement names the Identity Agent it is for: its identifier, or
	// nothing while it has none yet (a machine sealed before it had an
	// identity), so a statement for an identified agent never fits one.
	agentAID := s.thisIdentityAgentsIdentifier()
	ok, err := login.VerifyString(
		canonicalAuthLevelStatement(agentAID, controllerAID, level, when, score), vouched, pub)
	if err != nil || !ok {
		return authprovider.Unmeasured(
			"the authentication level was not vouched for by the device that holds this identity's key")
	}

	// The level shown is derived from the score, so the two cannot disagree;
	// the level named in the statement only had to be one this build defines.
	return authprovider.Result{
		Level:    authprovider.LevelForScore(score),
		Score:    score,
		Measured: true,
		At:       when.UTC(),
		Provider: "root-identity-device",
	}
}

// canonicalControllerRequest is the string a controller signs.
//
// Distinct from the owner's canonical string by its first line, so a signature
// made for one can never be presented as the other — the owner path and this one
// admit different keys to different authority, and a string both would accept is
// a way to cross between them.
//
// The asserted authentication is part of it. Left out, a level would be an
// unauthenticated header on an authenticated request, and anything in the middle
// could raise it.
//
// So is the Identity Agent it is meant for, so a copy is refused by every
// other one (theIdentityAgentItNames). Empty only on the request a machine
// makes to learn that identifier.
//
// So is the machine's own identifier. The signature is already checked against
// the key recorded for that identifier, so this is not what stops an imposter —
// it stops one machine's signature from being presented under another's name,
// and it keeps two machines from ever producing identical signed bytes for the
// same request, which the replay guard would otherwise treat as a reused one.
func canonicalControllerRequest(
	controllerAID, target, method, path, timestamp string,
	authenticated authprovider.Result,
	body []byte,
) string {
	return canonicalControllerRequestAt(controllerAID, target, "", method, path, timestamp, authenticated, body)
}

// canonicalControllerRequestOver is canonicalControllerRequest from the body's
// digest, so a request can be checked before its body is read. The one place the
// string is built.
func canonicalControllerRequestOver(
	controllerAID, target, origin, method, path, timestamp string,
	authenticated authprovider.Result,
	bodyDigest string,
) string {
	measuredAt := ""
	if authenticated.Measured && !authenticated.At.IsZero() {
		measuredAt = authenticated.At.UTC().Format(time.RFC3339)
	}
	level := ""
	if authenticated.Measured {
		level = string(authenticated.Level)
	}
	// The origin is a line of its own, and a request that names one is a
	// different form (V3), so the two can never be mistaken for each other:
	// stripping the origin from a signed request leaves a string it was not
	// signed over, and the signature fails. One list, with the origin put in,
	// so the forms cannot drift apart.
	form, named := "IA-CONTROLLER-REQ-V2", []string{controllerAID, target}
	if origin != "" {
		form, named = "IA-CONTROLLER-REQ-V3", append(named, origin)
	}
	lines := append([]string{form}, named...)
	lines = append(lines,
		strings.ToUpper(method),
		path,
		timestamp,
		level,
		measuredAt,
		strconv.Itoa(authenticated.Score),
		bodyDigest,
	)
	return strings.Join(lines, "\n")
}

// canonicalControllerRequestAt is canonicalControllerRequest for a request that
// names the origin it is meant for. An empty origin is the older form.
func canonicalControllerRequestAt(
	controllerAID, target, origin, method, path, timestamp string,
	authenticated authprovider.Result,
	body []byte,
) string {
	return canonicalControllerRequestOver(
		controllerAID, target, origin, method, path, timestamp, authenticated, iacrypto.Blake3QB64Must(body))
}

// theKeyEntitledToVouch is whose statement about an authentication level this
// agent will believe.
//
// Deliberately narrower than ownerAuthority, which also answers from an
// unverified contact row — a row written by handlers that fetch a record from an
// address the caller names. Believing that here would let anything able to reach
// one of those routes install the key that vouches for it and then vouch for
// itself at the strongest level. That was reachable, and it was reachable again
// through a second route after the first was closed, which is why this does not
// depend on the list of routes being complete.
//
// Two sources, both of which a request cannot write:
//
//   - the record sealed at provisioning or at pairing, written before this agent
//     was reachable and now written only once;
//   - the owner's current key as this agent verified it against a key event log,
//     which is evidence rather than an assertion.
//
// Neither present means nobody may speak for this identity: no statement is
// believed, and every controller is judged on the placeholder score alone. That
// is a real configuration rather than a test shape — an identity founded
// through inception names an owner but seals no key for them, because inception
// is given the owner's identifier and not their key — so on that agent no
// controller can be vouched above the placeholder until the owner's log has
// been verified. That is the right answer while nothing trustworthy says
// otherwise; the way to change it is to verify the owner's log, not to lower
// this.
func (s *CoreServer) theKeyEntitledToVouch() (string, error) {
	// THE LOG DECIDES WHO, AND THE SEALED RECORD ONLY SUPPLIES A KEY FOR THAT
	// SOMEBODY. Exactly as ownerAuthority does it, and for the same reason.
	//
	// This used to return the sealed key without asking who the log named. That
	// split the two questions apart: a sealed record naming an identity the
	// inception never anchored was REFUSED for "who is the owner" and ACCEPTED
	// for "whose statement about an authentication level do I believe". Since
	// the founding-signer redeem route is public and writes that record, anyone
	// holding an unredeemed invite could install the key that vouches for a
	// controller's score on the agent without ever becoming the owner.
	if owners, oerr := s.ownersOfOwnIdentity(s.thisIdentityAgentsIdentifier()); oerr == nil &&
		len(owners) > 0 {
		owner, nerr := namedOwner(owners, "")
		if nerr != nil {
			return "", nerr
		}
		// The verified log first, so a rotation is followed. Nothing rewrites
		// the sealed record when an owner rotates, so asking it first would go
		// on believing a key the owner has replaced.
		if key, ok := s.ownerKeyThatMovesForward(owner); ok {
			return key, nil
		}
		// Then the sealed record, and only for the owner the log named.
		sealed, serr := s.sealedOwnerAuthority()
		if theSealCannotBeRead(serr) {
			return "", aGrantNotRead{fmt.Errorf("the owner record sealed on this machine cannot be read, so nobody may speak for it: %w", serr), serr}
		}
		if serr == nil && sealed != nil &&
			sealed.AID == owner && sealed.PublicKey != "" {
			return sealed.PublicKey, nil
		}
		return "", fmt.Errorf(
			"this identity names %s as its owner and this agent holds no key for them "+
				"that it can trust, so nobody may speak for it", owner)
	}

	// No anchor at all — a machine sealed at provisioning before it had an
	// identity. The sealed record is the only thing there is, and it was written
	// before the machine was reachable.
	sealed, serr := s.sealedOwnerAuthority()
	if theSealCannotBeRead(serr) {
		return "", aGrantNotRead{fmt.Errorf("the owner record sealed on this machine cannot be read, so nobody may speak for it: %w", serr), serr}
	}
	if serr == nil && sealed != nil && sealed.PublicKey != "" {
		return sealed.PublicKey, nil
	}
	return "", fmt.Errorf("nothing is sealed and this identity names no owner")
}

// whoThisIdentityAgentIs is this Identity Agent's own identifier, "" when it
// genuinely has none, and an error when that cannot be read. A signed request
// naming nobody is accepted only in the second case: a store that failed to
// answer must not make a founded Identity Agent look unfounded.
func (s *CoreServer) whoThisIdentityAgentIs() (string, error) {
	if s.DataStore == nil {
		return "", nil
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		return "", aGrantNotRead{fmt.Errorf("which identity this Identity Agent holds could not be read, so no signed request was admitted: %w", err), err}
	}
	if identity == nil {
		return "", nil
	}
	return identity.AID, nil
}

// thisIdentityAgentsIdentifier is this Identity Agent's own identifier, or empty when it has
// none or it cannot be read. Separated only so the caller above reads as one thought.
func (s *CoreServer) thisIdentityAgentsIdentifier() string {
	if s.DataStore == nil {
		return ""
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return ""
	}
	return identity.AID
}

// madeByController is the machine that asked for this request, when a
// controller did, or "" for the owner. Whatever a controller creates keeps
// working after the controller's grant is revoked or expires, so it is
// recorded against the controller that made it (ADR-050).
func madeByController(r *http.Request) string {
	if g, ok := TheControllerThatAsked(r); ok {
		return g.ControllerAID
	}
	return ""
}

// theGrantDoesNotStand says why a machine's grant no longer stands, or nil when
// nothing shows that it does not. It is what the gate holds every request a
// machine signs to, on every route.
//
// Only positive evidence refuses: the credential gone from the record, marked
// withdrawn, or ending revoked in the transaction log kept for it; a row that
// no longer says what its credential grants; a grant that waited for the
// device holding the key and was refused there or expired; a machine once
// granted whose row no longer names its credential. Each of those is a fact
// read from this Identity Agent's own store.
//
// What it does not do is the full check that a grant can be shown to stand
// (grantStillStands), which also validates the issuer's key log, because that
// is too costly for every request. A grant issued before transaction logs were
// kept cannot be shown to stand and is not refused for it here: the machine
// may still use the routes that issue nothing, and is told so
// (your_grant_stands). Everything that authorises or speaks for somebody is
// held to the full check (theStandingGrantOf).
func (s *CoreServer) theGrantDoesNotStand(g ControllerGrant) error {
	if g.CredentialSAID != "" {
		if err := s.grantIsNotWithdrawn(g.CredentialSAID); err != nil {
			return err
		}
		return s.rowIsItsGrant(g)
	}
	var notRead error
	if g.CredentialPending {
		var state string
		state, notRead = s.waitingStateOfOrWhyNot(g.ControllerAID)
		switch state {
		case SigningStatusRefused:
			return fmt.Errorf("this machine's grant was refused on the device that holds the identity's key")
		case SigningStatusExpired:
			return fmt.Errorf("this machine's grant was not signed in time on the device that holds the identity's key, and expired")
		case SigningStatusPending:
			return nil
		}
	}
	once, err := s.grantsOnceIssuedTo(g.ControllerAID)
	if err != nil {
		return aGrantNotRead{fmt.Errorf("whether this machine was ever granted could not be read, so it was not admitted: %w", err), err}
	}
	if len(once) == 0 {
		return nil
	}
	// Once granted, and whether a grant waits for it now could not be read. It
	// is not told that its grant is withdrawn or lost, since a new one may wait.
	if notRead != nil {
		return aGrantNotRead{fmt.Errorf("whether this machine's grant still waits could not be read, so it was not admitted: %w", notRead), notRead}
	}
	// A machine whose grant waited, where nothing waits any more and the
	// newest grant it was issued is not in force: what the device signed was
	// taken up here not in force (the machine was changed meanwhile, say),
	// and is withdrawn. It is told that, which is what happened, and not that
	// its record lost its grant.
	if g.CredentialPending && once[0].Status != "issued" {
		return fmt.Errorf("the grant this machine was last issued is not in force here, and is withdrawn")
	}
	return fmt.Errorf("this machine was granted before, and its record no longer names its grant")
}

// aGrantNotRead is a refusal of theGrantDoesNotStand that shows nothing of the
// grant: what would show whether it stands could not be read. It says what the
// gate says, and cause is what could not be read.
type aGrantNotRead struct{ says, cause error }

func (e aGrantNotRead) Error() string { return e.says.Error() }

// grantIsNotWithdrawn refuses a Controller Grant credential this Identity Agent
// holds evidence against: not on record, not in force by its record, or ending
// revoked in the transaction log kept for it. A log that is not kept, or does
// not read, is no evidence either way here (theGrantDoesNotStand).
func (s *CoreServer) grantIsNotWithdrawn(said string) error {
	if s.DataStore == nil {
		return fmt.Errorf("this machine's grant is not on record")
	}
	rec, err := s.DataStore.GetCredential(said)
	if err != nil {
		return aGrantNotRead{fmt.Errorf("this machine's grant could not be read, so it was not admitted: %w", err), err}
	}
	if rec == nil {
		return fmt.Errorf("this machine's grant is not on record")
	}
	if rec.Status == credentialStatusDiscarded {
		return fmt.Errorf("this machine's grant was set aside with key log events that were never signed")
	}
	if rec.Status != "issued" {
		return fmt.Errorf("this machine's grant has been withdrawn")
	}
	events, err := s.DataStore.GetCredentialTEL(rec.RegistrySAID, said)
	if err != nil || len(events) == 0 {
		return nil
	}
	if status, err := statusOfTheKeptLog(said, events); err == nil && status == keri.StatusRevoked {
		return fmt.Errorf("this machine's grant has been withdrawn in the registry")
	}
	return nil
}
