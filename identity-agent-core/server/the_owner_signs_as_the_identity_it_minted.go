package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/store"
)

// Signing a request to a machine you own, as the identity that owns it.
//
// A machine on hardware somebody rents cannot tell who is calling from the
// connection: its owner is remote by definition, so every owner route there
// answers "sign this". The key that satisfies it is NOT the root key. A machine
// is adopted by a pairwise identity this device minted for that machine alone
// -- see mintAnIdentityToClaimAMachineWith -- and that identity is what the
// machine sealed and what it checks against. Signing with the root produces a
// signature that verifies nowhere.
//
// THE KEY IS NEVER HANDED OUT, which is why this is a route rather than a
// getter. It is derived from the root seed at an index this device wrote down,
// used, and dropped. The index is deliberately never sent anywhere: the app
// names the identity, and this side looks up where its key came from.
//
// It signs only as an identity THIS DEVICE MINTED. Asked for anything else it
// refuses, so a caller cannot name an identity it merely knows of -- a pairwise
// AID travels to a provisioning host and to the machine, so knowing one proves
// nothing at all.

type signAsMachineOwnerRequest struct {
	// OwnerAID names which of this device's minted identities to sign as. The
	// app learns it from the machine itself, which reports the owner it sealed.
	OwnerAID string `json:"owner_aid"`

	Method string `json:"method"`
	Path   string `json:"path"`
	// BodyB64 is the exact bytes that will be sent. Base64 because a request
	// body is not always text, and a signature over nearly the bytes is a
	// signature over nothing.
	BodyB64 string `json:"body_b64"`
	// Timestamp, when the caller pins one. Normally left out: it is inside the
	// signature, so the moment this side signs is the moment that must travel.
	Timestamp string `json:"timestamp"`
	// For is the identifier of the Identity Agent the request is meant for,
	// signed so no other Identity Agent accepts a copy. Left out, it is the
	// identity the machine this owner adopted signs as, from this device's own
	// record of the adoption. Given empty, the request names nobody, which only
	// a machine with no identity yet accepts.
	For *string `json:"for"`
}

type signAsMachineOwnerResponse struct {
	OwnerAID  string `json:"owner_aid"`
	Signature string `json:"signature"`
	// Timestamp is echoed rather than left for the caller to format again. A
	// second formatting that differs by a millisecond or a zone would produce a
	// signature over a string the machine never sees.
	Timestamp string `json:"timestamp"`
	// For is echoed: it is inside the signature, and the caller sends it in
	// X-IA-Owner-For.
	For string `json:"for"`
}

// theMachineThisOwnerAdopted is the identity the machine adopted by ownerAID
// signs as, from this device's record of the founding, or "" when none is
// recorded. A machine that is named and not anchored is never the default
// target (ADR-087 decision 14).
func (s *CoreServer) theMachineThisOwnerAdopted(ownerAID string) string {
	agents, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		return ""
	}
	for _, a := range agents {
		if a.OwnerAID == ownerAID && a.Standing != "" {
			return a.SignsAsAID
		}
	}
	return ""
}

// whyNotAnchored says why owner may not sign an owner request for the
// Identity Agent target, or "" where it may: owner's own log anchors target's
// founding and this device recorded the founding with that standing (ADR-087
// decision 14). A machine whose owner seal names owner, and that owner's log
// does not anchor, is named and not owned.
func (s *CoreServer) whyNotAnchored(owner store.MachineOwnerIdentity, target string) string {
	if owner.AnchoredM != target {
		return "the owner identity's log anchors no founding of " + target + ", so that Identity Agent is named and not owned"
	}
	agents, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		return "this device cannot read its record of the machines it founded"
	}
	for _, a := range agents {
		if a.OwnerAID == owner.AID && a.SignsAsAID == target && a.Standing != "" {
			return ""
		}
	}
	return "this device has not checked that " + target + " is founded and anchored, so it is named and not owned; " +
		"finish or resume its founding"
}

// ownerSigningRefusal is why an owner identity signs nothing: the status and
// words the sign route answers with, which the owner's device also says when it
// is asked to approve something as that identity (owner_consent_ask.go).
type ownerSigningRefusal struct {
	status          int
	message, detail string
}

// anOwnerIdentityThatSigns is the owner identity ownerAID, where this device
// minted it and it may still sign a request for the Identity Agent forTarget
// names (nil: the request has not named one yet), or why not. The sign route
// and the owner's device's approval of an owner consent both ask here, so
// neither signs as an identity the other would refuse. The owner's control of
// a conversation (readConversationControl) still makes its own, stricter
// check: it refuses an identity given up for any target. Whether the identity
// anchors the target is whyNotAnchored.
func (s *CoreServer) anOwnerIdentityThatSigns(ownerAID string, forTarget *string) (store.MachineOwnerIdentity, *ownerSigningRefusal) {
	// Where this identity's key came from. Unknown means this device did not
	// mint it, and the refusal is the point: a pairwise AID is not a secret, so
	// naming one must not be enough to be signed for.
	owner, known, err := s.DataStore.MachineOwnerIdentity(ownerAID)
	if err != nil {
		return store.MachineOwnerIdentity{}, &ownerSigningRefusal{http.StatusInternalServerError,
			"could not look up where that identity's key came from", err.Error()}
	}
	if !known {
		return store.MachineOwnerIdentity{}, &ownerSigningRefusal{http.StatusForbidden,
			"this device did not mint that identity, so it holds no key for it",
			"only an identity minted here to own a machine can be signed as"}
	}
	// An owner identity that was given up signs no owner request again
	// (ADR-087 decision 7). Whatever it anchored may one day be founded by a
	// machine this device never finished founding, and that machine must gain
	// an owner that signs nothing.
	// It may still sign for the Identity Agent it was given up for, where
	// this device later completed that founding itself (ADR-087 Amendment 2):
	// whyNotAnchored requires the anchor and this device's record of
	// the machine, which is written only after the commit answer names the M
	// it checked and the address proved it holds M's key. For every other
	// Identity Agent it signs nothing.
	if owner.GivenUpFor != "" && (forTarget == nil || strings.TrimSpace(*forTarget) != owner.GivenUpFor) {
		return store.MachineOwnerIdentity{}, &ownerSigningRefusal{http.StatusForbidden,
			"that identity was given up, so it signs no request to a machine again",
			"a machine founded since is owned by the identity minted in its place"}
	}
	// An owner identity whose key log holds two events at one place signs
	// nothing more (ADR-087 decision 10). The one request it will sign is the
	// rotation of the machine that puts a fresh owner identity in its place
	// and leaves this one out. No route makes that request yet; when one
	// does, it is let through here and nothing else is.
	if owner.DuplicitousAt != nil {
		return store.MachineOwnerIdentity{}, &ownerSigningRefusal{http.StatusConflict,
			"that identity's key log holds two events at one place, so it signs no request to a machine",
			fmt.Sprintf("two events are known at sequence number %d of its log; the machine is moved to a "+
				"fresh owner identity, which nothing here does yet", *owner.DuplicitousAt)}
	}
	return owner, nil
}

func (s *CoreServer) handleSignAsAMachineOwner(w http.ResponseWriter, r *http.Request) {
	var req signAsMachineOwnerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSignedBodyBytes+1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be JSON", err.Error())
		return
	}

	ownerAID := strings.TrimSpace(req.OwnerAID)
	if ownerAID == "" {
		writeError(w, http.StatusBadRequest,
			"say which identity to sign as — this device has one per machine, and "+
				"a signature from the wrong one is refused by the machine", "")
		return
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := strings.TrimSpace(req.Path)
	if method == "" || path == "" {
		writeError(w, http.StatusBadRequest,
			"a request to sign must say which method and path it is", "")
		return
	}
	if !strings.HasPrefix(path, "/") {
		// A relative path would be signed here and resolved differently by
		// whatever sends it, so the machine would check a different string than
		// the one that arrives, and every request would fail for no visible
		// reason.
		writeError(w, http.StatusBadRequest,
			"the path must start with / — it is signed exactly as the machine will see it", "")
		return
	}

	body, err := base64.StdEncoding.DecodeString(req.BodyB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "body_b64 is not base64", err.Error())
		return
	}
	if int64(len(body)) > maxSignedBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge,
			"this request is larger than a signed request may carry", "")
		return
	}

	stamp, ok := aStampThatIsNow(w, req.Timestamp)
	if !ok {
		return
	}

	owner, refused := s.anOwnerIdentityThatSigns(ownerAID, req.For)
	if refused != nil {
		writeError(w, refused.status, refused.message, refused.detail)
		return
	}

	seed, err := s.ownerIdentitySigningSeed(owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError,
			"could not derive the key for that identity", err.Error())
		return
	}

	target := ""
	if req.For != nil {
		target = strings.TrimSpace(*req.For)
	} else if target = s.theMachineThisOwnerAdopted(ownerAID); target == "" {
		// No record of which machine this identity owns, so nothing to name.
		// Signing for nobody would make a signature any unfounded machine
		// holding this key accepts; the caller names one, or asks for nobody
		// explicitly.
		writeError(w, http.StatusConflict,
			"this device has no record of the machine that identity owns, so it cannot say which Identity Agent the request is for",
			"give \"for\": the identifier of the Identity Agent the request is for")
		return
	}

	// Signed only for an Identity Agent this owner identity anchors. A
	// request for nobody, asked for explicitly, names no Identity Agent.
	if target != "" {
		if why := s.whyNotAnchored(owner, target); why != "" {
			writeError(w, http.StatusForbidden, "That Identity Agent is not anchored by this owner identity", why)
			return
		}
	}

	sig, err := SignOwnerRequest(target, method, path, stamp, body, seed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not sign", err.Error())
		return
	}

	jsonreply.Write(w, http.StatusOK, signAsMachineOwnerResponse{
		OwnerAID:  ownerAID,
		Signature: sig,
		Timestamp: stamp,
		For:       target,
	})
}

// aStampThatIsNow is the moment to sign for: now, or a pinned time within the
// window a signature is accepted in. A time further off is refused, because a
// signature made for later outlives whatever let the caller ask for it.
func aStampThatIsNow(w http.ResponseWriter, pinned string) (string, bool) {
	stamp := strings.TrimSpace(pinned)
	now := time.Now().UTC()
	if stamp == "" {
		return now.Format(time.RFC3339), true
	}
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		writeError(w, http.StatusBadRequest, "timestamp must be RFC3339", err.Error())
		return "", false
	}
	if d := at.Sub(now); d > signedRequestWindow || d < -signedRequestWindow {
		writeError(w, http.StatusBadRequest,
			"a pinned timestamp must be within the window a signature is accepted in", "")
		return "", false
	}
	return stamp, true
}
