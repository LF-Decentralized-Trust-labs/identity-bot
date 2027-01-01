package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/permission"
)

// The owner's side of authorising a controller.
//
// These are unlisted, so the router's default-deny keeps them from the public
// and from capability holders: a route reaches either only by being named in
// publicRoutes or scopedRoutes, and these must never be added to those.
//
// UNLISTED IS NOT THE WHOLE STORY, and saying only that used to make this
// comment wrong. An authorised controller also reaches unlisted routes, because
// a controller acts for the owner — so what actually governs these three is
// controllerOwnerOnly and the one check (what_a_controller_may_reach.go):
//
//   - Granting is owner-only. A controller that could enrol another one could
//     make its own access outlive the revocation of the grant the owner knows
//     about.
//   - Revoking is owner-only too, done from the device holding the key. A
//     borrowed machine may end its own grant and no other
//     (handleGiveBackMyPermission).
//   - Listing is open to a controller, subject to the one check.

// handleGrantController records that a machine may act for this identity.
//
// Called by the device holding the key, after it has authenticated the person
// and derived a pairwise owner identity for this machine. The agent is the
// register here, never the decider.
func (s *CoreServer) handleGrantController(w http.ResponseWriter, r *http.Request) {
	// Who asked, read before the body is: the owner's signed request, kept as
	// it was signed, is the authority the grant names.
	//
	// A machine never reaches this handler: the gate refuses it here as
	// owner-only (controllerOwnerOnly). That matters for more than who may
	// grant. For a machine's request authorityOf holds grantsMu for reading
	// until release, and grantController takes it for writing, which on the
	// same goroutine would wait forever and stall every machine behind it.
	// Anything that ever lets a machine's request reach here must release the
	// hold first and have grantController check the grant again.
	by, release, err := s.authorityOf(r)
	if err != nil {
		writeError(w, http.StatusForbidden, "who asked for this grant: "+err.Error(), "")
		return
	}
	defer release()
	var req struct {
		ControllerAID string `json:"controller_aid"`
		PublicKey     string `json:"public_key"`
		Label         string `json:"label"`
		Grade         string `json:"grade"`
		ExpiresAt     string `json:"expires_at"`
		Signer        string `json:"signer"`
		ApprovalNote  string `json:"approval_note"`
		AgentAID      string `json:"agent_aid"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be JSON", err.Error())
		return
	}

	g := ControllerGrant{
		ControllerAID: req.ControllerAID,
		PublicKey:     req.PublicKey,
		Label:         req.Label,
		Grade:         ControllerGrade(strings.TrimSpace(req.Grade)),
		Signer:        strings.TrimSpace(req.Signer),
		ApprovalNote:  strings.TrimSpace(req.ApprovalNote),
	}
	if err := s.theGrantIsForThisIdentity(strings.TrimSpace(req.AgentAID), g.ApprovalNote); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errAnotherIdentity) {
			status = http.StatusMisdirectedRequest
		}
		writeError(w, status, err.Error(), "")
		return
	}
	// A machine granted while the organisation has one signer belongs to
	// that signer from the start, so who it speaks for is settled when it is
	// paired rather than at its first message.
	if g.Signer == "" {
		g.Signer = s.onlyActiveSigner()
	}
	if t := strings.TrimSpace(req.ExpiresAt); t != "" {
		parsed, err := time.Parse(time.RFC3339, t)
		if err != nil {
			writeError(w, http.StatusBadRequest,
				"expires_at must be an RFC3339 time", err.Error())
			return
		}
		g.ExpiresAt = parsed
	}

	now := time.Now().UTC()
	granted, err := s.grantController(g, now, by)
	if errors.Is(err, errKeyUnavailable) {
		writeError(w, http.StatusServiceUnavailable, err.Error(), "")
		return
	}
	if errors.Is(err, errNoNote) {
		writeError(w, http.StatusUpgradeRequired, err.Error(), "")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error(), "")
		return
	}
	// The machine's waiting code, if it left one here, has done its job.
	s.retireControllerRequestsFor(granted.ControllerAID)
	writeJSON(w, map[string]any{"ok": true, "grant": s.onTheWire(granted, now)})
}

// onTheWire is how a grant is described to a caller, and there is exactly one
// of these so that every route describes it the same way.
//
// The struct cannot be marshalled directly. `omitempty` does not omit a
// non-pointer struct, so a time.Time that is not set marshals as
// "0001-01-01T00:00:00Z" rather than disappearing — and a machine the owner
// KEEPS would come back carrying an expiry in year one. Any client comparing
// that against now reads it as long dead. Before this, the grant route
// marshalled the struct and the list route built its own map, so the two
// disagreed about whether the field existed at all — on the very response the
// granting device acts on.
func (s *CoreServer) onTheWire(g ControllerGrant, now time.Time) map[string]any {
	live, why := g.Live(now)
	out := map[string]any{
		"controller_aid": g.ControllerAID,
		"public_key":     g.PublicKey,
		"label":          g.Label,
		"grade":          g.Grade,
		"granted_at":     g.GrantedAt,
		"live":           live,
	}
	// Present only when there is one, which is what distinguishes a machine
	// somebody keeps from one they borrowed.
	if !g.ExpiresAt.IsZero() {
		out["expires_at"] = g.ExpiresAt
	}
	if g.Signer != "" {
		out["signer"] = g.Signer
	}
	if g.CredentialSAID != "" {
		out["credential"] = g.CredentialSAID
	}
	if g.CredentialPending {
		out["credential"] = "pending on the device that holds the identity's key"
		out["awaiting"] = s.awaitingFor(g.ControllerAID, s.keyIsElsewhere())
	}
	if !live {
		out["why_not"] = why
	}
	return out
}

// handleListControllers answers what this identity has authorised.
//
// Expired grants are included and marked rather than hidden, because this is
// what the owner is shown and "a machine I lent this to on Tuesday, which
// stopped" is something they may want to see. Newest first: the one somebody
// just granted is the one they are looking for.
func (s *CoreServer) handleListControllers(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	all, err := s.controllers().All()
	if err != nil {
		// Never an empty list. "No machines are authorised" and "what was
		// authorised could not be read" are opposite answers, and showing the
		// owner the first when the second is true invites them to grant again.
		writeError(w, http.StatusInternalServerError,
			"could not read which machines may act for this identity", err.Error())
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].GrantedAt.After(all[j].GrantedAt) })

	addWhenSeen := s.controllers().whenSeen(now)
	out := make([]map[string]any, 0, len(all))
	for _, g := range all {
		row := s.onTheWire(g, now)
		addWhenSeen(row, g)
		out = append(out, row)
	}
	answer := map[string]any{"controllers": out}
	// Each removed machine, with how many of the identity's witnesses hold its
	// removal. Where that cannot be read it is said, never left as none.
	if removed, err := s.removals(); err != nil {
		answer["removals_error"] = err.Error()
	} else {
		answer["removals"] = append([]machineRemoval{}, removed...)
	}
	writeJSON(w, answer)
}

// handleRevokeController takes a machine's authorisation away.
//
// The controller's key never left that machine and this agent could not have
// signed as it anyway; what it had was this record, so removing it stops the
// machine here at once. Nothing needs to be reached, which is why this works
// for a laptop somebody no longer has.
//
// The answer says where the removal stands with the identity's witnesses, from
// which another copy of this data learns of it. It does not wait for them: they
// are sent it in the background until every one holds it, and
// GET /api/controllers says how many do.
func (s *CoreServer) handleRevokeController(w http.ResponseWriter, r *http.Request) {
	aid := strings.TrimSpace(chi.URLParam(r, "aid"))
	if aid == "" {
		writeError(w, http.StatusBadRequest, "which controller", "")
		return
	}
	if err := s.revokeController(aid); err != nil {
		writeError(w, http.StatusInternalServerError,
			fmt.Sprintf("could not revoke %s", aid), err.Error())
		return
	}
	answer := map[string]any{"ok": true, "revoked": aid}
	if removal, err := s.removalOf(aid); err != nil {
		answer["removal_error"] = err.Error()
	} else {
		answer["removal"] = removal
	}
	writeJSON(w, answer)
}

// The refusals of handleGiveBackMyPermission, told apart by their code.
var (
	errNotBorrowed   = errors.New("the owner keeps this machine, so only the owner ends its authorisation")
	errApprovedAgain = errors.New("this machine was authorised again after this request was signed, " +
		"so it ends nothing: sign a new one to end the authorisation it has now")
)

// controllerGaveBack is the kind of the Activity row for a machine that ended
// its own authorisation.
const controllerGaveBack = "controller.gave_back"

// handleGiveBackMyPermission ends the authorisation of the borrowed machine that
// signed the request: from then on it is refused, though it still has its key.
//
// The machine is the one whose signature the gate checked. Nothing in the
// request names another, so none can be ended by it. What a request ends is the
// authorisation it was signed under: one signed before the owner authorised the
// machine again ends nothing, whether it is replayed or only arrives late.
//
// It does not use authorityOf, which holds grantsMu for reading while
// revokeControllerIf waits for it.
func (s *CoreServer) handleGiveBackMyPermission(w http.ResponseWriter, r *http.Request) {
	asked, ok := TheControllerThatAsked(r)
	if !ok {
		writeError(w, http.StatusBadRequest,
			"a machine acting for you ends its own authorisation here, and this request is not from one", "")
		return
	}
	signedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(r.Header.Get(headerControllerTimestamp)))
	if err != nil {
		writeError(w, http.StatusBadRequest, headerControllerTimestamp+" must be RFC3339", "")
		return
	}
	ended, err := s.revokeControllerIf(asked.ControllerAID, func(now ControllerGrant) error {
		switch {
		case now.Grade != GradeScoped:
			return errNotBorrowed
		case !now.GrantedAt.Equal(asked.GrantedAt) || signedAt.Before(now.GrantedAt):
			return errApprovedAgain
		}
		return nil
	})
	switch {
	case errors.Is(err, errNotBorrowed):
		jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: err.Error(), Code: "not_borrowed"})
		return
	case errors.Is(err, errApprovedAgain):
		jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: err.Error(), Code: "approved_again"})
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "this machine's authorisation could not be ended", err.Error())
		return
	}
	// The owner did not do this, so Activity says who did. Not where another
	// request of the machine ended it first.
	if ended && s.ActivityLog != nil {
		s.ActivityLog.RecordGovernanceEvent(permission.CallerContext{
			CallerAID: asked.ControllerAID, Transport: "controller",
			Reason: clampWhy(clipName(asked.Label) + " ended its own authorisation"),
		}, controllerGaveBack, "ok")
	}
	writeJSON(w, map[string]any{"ok": true})
}
