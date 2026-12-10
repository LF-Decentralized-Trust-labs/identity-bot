package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"

	"identity-agent-core/asset"

	"github.com/go-chi/chi/v5"
)

// Joining an asset whose own member list decides who may sign in.
//
// A person joins in one of two ways, and both start with a sign-in they signed:
//
//   - With an invite. The page that starts the sign-in passes the invite's code
//     (`invite` beside the audience). When the answer to that sign-in verifies
//     and the member list does not hold the identifier that signed it, the
//     invite is spent and that identifier is added, in one step.
//   - By asking. When the answer verifies, the list does not hold the
//     identifier, and the asset is not invite-only, the refusal is kept as a
//     request naming that identifier. The owner, or a controller acting for
//     them, approves it, and the identifier is added.
//
// TWO PARTIES, AND WHAT EACH HAS PROVED. Membership is a relationship between
// the asset's owner and the person, so neither side may be taken on the other's
// word.
//
//   - The person: the identifier added is only ever the one whose key signed
//     the answer to this sign-in's challenge, which carried this sign-in's
//     nonce and the asset's own identifier (login.VerifyAssertionForFrontEnd,
//     step 1 of handleLoginCallback). No route takes an identifier from a
//     request body: a third party can name nobody but themselves.
//   - The owner: an invite is made only on an owner route
//     (POST /api/assets/{id}/invites), and its code was presented when this
//     very sign-in was started, for this asset. A request is approved only on
//     an owner route, and by the request's id within that asset, so the owner
//     approves the identifier that signed, never one typed or compared (the
//     approval names a request, not an identifier).
//
// LIMITS OF THIS DESIGN.
//
//   - The name kept with a request or a member is what the person disclosed
//     when they signed, and nothing checks it; a screen showing it must say so.
//     Accepted by design for now: the identifier is proved, the name is not.
//     A known fix, not built: let the owner ask for a credential at sign-in
//     (the policy's required credential) and show what it attests.
//   - Whoever answers a sign-in started with an invite joins with it. Somebody
//     who sees that sign-in's code on the screen and answers it first, with
//     their own identity, joins in the invited person's place and spends a use
//     of the invite. This is the same exposure the sign-in itself has (the
//     first accepted answer settles it). No fix is known yet that keeps the
//     invite a code a page passes on; the owner can see who joined by which
//     invite (GET /api/assets/{id}/members) and remove them.
//   - Identifiers cost nothing to make, so one stranger can fill an asset's
//     waiting requests up to asset.MaxPendingRequests, after which a genuine
//     person's refused sign-in is not kept as a request (they are told only
//     that they are not a member). A known fix, not built: limit how many
//     requests one source may leave, and let the owner decline many at once.
//   - The owner is not told when somebody asks: the request waits until they
//     look. An event (sign_in_request) is sent to the owner's own screens, and
//     nothing yet turns it into a notice. A known fix, not built.

// signInRequestNameLen is the longest name kept with a request, in bytes.
const signInRequestNameLen = 80

// Reasons a refused sign-in gives the page that started it.
const (
	refusalAskedToJoin     = "You are not let in yet. Your request is waiting for the owner to let you in. Sign in again after they do."
	refusalInviteNotUsable = "This invite can no longer be used."
	refusalNotAMember      = "not a member of this asset"
)

// usesOwnMemberList says whether the asset's own member list decides who may
// sign in: a mode other than open, and no outside roster named.
func usesOwnMemberList(a asset.Asset) bool {
	if a.Policy.Mode == asset.EnrollmentOpen {
		return false
	}
	src := a.Policy.MembershipSource
	return src == "" || src == "asset"
}

// disclosedName is the name a person disclosed when they signed in, if any,
// cut short and stripped of control characters. Nothing checks it.
func disclosedName(disclosures map[string]string) string {
	for _, k := range []string{"name", "display_name", "full_name"} {
		if v := strings.TrimSpace(disclosures[k]); v != "" {
			v = strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return -1
				}
				return r
			}, v)
			return truncateUTF8(v, signInRequestNameLen)
		}
	}
	return ""
}

// inviteForNewSignIn checks an invite code offered when a sign-in is started
// and returns the invite's ID to keep with the sign-in. An empty code is no
// invite. The code itself is never kept.
func (s *CoreServer) inviteForNewSignIn(assetID, code string) (string, int, string) {
	if code == "" {
		return "", 0, ""
	}
	if s.assetHandler == nil {
		return "", http.StatusServiceUnavailable, "asset store unavailable"
	}
	id, err := s.assetHandler.Store.LiveInviteFor(code, assetID)
	switch {
	case err == nil:
		return id, 0, ""
	case errors.Is(err, asset.ErrInviteExhausted):
		return "", http.StatusGone, "this invite has been used as many times as it allows"
	default:
		// Unknown, withdrawn, or for something else: the same answer, so a
		// code cannot be used to learn which asset it belongs to.
		return "", http.StatusBadRequest, "this invite is not one this sign-in can use"
	}
}

// keepInviteWithSignIn records, with the sign-in, the invite it was started
// with. Only the invite's ID is kept, and it is never shown to whoever reads the
// sign-in's status.
func (s *CoreServer) keepInviteWithSignIn(token, inviteID string) error {
	if inviteID == "" {
		return nil
	}
	s.challengeMu.Lock()
	defer s.challengeMu.Unlock()
	st := s.challengeStatus[token]
	if st == nil {
		return errors.New("the sign-in is gone")
	}
	st["invite_id"] = inviteID
	if err := s.saveChallengeStateLocked(); err != nil {
		delete(st, "invite_id")
		return err
	}
	return nil
}

// inviteKeptWithSignIn is the ID of the invite a sign-in was started with, or "".
func (s *CoreServer) inviteKeptWithSignIn(token string) string {
	s.challengeMu.Lock()
	defer s.challengeMu.Unlock()
	id, _ := s.challengeStatus[token]["invite_id"].(string)
	return id
}

// joinPlan is what a sign-in the asset's own member list refused may still
// do: join by the invite it was started with, or be kept as a request. It is
// decided with the other gates and carried out only once every later check of
// the sign-in has passed (carryOutJoin).
type joinPlan struct {
	assetID    string
	inviteID   string // "" when the sign-in was not started with one
	inviteOnly bool   // the asset admits nobody by request
	name       string
}

// authorizeOrJoin is authorizeAssetAccess for the answer to a sign-in, which is
// the one moment the person has just proved their identifier. When only the
// asset's own member list refuses them, it does not refuse: it returns a plan
// for them to join by the invite the sign-in was started with, or to be kept as
// asking. Nothing is written here: the plan is carried out by carryOutJoin,
// after every later refusal of the sign-in.
func (s *CoreServer) authorizeOrJoin(ctx context.Context, siteAID, pairwiseAID string, presented []interface{}, inviteID string, disclosures map[string]string) (bool, string, *joinPlan) {
	a, ok, reason := s.assetForSite(siteAID)
	if !ok {
		return false, reason, nil
	}
	admitted, why := s.admitsMember(a, pairwiseAID)
	if admitted {
		ok, why := s.otherGatesSatisfied(ctx, a, pairwiseAID, presented)
		return ok, why, nil
	}
	if !usesOwnMemberList(a) {
		return false, why, nil
	}
	if ok, why := s.otherGatesSatisfied(ctx, a, pairwiseAID, presented); !ok {
		return false, why, nil
	}
	plan := &joinPlan{assetID: a.ID, inviteID: inviteID, inviteOnly: a.Policy.Mode == asset.EnrollmentInvite, name: disclosedName(disclosures)}
	if inviteID == "" && plan.inviteOnly {
		return false, refusalNotAMember, nil
	}
	return true, "", plan
}

// carryOutJoin carries out a join plan, once every other check of the sign-in
// has passed. It says whether the sign-in may go on, the reason when it may not,
// and, when it added a member, how to take that back if the sign-in is not
// accepted after all (another answer settled it first, say).
//
// pairwiseAID signed this sign-in's challenge (step 1 of handleLoginCallback).
// The owner made the invite, whose code started this sign-in for this asset;
// or the owner will approve the request this keeps, which names pairwiseAID
// and nothing else.
func (s *CoreServer) carryOutJoin(plan *joinPlan, pairwiseAID string) (bool, string, func()) {
	if plan.inviteID != "" {
		_, added, err := s.assetHandler.Store.RedeemInviteFor(plan.inviteID, plan.assetID, asset.AssetMember{PairwiseAID: pairwiseAID, Name: plan.name})
		if err == nil {
			undo := func() {}
			if added {
				undo = func() {
					if err := s.assetHandler.Store.UndoRedeem(plan.inviteID, plan.assetID, pairwiseAID); err != nil {
						log.Printf("[identity-agent-core] a member added for a sign-in that was then refused could not be taken back from asset %s: %v", plan.assetID, err)
					}
				}
			}
			return true, "", undo
		}
		log.Printf("[identity-agent-core] an invite was not redeemed at sign-in to asset %s: %v", plan.assetID, err)
		if !errors.Is(err, asset.ErrInviteNotFound) && !errors.Is(err, asset.ErrInviteExhausted) && !errors.Is(err, asset.ErrInviteElsewhere) {
			return false, "The invite could not be used just now. Try again.", nil
		}
		if plan.inviteOnly {
			return false, refusalInviteNotUsable, nil
		}
	}
	req, made, err := s.assetHandler.Store.RecordSignInRequest(plan.assetID, pairwiseAID, plan.name, time.Now())
	if err != nil {
		log.Printf("[identity-agent-core] a sign-in to asset %s was not kept as a request: %v", plan.assetID, err)
		return false, refusalNotAMember, nil
	}
	if made && s.EventHub != nil {
		s.EventHub.Broadcast(AgentEvent{
			Type:      "sign_in_request",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Payload:   map[string]interface{}{"asset_id": plan.assetID, "request_id": req.ID, "name": req.Name},
		})
	}
	if plan.inviteID != "" {
		return false, refusalInviteNotUsable + " " + refusalAskedToJoin, nil
	}
	return false, refusalAskedToJoin, nil
}

// handleApproveSignInRequest approves a person who asked to sign in, and adds
// them. POST /api/assets/{id}/requests/{reqID}/approve, the owner's or a
// controller's. The request is named by its id within the asset: the
// identifier added is the one that signed the request, never one sent here.
func (s *CoreServer) handleApproveSignInRequest(w http.ResponseWriter, r *http.Request) {
	m, err := s.assetHandler.Store.ApproveRequest(chi.URLParam(r, "id"), chi.URLParam(r, "reqID"), madeByController(r), time.Now())
	if err != nil {
		writeSignInRequestError(w, err)
		return
	}
	writeJSON(w, map[string]interface{}{"status": "approved", "member": m})
}

// handleDeclineSignInRequest declines a person who asked to sign in.
// POST /api/assets/{id}/requests/{reqID}/deny, the owner's or a controller's.
func (s *CoreServer) handleDeclineSignInRequest(w http.ResponseWriter, r *http.Request) {
	if err := s.assetHandler.Store.DeclineRequest(chi.URLParam(r, "id"), chi.URLParam(r, "reqID"), madeByController(r), time.Now()); err != nil {
		writeSignInRequestError(w, err)
		return
	}
	writeJSON(w, map[string]string{"status": "denied"})
}

func writeSignInRequestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, asset.ErrRequestNotFound):
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "no such request"})
	case errors.Is(err, asset.ErrRequestClosed):
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "this request was already answered"})
	case errors.Is(err, asset.ErrRequestNamesNobody):
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "this request does not say who asked, so it cannot be approved; they can sign in again to ask"})
	default:
		log.Printf("[identity-agent-core] a sign-in request could not be answered: %v", err)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "the answer could not be saved"})
	}
}

// handleRedeemBySigningIn answers the route an invite used to be redeemed on.
// Redeeming there spent the invite and added nobody, because nothing said who
// redeemed it. An invite is now redeemed by signing in with it.
func (s *CoreServer) handleRedeemBySigningIn(w http.ResponseWriter, r *http.Request) {
	writeJSONStatus(w, http.StatusGone, map[string]string{
		"error": "an invite is redeemed by signing in with it: pass its code as `invite` when the sign-in is started",
	})
}

// handleAskBySigningIn answers the route a request used to be left on. A
// request left there named nobody, so approving it could add nobody. A person
// now asks by signing in.
func (s *CoreServer) handleAskBySigningIn(w http.ResponseWriter, r *http.Request) {
	writeJSONStatus(w, http.StatusGone, map[string]string{
		"error": "a person asks to sign in by signing in: a sign-in this asset refuses is kept for its owner to approve",
	})
}
