package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"identity-agent-core/asset"
	"identity-agent-core/enrolsecret"

	"github.com/go-chi/chi/v5"
)

func (s *CoreServer) mountEmployeeRoutes(r chi.Router) {
	if s.assetHandler == nil {
		return
	}
	// Mounted under the parent "/api" router, so paths here are relative.
	r.Route("/employees", func(r chi.Router) {
		r.Get("/", s.assetHandler.HandleListEmployees)
		r.Get("/invites", s.assetHandler.HandleListEmployeeInvites)
		r.Post("/invites", s.handleCreateEmployeeInvite)
		r.Delete("/invites/{invite}", s.assetHandler.HandleRevokeEmployeeInvite)
		// Public: the accepting employee's agent looks up + redeems here during add_employee (t=3).
		r.Get("/invites/{token}", s.assetHandler.HandleGetEmployeeInviteInfo)
		r.Post("/invites/{token}/redeem", s.handleRedeemEmployeeInvite)
		r.Post("/{aid}/approve", s.handleApproveEmployee)
		r.Post("/{aid}/revoke", s.handleRevokeEmployee)
	})
}

// handleCreateEmployeeInvite mints an employee invite AND its signed t=3 Ask, hosted
// at /i/{token} so the org can share it as a QR / link. `asset_id` names the portal the
// employment grants access to; the accepting employee derives their stable pairwise AID
// against that portal so it matches their later login.
func (s *CoreServer) handleCreateEmployeeInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role    string `json:"role"`
		Label   string `json:"label"`
		MaxUses int    `json:"max_uses"`
		AssetID string `json:"asset_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	publicURL := s.whereAnOwnersDeviceAnswers(r)

	// Resolve the target portal (asset) → its SiteAID + OOBI.
	siteAID, siteOOBI := "", ""
	if body.AssetID != "" {
		a, ok, err := s.assetHandler.Store.GetAsset(body.AssetID)
		if err != nil {
			http.Error(w, "the asset store cannot be read: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if ok {
			siteAID = a.PairwiseAID
			siteOOBI = fmt.Sprintf("%s/public/oobi/%s", publicURL, a.PairwiseAID)
		}
	}
	if siteAID == "" {
		http.Error(w, "asset_id must name an existing portal asset", http.StatusBadRequest)
		return
	}

	orgName := ""
	if prof, _ := s.DataStore.GetProfile(); prof != nil {
		orgName = prof.FullName
	}

	inv := asset.EmployeeInvite{
		Token:    genInviteToken(),
		Role:     body.Role,
		Label:    body.Label,
		MaxUses:  body.MaxUses,
		AssetID:  body.AssetID,
		SiteAID:  siteAID,
		SiteOOBI: siteOOBI,
	}
	// The organisation signs its own invite, with the key in force in its key
	// log (an_invite_is_signed_by_the_organisation_it_names.go), before the
	// invite is kept: one that cannot be signed is not made.
	ask, err := s.SignEmploymentInvite(publicURL, EmploymentInvite{OrgName: orgName,
		SiteAID: siteAID, SiteOOBI: siteOOBI, Role: body.Role, InviteToken: inv.Token})
	if err != nil {
		if refuseIfRootSeedRefused(w, err) {
			return
		}
		status := http.StatusInternalServerError
		if errors.Is(err, ErrThisOrganisationSignsNoInvite) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}
	if err := s.assetHandler.Store.CreateEmployeeInvite(inv); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	askToken, err := keepAMintedAsk(ask)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]interface{}{
		"invite": inv,
		"token":  askToken,
		"url":    fmt.Sprintf("%s/i/%s", publicURL, askToken),
	})
}

// handleRedeemEmployeeInvite is called by the accepting employee's agent during
// add_employee. Once the answer proves its sender holds the identifier it names
// (VerifyEmployeeRedeem), it records them on the roster as PENDING (the org must
// approve before the membership gate admits them). It adds somebody new and
// never changes a row that is there.
func (s *CoreServer) handleRedeemEmployeeInvite(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	var body EmployeeRedeemRequest
	// Bounded before it is read, as an owner's redeem is: a key log and the
	// photo the person agreed to share.
	r.Body = http.MaxBytesReader(w, r.Body, maxSignerRedeemBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "the redeem is larger than one can be", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "the redeem is not readable", http.StatusBadRequest)
		return
	}
	// An invite to own the organisation is answered at its own route.
	if inv, ok := s.assetHandler.Store.GetEmployeeInvite(token); !ok || inv.Revoked || inv.IsSigner {
		http.Error(w, "invalid invite", http.StatusBadRequest)
		return
	}
	if err := s.VerifyEmployeeRedeem(token, body); err != nil {
		http.Error(w, err.Error(), statusOfARefusedRedeem(err))
		return
	}
	// Before the invite is used, so asking again uses nothing.
	if there, ok := s.assetHandler.Store.GetEmployee(body.PairwiseAID); ok {
		whyNoInviteAddsThem(w, there.Status)
		return
	}
	// Check and spend in one locked step; handed back below if the redeem fails.
	inv, rerr := s.assetHandler.Store.ReserveEmployeeInvite(token, false)
	switch {
	case rerr == nil:
	case errors.Is(rerr, asset.ErrInviteNotFound):
		http.Error(w, "invalid invite", http.StatusBadRequest)
		return
	case errors.Is(rerr, asset.ErrInviteExhausted):
		http.Error(w, "invite exhausted", http.StatusBadRequest)
		return
	default:
		http.Error(w, "the invite could not be redeemed", http.StatusInternalServerError)
		return
	}
	there, added, err := s.assetHandler.Store.AddEmployee(asset.Employee{
		PairwiseAID: body.PairwiseAID,
		Name:        body.Name,
		Role:        inv.Role,
		Status:      "pending",
		InviteToken: enrolsecret.Digest(token), // the roster keeps no code
		OOBI:        body.OOBI,
	})
	if err != nil {
		_ = s.assetHandler.Store.ReleaseEmployeeInvite(token)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !added { // two answers at once: the other one added them
		_ = s.assetHandler.Store.ReleaseEmployeeInvite(token)
		whyNoInviteAddsThem(w, there.Status)
		return
	}
	writeJSON(w, map[string]string{"status": "pending"})
}

func (s *CoreServer) handleApproveEmployee(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	emp, ok, err := s.assetHandler.Store.ApproveEmployee(aid, madeByController(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "employee not found", http.StatusNotFound)
		return
	}
	writeJSON(w, emp)
}

func (s *CoreServer) handleRevokeEmployee(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	emp, ok, err := s.assetHandler.Store.SetEmployeeStatus(aid, "revoked", "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "employee not found", http.StatusNotFound)
		return
	}
	writeJSON(w, emp)
}
