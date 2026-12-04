package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/oidc"

	"identity-agent-core/internal/jsonreply"
)

func (s *CoreServer) initOIDCHandler() error {
	if s.loginHandler == nil {
		return nil
	}
	s.oidcAdapter = oidc.NewAdapter(s.loginHandler, login.OwnerRelayURL())
	return nil
}

func (s *CoreServer) mountOIDCRoutes(r chi.Router) {
	if s.oidcAdapter == nil {
		return
	}
	r.Get("/{aid}/.well-known/openid-configuration", onlyForAnIdentifier(s.handleOIDCDiscovery))
	r.Get("/{aid}/oidc/authorize", onlyForAnIdentifier(s.handleOIDCAuthorize))
	r.Post("/{aid}/oidc/complete", onlyForAnIdentifier(s.handleOIDCComplete))
}

// onlyForAnIdentifier refuses, as not found, a request whose {aid} is not an
// identifier (iacrypto.IsIdentifierQB64). An issuer is named by an
// identifier, so nothing else is one; and the routes at the root that take
// an identifier must answer nothing for a path that is not one, which is what
// lets an add-on own a path such as /apps (whose_path_a_route_matches.go).
//
// An identifier this Identity Agent does not yet hold is still served: an
// OIDC client is configured with its issuer before its first sign-in, and
// that sign-in is what makes the relationship (handleOIDCAuthorize).
func onlyForAnIdentifier(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !iacrypto.IsIdentifierQB64(chi.URLParam(r, "aid")) {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func (s *CoreServer) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	aid := chi.URLParam(r, "aid")
	doc := s.oidcAdapter.DiscoveryForPairwise(aid)
	w.Header().Set("Cache-Control", "max-age=300")
	jsonreply.Write(w, http.StatusOK, doc)
}

func (s *CoreServer) handleOIDCAuthorize(w http.ResponseWriter, r *http.Request) {
	auth, err := oidc.ParseAuthRequest(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A client_id is a party only once its key log has been verified to derive
	// it (the key derivation contract, purpose 2). One that is not an
	// identifier with a log at its introduction is refused, and nothing is made.
	party, err := s.theVerifiedParty(auth.ClientID, "", "")
	if err != nil {
		http.Error(w, "the client_id is not an identifier whose key log could be verified: "+err.Error(), http.StatusBadRequest)
		return
	}
	rel, err := s.loginHandler.GetOrCreateRelationship(party, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	bundle := auth.ToChallengeBundle(
		s.loginHandler.DevRelay+"/oobi/"+auth.ClientID,
		auth.RedirectURI,
		auth.RedirectURI,
		"oidc-"+auth.Nonce,
	)
	resp, err := s.oidcAdapter.CompleteAuthorization(auth, rel, &bundle)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	redirect, err := oidc.BuildAuthorizationRedirect(auth, resp.IDToken, resp.VPToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *CoreServer) handleOIDCComplete(w http.ResponseWriter, r *http.Request) {
	jsonreply.Write(w, http.StatusAccepted, map[string]string{
		"status": "pending",
		"note":   "BLOCKED: cross-device SIOPv2 request_uri flow requires the relay broker",
	})
}
