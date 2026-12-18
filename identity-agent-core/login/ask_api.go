package login

// Exported wrappers so the generic Ask/transaction router (server package) can drive the
// login action (t=1) without duplicating prepareLogin/completeLogin. These mirror the HTTP
// handlers (HandlePreview/HandleApprove/HandleDecline) but return values instead of writing
// to a ResponseWriter.

// Preview resolves a login Ask (fetch bundle, verify site, mint pairwise) and returns the
// consent preview — the disclosures the site is requesting. The verified challenge and
// relationship are kept, as HandleStart keeps them, so Approve signs what the person was
// shown without fetching and checking it all again. They are kept off the pending list:
// the consent screen that asked for this preview is already showing it.
func (h *Handler) Preview(req StartLoginRequest) (*LoginPreviewResponse, error) {
	bundle, rel, preview, err := h.prepareLogin(req)
	if err != nil {
		return nil, err
	}
	h.storePendingUnlisted(req, bundle, rel)
	return preview, nil
}

// PreviewFetched is Preview for a challenge the caller has already fetched from
// {rp_session_url}/i/{session_token} (a scanned code's Ask is that challenge),
// so it is not fetched a second time. It is read as strictly and checked
// exactly as a fetched one is, and the challenge verified is then the very
// document the person is asked to approve.
func (h *Handler) PreviewFetched(req StartLoginRequest, challenge []byte) (*LoginPreviewResponse, error) {
	read, err := ReadChallengeBundle(challenge)
	if err != nil {
		return nil, err
	}
	bundle, rel, preview, err := h.prepareLoginFrom(req, &read)
	if err != nil {
		return nil, err
	}
	h.storePendingUnlisted(req, bundle, rel)
	return preview, nil
}

// Approve completes a login: prepare if not already pending, then sign the assertion and post
// it to the RP callback. Returns the RP's completion result.
func (h *Handler) Approve(req StartLoginRequest) (map[string]interface{}, error) {
	p, err := h.loadPending(req)
	if err != nil {
		bundle, rel, _, perr := h.prepareLogin(req)
		if perr != nil {
			return nil, perr
		}
		h.storePending(req, bundle, rel)
		p, err = h.loadPending(req)
		if err != nil {
			return nil, err
		}
	}
	return h.completeLogin(p)
}

// Decline drops a pending login session.
func (h *Handler) Decline(req StartLoginRequest) {
	h.Pending.Delete(req.SessionToken + "|" + req.RPSessionURL)
}
