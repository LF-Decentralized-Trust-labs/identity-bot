package asset

import "time"

// ChangeAsset changes the asset id as it is now: it is read, changed and saved
// with no other change in between, so none is lost. ErrNotFound says there is
// none. change alters only what it is for, and calls nothing that changes an
// asset itself.
func (h *Handler) ChangeAsset(id string, change func(a *Asset)) error {
	frontEndsMu.Lock()
	defer frontEndsMu.Unlock()
	a, ok, err := h.Store.GetAsset(id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	change(&a)
	a.UpdatedAt = time.Now().UTC()
	return h.Store.UpsertAsset(a)
}

// RemoveAwaitingApproval removes the asset id while it still waits for its
// approval, and says whether it did. One approved meanwhile stays.
func (h *Handler) RemoveAwaitingApproval(id string) (bool, error) {
	frontEndsMu.Lock()
	defer frontEndsMu.Unlock()
	a, ok, err := h.Store.GetAsset(id)
	if err != nil || !ok || !a.ApprovalPending {
		return false, err
	}
	if err := h.Store.DeleteAsset(id); err != nil {
		return false, err
	}
	return true, nil
}
