package server

import (
	"net/http"
	"testing"
	"time"

	"identity-agent-core/asset"
)

// setMeanwhile sets who may sign in to the asset id while other runs: other
// starts after the asset was read, and the setting is saved once other is done
// or has clearly had to wait.
func setMeanwhile(t *testing.T, s *CoreServer, id string, other func()) {
	t.Helper()
	done := make(chan struct{})
	if err := s.assetHandler.ChangeAsset(id, func(a *asset.Asset) {
		go func() { defer close(done); other() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		a.Policy.Mode = asset.EnrollmentOpen
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the other change never came through")
	}
}

// Fails if an approval saves the asset as it was read before the device signed,
// or saves it without waiting for a change under way: the AI agent is let act,
// and what was set meanwhile is kept.
func TestAnApprovalKeepsWhatWasSetMeanwhile(t *testing.T) {
	e, a, _ := delegationWorld(t)
	req := waiting(t, e.s)[0]
	setMeanwhile(t, e.s, a.ID, func() {
		if rec := fulfil(t, e.s, req, e.seed); rec.Code != http.StatusOK {
			t.Errorf("the device's signature: %d %s", rec.Code, rec.Body)
		}
	})
	if got, _, _ := e.s.assetHandler.Store.GetAsset(a.ID); got.ApprovalPending || got.Policy.Mode != asset.EnrollmentOpen {
		t.Fatalf("waiting %v, who may sign in %q", got.ApprovalPending, got.Policy.Mode)
	}
}

// Fails if sending an identity back to wait for its approval saves it as it was
// read before: it waits, and what was set meanwhile is kept.
func TestAnApprovalAskedForAgainKeepsWhatWasSetMeanwhile(t *testing.T) {
	s, id, _, _, _ := discardWorld(t)
	a, _, _ := s.assetHandler.Store.GetAsset(id)
	setMeanwhile(t, s, id, func() {
		s.askForDiscardedApprovals(a.DelegatorAID, []map[string]interface{}{{"i": a.PairwiseAID, "s": "0"}}, &discardedUnsignedEvents{}, false)
	})
	if got, _, _ := s.assetHandler.Store.GetAsset(id); !got.ApprovalPending || got.Policy.Mode != asset.EnrollmentOpen {
		t.Fatalf("waiting %v, who may sign in %q", got.ApprovalPending, got.Policy.Mode)
	}
}
