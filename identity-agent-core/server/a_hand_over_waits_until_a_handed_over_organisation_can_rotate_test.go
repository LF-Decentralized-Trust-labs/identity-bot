package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

// After a hand-over no device of this core makes or signs a rotation of the
// organisation, an interaction or a new machine key, so owners who hand over
// could change nothing more through their devices, not even revoke a
// credential. So a hand-over is refused when a ceremony is asked to start,
// with its own code, until a handed-over organisation can rotate again
// through its owners' devices (ADR-087 Amendment 6, "Limits"). Fails
// with the refusal switched off: the ceremony starts.
func TestAHandOverIsRefusedWhenAskedToStart(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	code, c, body := o.start(t, `{"invite":["C"],"threshold":1,"hand_over":true}`)
	var answer ErrorResponse
	_ = json.Unmarshal([]byte(body), &answer)
	if code != http.StatusConflict || c != nil || answer.Code != refusedAsAHandOverCannotStartYet {
		t.Fatalf("a hand-over was answered %d %s, want 409 %s", code, body, refusedAsAHandOverCannotStartYet)
	}
	ceremonyMu.Lock()
	left, _ := o.m.loadCeremony()
	ceremonyMu.Unlock()
	if left != nil {
		t.Fatalf("a refused hand-over left a ceremony behind: %+v", left)
	}
	// Any other change still starts.
	if code, c, body := o.start(t, `{"invite":["C"],"threshold":1}`); code != http.StatusOK || c == nil {
		t.Fatalf("bringing an owner in was refused: %d %s", code, body)
	}
}

// aHandOverMayStart lets a ceremony start a hand-over, and an owner's device
// sign one, for the rest of the test: for the tests of what a handed-over log does, which this core still
// reads, since owners signing outside these devices can make one.
func aHandOverMayStart(t *testing.T) {
	t.Helper()
	was := handOversAreBuilt
	handOversAreBuilt = true
	t.Cleanup(func() { handOversAreBuilt = was })
}
