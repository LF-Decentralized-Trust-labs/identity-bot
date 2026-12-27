package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The owner approves a computer they are only borrowing from their own device:
// a signed request that names no end, as the client in packages/agent_client
// sends it. Every other test of a borrowed machine asks from the Identity
// Agent's own computer, where no signed request is checked.
func TestAnOwnersDeviceApprovesABorrowedMachine(t *testing.T) {
	inAWeek := time.Now().UTC().Add(7 * 24 * time.Hour)
	for name, expiresAt := range map[string]string{
		"with no end named":            "",
		"until a whole second":         inAWeek.Truncate(time.Second).Format(time.RFC3339),
		"until a moment in the second": inAWeek.Truncate(time.Second).Add(123456 * time.Microsecond).Format("2006-01-02T15:04:05.000000Z"),
	} {
		t.Run(name, func(t *testing.T) {
			w := aStreamWorld(t)
			machine := grantFor(6, GradeScoped)
			asked := map[string]string{"controller_aid": machine.ControllerAID, "public_key": machine.PublicKey, "label": "At the library", "grade": "scoped",
				"approval_note": "locked", "agent_aid": w.s.thisIdentityAgentsIdentifier()}
			latest := time.Now().UTC().Add(maxScopedGrantLifetime + time.Minute)
			if expiresAt != "" {
				asked["expires_at"] = expiresAt
				latest = inAWeek
			}
			body, _ := json.Marshal(asked)
			rec := httptest.NewRecorder()
			w.s.router.ServeHTTP(rec, signedFor(t, w.s.thisIdentityAgentsIdentifier(), http.MethodPost, "/api/controllers", string(body), rootDeviceSeeds[t.Name()], time.Now()))
			if rec.Code != http.StatusOK {
				t.Fatalf("the owner's approval was answered %d: %s", rec.Code, rec.Body)
			}
			g, live, err := w.s.controllers().Live(machine.ControllerAID, time.Now().UTC())
			if err != nil || !live {
				t.Fatalf("the machine may not act (%v)", err)
			}
			if err := w.s.thisMachinesGrantStands(g); err != nil {
				t.Fatalf("its grant does not stand: %v", err)
			}
			if g.ExpiresAt.Before(latest.Add(-2*time.Minute)) || g.ExpiresAt.After(latest) {
				t.Fatalf("it ends at %v, want %v", g.ExpiresAt, latest)
			}
		})
	}
}
