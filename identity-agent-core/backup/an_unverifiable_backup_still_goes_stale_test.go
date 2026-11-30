package backup

import (
	"testing"
	"time"
)

// A machine with owners never verifies what it sends, since nothing on it
// opens it. Its health still goes red when the last copy off the device is
// old, and reads yellow, unverified, while it is fresh.
func TestAnUnverifiableBackupStillGoesStale(t *testing.T) {
	dests := []Destination{{ID: "d", Type: DestPairedAgent, Enabled: true, PairedURL: "https://elsewhere.example", Elsewhere: true}}
	sent := func(ago time.Duration) []HistoryEntry {
		return []HistoryEntry{{
			Timestamp: time.Now().Add(-ago).UTC().Format(time.RFC3339),
			Success:   true, OffDevice: true, SelfSufficient: true, Verified: false,
		}}
	}

	stale := FactsFrom(sent(80*time.Hour), dests, t.TempDir(), 0)
	if stale.Health != "red" {
		t.Fatalf("a copy 80 hours old, never verified, reads %s", stale.Health)
	}
	fresh := FactsFrom(sent(time.Hour), dests, t.TempDir(), 0)
	if fresh.Health != "yellow" || fresh.LastVerifiedAt != "" {
		t.Fatalf("a fresh unverified copy reads %s (verified at %q)", fresh.Health, fresh.LastVerifiedAt)
	}
}
