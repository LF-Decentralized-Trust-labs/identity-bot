package watcher

import (
	"context"
	"testing"
)

// A caller that has given up must not take the alert with it. The rival is
// presented with an already-cancelled context, and the honest log checked
// afterwards is still held rather than confirmed.
func TestACancelledCheckStillRecordsTheDuplicityAlertAndTheHonestLogStaysHeld(t *testing.T) {
	ws, _ := migratedWatcher(t)
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := ws.VerifyKel(ctx, presenting(t, rival, SourceOOBI))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Blocked || res.OK {
		t.Fatalf("a cancelled check accepted the rival log: %+v", res)
	}

	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	var open int
	for _, a := range alerts {
		if isDuplicity(a) && !a.Resolved {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("%d open duplicity alerts after a cancelled check, want one: %+v", open, alerts)
	}

	if again := verifying(t, ws, honest); !again.Blocked || again.OK {
		t.Fatalf("the honest log came back confirmed after a cancelled check: %+v", again)
	}
}
