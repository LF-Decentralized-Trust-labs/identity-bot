package watcher

import (
	"context"
	"testing"
	"time"
)

// flagFaulty runs before recordDuplicity, and a watcher alert about the one
// watcher that also answers with the held log's digest has the same identity as
// the duplicity alert. The kind must keep them apart, or the duplicity insert
// is ignored, and with no duplicity alert open nothing holds the identifier at
// its next check.
func TestAWatcherAlertWithTheSameValuesDoesNotHideTheDuplicityAlert(t *testing.T) {
	trusted := newTestWatcherKey(1)
	honest, rival := twoHistories(t)
	w := aWatcherHolding(t, &trusted, honest)
	// The watcher answers with the held log's digest, but shows a log whose
	// signature does not hold up: it is flagged, and the log is also a fork of
	// this Identity Agent's own record.
	w.Alter = func(recs []map[string]interface{}) []map[string]interface{} {
		out := make([]map[string]interface{}, len(recs))
		for i, r := range recs {
			out[i] = map[string]interface{}{}
			for k, v := range r {
				out[i][k] = v
			}
		}
		out[2]["cesr_signature"] = rival.Records()[2]["cesr_signature"]
		return out
	}

	ws, _ := migratedWatcher(t)
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ws.Now = func() time.Time { return fixed }
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	ws.L2 = clientTrusting(trusted)
	if err := setStanding(ws, w.URL); err != nil {
		t.Fatal(err)
	}

	res, err := ws.VerifyKel(context.Background(), presenting(t, rival, SourceOOBI))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Blocked {
		t.Fatalf("the rival log was not refused: %+v", res)
	}
	if res.duplicityAlert == nil || !isDuplicity(*res.duplicityAlert) {
		t.Fatalf("the caller was not told a duplicity alert was kept: %+v", res.duplicityAlert)
	}
	if !ws.openAlertFor(honest.AID, 2, res.Digest) {
		t.Fatal("the duplicity alert was silently lost")
	}
	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	var duplicity, watcher int
	for _, a := range alerts {
		switch a.Kind {
		case AlertKindDuplicity:
			duplicity++
		case AlertKindWatcher:
			watcher++
		}
	}
	if duplicity != 1 || watcher != 1 {
		t.Fatalf("kept %d duplicity and %d watcher alerts, want one of each: %+v", duplicity, watcher, alerts)
	}
}
