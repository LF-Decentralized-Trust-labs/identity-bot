package watcher

import (
	"testing"
	"time"
)

// Two open alerts can share the presented digest but name different rivals, and
// the newer one is read first. A read-back must still return the alert that
// holds this fork's rival digest and evidence.
func TestTheReadBackIsTheAlertForThisFork(t *testing.T) {
	ws, _ := aFreshService(t)
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	mine, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{
		AID: "EThisFork", SequenceNum: 1, OurDigest: "ours", TheirDigest: "this rival", DetectedAt: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{
		AID: "EThisFork", SequenceNum: 1, OurDigest: "ours", TheirDigest: "another rival", DetectedAt: at.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	their := "this rival"
	id, alert, err := ws.recordDuplicity("EThisFork", 1, "ours", "", nil, &DigestResponse{Digest: &their}, "evidence")
	if err != nil {
		t.Fatal(err)
	}
	if alert == nil || id != mine || alert.TheirDigest != their {
		t.Fatalf("the read-back returned %+v (id %d), want the alert with this rival", alert, id)
	}
}
