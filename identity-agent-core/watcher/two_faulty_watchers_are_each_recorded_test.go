package watcher

import (
	"testing"
	"time"
)

// Each faulty watcher gets its own alert. Two watchers flagged in one check
// answer the same digest in the same second and differ only in where they are
// reached, so the address is part of what identifies an alert about a watcher,
// and an alert kept for one never stands in for the other. The clock is fixed:
// with one that moved between the two alerts, their times alone would keep
// them apart.
func TestTwoFaultyWatchersAreEachRecorded(t *testing.T) {
	trusted := newTestWatcherKey(1)
	honest, rival := twoHistories(t)
	corrupt := func(recs []map[string]interface{}) []map[string]interface{} {
		out := make([]map[string]interface{}, len(recs))
		for i, r := range recs {
			out[i] = map[string]interface{}{}
			for k, v := range r {
				out[i][k] = v
			}
		}
		out[len(out)-1]["cesr_signature"] = honest.Records()[1]["cesr_signature"]
		return out
	}
	first := aWatcherHolding(t, &trusted, rival)
	first.Alter = corrupt
	second := aWatcherHolding(t, &trusted, rival)
	second.Alter = corrupt

	ws := serviceAsking(t, trusted, first.URL, second.URL)
	fixed := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	ws.Now = func() time.Time { return fixed }
	res := verifying(t, ws, honest)
	if res.Blocked || !res.OK {
		t.Fatalf("the honest log was not accepted: %+v", res)
	}
	if len(res.FlaggedWatchers) != 2 {
		t.Fatalf("%d watchers were flagged, want both: %v", len(res.FlaggedWatchers), res.FlaggedWatchers)
	}

	alerts, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range alerts {
		if a.Kind == AlertKindWatcher && !a.Resolved {
			seen[a.SourceURL] = true
		}
	}
	if !seen[first.URL] || !seen[second.URL] {
		t.Fatalf("alerts were kept for %v, want both %s and %s", seen, first.URL, second.URL)
	}

	// Met again in the same second, each is the alert already kept.
	verifying(t, ws, honest)
	again, err := ws.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(alerts) {
		t.Fatalf("%d alerts after the same check again, want the same %d", len(again), len(alerts))
	}
}

// A write the store ignores is answered with the alert already kept about the
// same watcher, never with another watcher's alert that shares its values.
func TestAnAlertAboutAWatcherIsReadBackByThatWatchersAddress(t *testing.T) {
	ws, _ := aFreshService(t)
	at := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	about := func(url string) DuplicityAlert {
		return DuplicityAlert{
			AID: "EFlagged", SequenceNum: 1, OurDigest: "ours", TheirDigest: "theirs",
			SourceURL: url, DetectedAt: at, Kind: AlertKindWatcher,
		}
	}
	other, err := ws.Store.InsertDuplicityAlert(about("https://another-faulty"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := ws.Store.InsertDuplicityAlert(about("https://faulty"))
	if err != nil {
		t.Fatal(err)
	}
	if first == other {
		t.Fatal("two watchers flagged in one second share one alert")
	}
	again, err := ws.Store.InsertDuplicityAlert(about("https://faulty"))
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatalf("the same watcher flagged again was answered with alert %d, want its own %d (the other watcher's is %d)", again, first, other)
	}
}
