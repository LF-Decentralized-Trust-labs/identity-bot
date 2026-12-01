package store

import "testing"

// A resolved watcher alert in a backup shares its five identity values with an
// open duplicity alert here, because migration 68 made the kind part of the
// identity. The backup must not resolve the duplicity alert, nor carry the
// watcher's acknowledgement onto it.
func TestARestoredWatcherAlertDoesNotResolveTheDuplicityAlert(t *testing.T) {
	_, from := openStore(t)
	if _, err := from.db.Exec(`
		INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, source_url, detected_at, resolved, resolution_note, kind)
		VALUES (1, 'AL', 1, 'o', 't', 'https://faulty', '2026-01-01T00:00:00Z', 1, 'the watcher was fixed', 'watcher')`); err != nil {
		t.Fatal(err)
	}
	if _, err := from.db.Exec(
		`INSERT INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (1, '2026-01-02T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)

	_, into := openStore(t)
	if _, err := into.db.Exec(`
		INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, detected_at, resolved, kind)
		VALUES (1, 'AL', 1, 'o', 't', '2026-01-01T00:00:00Z', 0, 'duplicity')`); err != nil {
		t.Fatal(err)
	}
	if err := into.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}

	var resolved int
	var note string
	if err := into.db.QueryRow(`
		SELECT resolved, COALESCE(resolution_note, '') FROM duplicity_alerts
		 WHERE aid = 'AL' AND kind = 'duplicity'`).Scan(&resolved, &note); err != nil {
		t.Fatal(err)
	}
	if resolved != 0 || note != "" {
		t.Fatalf("the restored watcher alert resolved the duplicity alert: resolved=%d note=%q", resolved, note)
	}

	var acknowledged int
	if err := into.db.QueryRow(`
		SELECT COUNT(*) FROM watcher_alert_ack a
		  JOIN duplicity_alerts d ON d.id = a.alert_id
		 WHERE d.aid = 'AL' AND d.kind = 'duplicity'`).Scan(&acknowledged); err != nil {
		t.Fatal(err)
	}
	if acknowledged != 0 {
		t.Fatal("the restored watcher acknowledgement landed on the duplicity alert")
	}

	var watchers int
	if err := into.db.QueryRow(`
		SELECT COUNT(*) FROM duplicity_alerts
		 WHERE aid = 'AL' AND kind = 'watcher' AND source_url = 'https://faulty'`).Scan(&watchers); err != nil {
		t.Fatal(err)
	}
	if watchers != 1 {
		t.Fatalf("%d watcher alerts after the restore, want the one from the backup", watchers)
	}
}

// Two watchers flagged in one check have alerts that differ only in the
// watcher's address. A backup in which one of them was resolved and
// acknowledged must not resolve or acknowledge the other's alert here, and the
// alert only the backup has is added beside it.
func TestARestoredWatcherAlertDoesNotResolveAnotherWatchersAlert(t *testing.T) {
	_, from := openStore(t)
	if _, err := from.db.Exec(`
		INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, source_url, detected_at, resolved, resolution_note, kind)
		VALUES (1, 'AW', 1, 'o', 't', 'https://first-faulty', '2026-01-01T00:00:00Z', 1, 'the first watcher was fixed', 'watcher')`); err != nil {
		t.Fatal(err)
	}
	if _, err := from.db.Exec(
		`INSERT INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (1, '2026-01-02T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)

	_, into := openStore(t)
	if _, err := into.db.Exec(`
		INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, source_url, detected_at, resolved, kind)
		VALUES (1, 'AW', 1, 'o', 't', 'https://second-faulty', '2026-01-01T00:00:00Z', 0, 'watcher')`); err != nil {
		t.Fatal(err)
	}
	if err := into.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}

	state := func(url string) (resolved, acknowledged int) {
		t.Helper()
		if err := into.db.QueryRow(`
			SELECT COALESCE(d.resolved, 0),
			       (SELECT COUNT(*) FROM watcher_alert_ack a WHERE a.alert_id = d.id)
			  FROM duplicity_alerts d
			 WHERE d.aid = 'AW' AND d.kind = 'watcher' AND d.source_url = ?`, url).Scan(&resolved, &acknowledged); err != nil {
			t.Fatalf("the alert about %s: %v", url, err)
		}
		return resolved, acknowledged
	}
	if resolved, acknowledged := state("https://second-faulty"); resolved != 0 || acknowledged != 0 {
		t.Fatalf("the backup's alert about another watcher changed this one: resolved=%d acknowledged=%d", resolved, acknowledged)
	}
	if resolved, acknowledged := state("https://first-faulty"); resolved != 1 || acknowledged != 1 {
		t.Fatalf("the backup's own alert arrived as resolved=%d acknowledged=%d, want both", resolved, acknowledged)
	}
}
