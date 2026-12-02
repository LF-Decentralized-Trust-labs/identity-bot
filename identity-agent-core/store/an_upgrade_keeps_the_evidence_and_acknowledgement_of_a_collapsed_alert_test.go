package store

import (
	"path/filepath"
	"testing"
)

// Before migration 68 two writers in different seconds could each store an
// open duplicity alert for one presented log and rival. The migration keeps
// the oldest. Here the oldest has no evidence and was never acknowledged, and
// the newer one has both: the row that survives must hold the evidence and
// the acknowledgement, and no acknowledgement may be left pointing at a row
// that is gone. Alerts that are not duplicates of it are untouched.
func TestAnUpgradeKeepsTheEvidenceAndAcknowledgementOfACollapsedAlert(t *testing.T) {
	db, err := sqlOpenForTest(filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := applyMigrationsUpTo(db, 66); err != nil {
		t.Fatal(err)
	}
	const insert = `
		INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, detected_at, resolved, kind, evidence_json)
		VALUES (?, ?, 1, 'o', ?, ?, ?, 'duplicity', ?)`
	for _, row := range []struct {
		id       int
		aid      string
		their    string
		at       string
		resolved int
		evidence string
	}{
		// One fork, three open rows: the oldest bare, the next two with evidence.
		{1, "EFork", "t", "2026-01-01T00:00:00Z", 0, ""},
		{2, "EFork", "t", "2026-01-01T00:00:01Z", 0, "the evidence"},
		{3, "EFork", "t", "2026-01-01T00:00:02Z", 0, "later evidence"},
		// The same fork, resolved earlier: not a duplicate of an open alert.
		{4, "EFork", "t", "2025-12-01T00:00:00Z", 1, "old evidence"},
		// The same presented log against another rival: its own open alert.
		{5, "EFork", "another rival", "2026-01-01T00:00:01Z", 0, "other evidence"},
		// Another identifier with one open alert, acknowledged.
		{6, "EOther", "t", "2026-01-01T00:00:00Z", 0, "its evidence"},
		// A fork whose oldest row has evidence, and was acknowledged after
		// the newer one was.
		{7, "ESeenTwice", "t", "2026-02-01T00:00:00Z", 0, "first evidence"},
		{8, "ESeenTwice", "t", "2026-02-01T00:00:01Z", 0, "second evidence"},
	} {
		if _, err := db.Exec(insert, row.id, row.aid, row.their, row.at, row.resolved, row.evidence); err != nil {
			t.Fatal(err)
		}
	}
	for id, at := range map[int]string{
		2: "2026-01-03T00:00:00Z",
		3: "2026-01-02T00:00:00Z",
		4: "2025-12-02T00:00:00Z",
		6: "2026-01-04T00:00:00Z",
		7: "2026-02-05T00:00:00Z",
		8: "2026-02-03T00:00:00Z",
	} {
		if _, err := db.Exec(`INSERT INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (?, ?)`, id, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyIdentityMigrations(db); err != nil {
		t.Fatal(err)
	}

	rows, err := db.Query(`
		SELECT d.id, d.evidence_json, COALESCE(d.resolved, 0),
		       COALESCE((SELECT acknowledged_at FROM watcher_alert_ack WHERE alert_id = d.id), '')
		  FROM duplicity_alerts d ORDER BY d.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type kept struct {
		evidence     string
		resolved     int
		acknowledged string
	}
	got := map[int]kept{}
	for rows.Next() {
		var id int
		var k kept
		if err := rows.Scan(&id, &k.evidence, &k.resolved, &k.acknowledged); err != nil {
			t.Fatal(err)
		}
		got[id] = k
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[int]kept{
		// The oldest open row, with the oldest evidence there was and the
		// earliest time the owner acknowledged any of the three.
		1: {"the evidence", 0, "2026-01-02T00:00:00Z"},
		4: {"old evidence", 1, "2025-12-02T00:00:00Z"},
		5: {"other evidence", 0, ""},
		6: {"its evidence", 0, "2026-01-04T00:00:00Z"},
		// Its own evidence stays, and the first time the owner saw it stands.
		7: {"first evidence", 0, "2026-02-03T00:00:00Z"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d alerts after the upgrade, want %d: %+v", len(got), len(want), got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("alert %d after the upgrade is %+v, want %+v", id, got[id], w)
		}
	}

	var orphans int
	if err := db.QueryRow(`
		SELECT COUNT(*) FROM watcher_alert_ack
		 WHERE alert_id NOT IN (SELECT id FROM duplicity_alerts)`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Fatalf("%d acknowledgements point at an alert the upgrade removed", orphans)
	}
}
