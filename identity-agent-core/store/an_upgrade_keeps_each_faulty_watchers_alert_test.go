package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// Two faulty watchers answering the same digest can each have an open alert
// before migration 68 runs, in different seconds (the same second could not be
// stored before it). Neither step of that migration removes one: an alert
// about a watcher is identified by the watcher's address too, and the collapse
// to one open alert is about a contact's fork only. Afterwards a third watcher
// flagged in the same second as the first is stored beside it, and the same
// watcher again in that second is not.
func TestAnUpgradeKeepsEachFaultyWatchersAlert(t *testing.T) {
	db, err := sqlOpenForTest(filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := applyMigrationsUpTo(db, 66); err != nil {
		t.Fatal(err)
	}
	const insert = `
		INSERT OR IGNORE INTO duplicity_alerts
			(aid, sequence_num, our_digest, their_digest, source_url, detected_at, resolved, kind)
		VALUES ('EW', 1, 'o', 't', ?, ?, 0, 'watcher')`
	for i, url := range []string{"https://first-faulty", "https://second-faulty"} {
		if _, err := db.Exec(insert, url, fmt.Sprintf("2026-01-0%dT00:00:00Z", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := ApplyIdentityMigrations(db); err != nil {
		t.Fatal(err)
	}
	open := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(`
			SELECT COUNT(*) FROM duplicity_alerts
			 WHERE aid = 'EW' AND kind = 'watcher' AND COALESCE(resolved, 0) = 0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if kept := open(); kept != 2 {
		t.Fatalf("%d watcher alerts survived the upgrade, want both", kept)
	}

	if _, err := db.Exec(insert, "https://third-faulty", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if kept := open(); kept != 3 {
		t.Fatalf("%d watcher alerts after a third watcher was flagged in the first one's second, want 3", kept)
	}
	if _, err := db.Exec(insert, "https://third-faulty", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if kept := open(); kept != 3 {
		t.Fatalf("%d watcher alerts after the same watcher was flagged again in the same second, want 3", kept)
	}
}
