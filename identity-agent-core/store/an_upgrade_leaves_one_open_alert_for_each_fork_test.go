package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// evidenceNaming is evidence that names the two events of a fork, as far as the store
// reads it. note tells two proofs of one fork apart.
func evidenceNaming(place int, held, rival, note string) string {
	return fmt.Sprintf(`{"kind":"duplicity","sequence_number":%d,"watcher":%q,"events":[{"role":"held","said":%q},{"role":"rival","said":%q}]}`,
		place, note, held, rival)
}

type storedAlert struct {
	id           int
	aid          string
	seq          int
	our, their   string
	at           string
	resolved     int
	kind         string
	evidence     string
	acknowledged string
}

func insertAlerts(t *testing.T, db *sql.DB, alerts []storedAlert) {
	t.Helper()
	for _, a := range alerts {
		if a.kind == "" {
			a.kind = "duplicity"
		}
		if _, err := db.Exec(`INSERT INTO duplicity_alerts
			(id, aid, sequence_num, our_digest, their_digest, detected_at, resolved, kind, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.id, a.aid, a.seq, a.our, a.their, a.at, a.resolved, a.kind, a.evidence); err != nil {
			t.Fatalf("alert %d: %v", a.id, err)
		}
		if a.acknowledged != "" {
			if _, err := db.Exec(`INSERT INTO watcher_alert_ack (alert_id, acknowledged_at) VALUES (?, ?)`, a.id, a.acknowledged); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// alertsIn is every alert stored, as "id evidence-or-dash acknowledged".
func alertsIn(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT d.id, d.evidence_json, COALESCE(d.resolved, 0), COALESCE((SELECT acknowledged_at FROM watcher_alert_ack WHERE alert_id = d.id), '')
		FROM duplicity_alerts d ORDER BY d.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, resolved int
		var evidence, acknowledged string
		if err := rows.Scan(&id, &evidence, &resolved, &acknowledged); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d proof=%v resolved=%d %s", id, evidence != "", resolved, acknowledged)))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

// A store that already holds several open alerts about one fork upgrades to one
// for each fork: the oldest with proof, unchanged, with the earliest time the
// owner acknowledged any of them. Everything else is left as it is, and running
// the migration again changes nothing.
func TestAnUpgradeLeavesOneOpenAlertForEachFork(t *testing.T) {
	db, err := sqlOpenForTest(filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := applyMigrationsUpTo(db, 73); err != nil {
		t.Fatal(err)
	}
	ab, ba := evidenceNaming(2, "A2", "B2", ""), evidenceNaming(2, "B2", "A2", "")
	insertAlerts(t, db, []storedAlert{
		// One fork from both sides, from a longer log, and once before alerts
		// held proof. The oldest with proof has the highest number, as after a
		// restore. Two were acknowledged.
		{id: 1, aid: "EFork", seq: 2, our: "a", their: "b", at: "2026-01-01T00:00:00Z", acknowledged: "2026-01-09T00:00:00Z"},
		{id: 2, aid: "EFork", seq: 2, our: "b", their: "a", at: "2026-01-04T00:00:00Z", evidence: ba, acknowledged: "2026-01-08T00:00:00Z"},
		{id: 3, aid: "EFork", seq: 5, our: "longer", their: "", at: "2026-01-03T00:00:00Z", evidence: ba},
		{id: 4, aid: "EFork", seq: 2, our: "a", their: "b", at: "2026-01-02T00:00:00Z", evidence: ab, kind: "watcher"},
		{id: 5, aid: "EFork", seq: 2, our: "a", their: "c", at: "2026-01-05T00:00:00Z", evidence: evidenceNaming(2, "A2", "C2", "")},
		{id: 6, aid: "EFork", seq: 2, our: "a", their: "b", at: "2025-12-01T00:00:00Z", evidence: ab, resolved: 1, acknowledged: "2025-12-02T00:00:00Z"},
		{id: 7, aid: "EFork", seq: 6, our: "longest", their: "", at: "2026-01-02T00:00:00Z", evidence: ab},
		// The same events under another identifier, and at another place.
		{id: 8, aid: "EOther", seq: 2, our: "a", their: "b", at: "2026-01-06T00:00:00Z", evidence: ab},
		{id: 9, aid: "EOther", seq: 2, our: "x", their: "y", at: "2026-01-06T00:00:00Z", evidence: evidenceNaming(1, "A2", "B2", "")},
		// Both sides from before alerts held proof, or with proof that names no
		// events or does not read.
		{id: 10, aid: "EOld", seq: 1, our: "a", their: "b", at: "2026-01-01T00:00:00Z"},
		{id: 11, aid: "EOld", seq: 1, our: "b", their: "a", at: "2026-01-02T00:00:00Z", evidence: `{"kind":"duplicity","sequence_number":1}`},
		{id: 12, aid: "EOld", seq: 3, our: "a", their: "b", at: "2026-01-02T00:00:00Z", evidence: `not json`},
		{id: 13, aid: "EOld", seq: 4, our: "a", their: "", at: "2026-01-02T00:00:00Z", evidence: `[]`},
		{id: 14, aid: "EOld", seq: 4, our: "b", their: "", at: "2026-01-02T00:00:00Z"},
	})
	want := strings.Join([]string{
		"4 proof=true resolved=0",
		"5 proof=true resolved=0",
		"6 proof=true resolved=1 2025-12-02T00:00:00Z",
		"7 proof=true resolved=0 2026-01-08T00:00:00Z",
		"8 proof=true resolved=0",
		"9 proof=true resolved=0",
		"11 proof=true resolved=0",
		"12 proof=true resolved=0",
		"13 proof=true resolved=0",
		"14 proof=false resolved=0",
	}, "\n")
	if err := ApplyIdentityMigrations(db); err != nil {
		t.Fatal(err)
	}
	if got := alertsIn(t, db); got != want {
		t.Fatalf("after the upgrade:\n%s\nwant:\n%s", got, want)
	}
	if err := ReapplyIdentityMigration(db, 74); err != nil {
		t.Fatal(err)
	}
	if got := alertsIn(t, db); got != want {
		t.Fatalf("after the migration ran again:\n%s\nwant:\n%s", got, want)
	}

	// From here the store itself keeps one open alert for a fork.
	res, err := db.Exec(`INSERT OR IGNORE INTO duplicity_alerts (aid, sequence_num, our_digest, their_digest, detected_at, kind, evidence_json)
		VALUES ('EFork', 9, 'z', '', '2026-03-01T00:00:00Z', 'duplicity', ?)`, ba)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 0 {
		t.Fatal("a second open alert about one fork was stored")
	}
}

// A migration writes its SQL out for itself, and never changes. What the store
// asks for one fork's alert by has to stay the expression its index is on.
func TestTheOpenForkIndexIsOnTheForkKey(t *testing.T) {
	_, s := openStore(t)
	var ddl string
	if err := s.db.QueryRow(`SELECT sql FROM sqlite_master WHERE name = 'idx_duplicity_alerts_open_fork'`).Scan(&ddl); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ddl, "aid, ("+ForkKeySQL("")+")") {
		t.Fatalf("the index is not on ForkKeySQL:\n%s", ddl)
	}
}
