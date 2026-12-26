package server

import (
	"context"
	"strings"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// aWatcherServiceThatRecords gives s an Activity log and a watcher service
// whose findings are written to it, with a standing watcher nobody answers for.
func aWatcherServiceThatRecords(t *testing.T) (*CoreServer, *watcher.Service) {
	t.Helper()
	s := witnessWithSeed(t, 1)
	s.logForTest(t, t.TempDir())
	ws := watcher.NewService(watcher.NewSQLiteStore(s.DataStore.(*store.SQLiteStore).DB()))
	if err := ws.Store.SetConfig("default_l2_url", "http://127.0.0.1:1/public/kel-digest"); err != nil {
		t.Fatal(err)
	}
	ws.OnEvent = s.recordWatcherFinding
	return s, ws
}

func checkedByTheWatcher(t *testing.T, ws *watcher.Service, l *signedlog.Log) *watcher.VerifyKelResult {
	t.Helper()
	signed, err := drivers.SignedMessagesFromRecords(l.Records())
	if err != nil {
		t.Fatal(err)
	}
	res, err := ws.VerifyKel(context.Background(), watcher.VerifyKelInput{
		AID: l.AID, KEL: withParsedFields(l.Records()), Signed: signed, SourceType: watcher.SourceOOBI})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A fork is one Activity row, which names the contested place, however many
// events follow it in the log that is shown. A fork at another place of the
// contact's log is another row.
func TestAForkShownWithEverMoreEventsIsOneActivityRow(t *testing.T) {
	s, ws := aWatcherServiceThatRecords(t)
	base := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")
	honest := base.Fork().Interact("second").Interact("third")
	if res := checkedByTheWatcher(t, ws, honest); !res.OK {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	rival := base.Fork().Interact("rival")
	for range 6 {
		if res := checkedByTheWatcher(t, ws, rival); !res.Blocked {
			t.Fatalf("the fork was not refused: %+v", res)
		}
		rival = rival.Interact("more")
	}
	rows := logged(t, s, "watcher.kel_duplicity_detected", honest.AID)
	if len(rows) != 1 || !strings.HasSuffix(rows[0].Reason, "(event 2)") {
		t.Fatalf("%d rows for one fork at place 2: %+v", len(rows), rows)
	}

	if res := checkedByTheWatcher(t, ws, base.Fork().Interact("second").Interact("other")); !res.Blocked {
		t.Fatalf("the second fork was not refused: %+v", res)
	}
	if rows := logged(t, s, "watcher.kel_duplicity_detected", honest.AID); len(rows) != 2 {
		t.Fatalf("%d rows for forks at two places, want 2", len(rows))
	}
}

// A finding that is in the Activity already is known again however many other
// findings about the contact came after it.
func TestAFindingIsKnownAgainAfterManyOthers(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	s.logForTest(t, s.DataDir)
	const others = 520
	for place := range others {
		s.recordWatcherFinding("kel_recovery_rotation_found", map[string]interface{}{"aid": "ECONTACT", "seq": place, "reason": "a rotation"})
	}
	n := len(findingsKept(t, s, "kel_recovery_rotation_found"))
	s.recordWatcherFinding("kel_recovery_rotation_found", map[string]interface{}{"aid": "ECONTACT", "seq": 0, "reason": "a rotation"})
	if after := len(findingsKept(t, s, "kel_recovery_rotation_found")); n != others || after != n {
		t.Fatalf("%d rows for %d findings, and %d after one was met again", n, others, after)
	}
}

// A contact whose log forks at one new place after another adds a bounded number
// of rows, and every one of its forks is refused all the same.
func TestForksAtManyPlacesAddABoundedNumberOfRows(t *testing.T) {
	s, ws := aWatcherServiceThatRecords(t)
	honest := signedlog.Incept(t, signedlog.NewKeys(t, 3))
	checkedByTheWatcher(t, ws, honest)
	for range 30 {
		rival := honest.Fork().Interact("rival")
		honest = honest.Interact("next")
		checkedByTheWatcher(t, ws, honest)
		if res := checkedByTheWatcher(t, ws, rival); !res.Blocked {
			t.Fatalf("a fork was not refused: %+v", res)
		}
	}
	if rows := logged(t, s, "watcher.kel_duplicity_detected", honest.AID); len(rows) != 20 {
		t.Fatalf("%d rows, want 20", len(rows))
	}
}

// A disagreement that proves nothing names no contested place, only how long
// the log shown was, so a bounded number of rows says so for one contact in a
// month. Another contact's are counted apart.
func TestDisagreementsAboutOneContactAddABoundedNumberOfRows(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	s.logForTest(t, s.DataDir)
	for tip := range 60 {
		s.recordWatcherFinding("kel_l3_escalation", map[string]interface{}{"aid": "ECONTACT", "seq": tip, "reason": "the standing watcher disagrees"})
	}
	if n := len(findingsKept(t, s, "kel_l3_escalation")); n != 20 {
		t.Fatalf("%d rows, want 20", n)
	}
	s.recordWatcherFinding("kel_l3_escalation", map[string]interface{}{"aid": "EANOTHER", "seq": 1, "reason": "the standing watcher disagrees"})
	if n := len(logged(t, s, "watcher.kel_l3_escalation", "EANOTHER")); n != 1 {
		t.Fatalf("%d rows for another contact, want 1", n)
	}
}

func findingsKept(t *testing.T, s *CoreServer, event string) (reasons []string) {
	t.Helper()
	rows, err := s.ActivityLog.DB().Query(`SELECT reason FROM invocation_log WHERE capability_id = ? AND correlation_id = 'ECONTACT'`, "watcher."+event)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			t.Fatal(err)
		}
		reasons = append(reasons, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return reasons
}
