package watcher

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/store"
)

// One fork is met from both of its logs: the log presented first is shown
// forked by a standing watcher that holds the other, and the other is then
// presented and shown forked by the log kept. That is one alert, also where one
// log is longer than the other, and resolving it frees the identifier.
func TestOneForkMetFromBothSidesIsOneAlert(t *testing.T) {
	for _, longer := range []int{0, 2} {
		t.Run(fmt.Sprintf("the rival %d events longer", longer), func(t *testing.T) {
			honest, rival := twoHistories(t)
			for range longer {
				rival.Interact("more")
			}
			trusted := newTestWatcherKey(1)
			ws, _ := migratedWatcher(t)
			ws.L2 = clientTrusting(trusted)
			if err := setStanding(ws, aWatcherHolding(t, &trusted, rival).URL); err != nil {
				t.Fatal(err)
			}
			if res := verifying(t, ws, honest); !res.Duplicity() {
				t.Fatalf("the watcher's rival did not refuse the log: %+v", res)
			}
			if res := verifying(t, ws, rival); !res.Duplicity() {
				t.Fatalf("the kept log did not refuse the rival: %+v", res)
			}
			hm, rm := honest.Messages(), rival.Messages()
			if fresh, err := ws.RecordProvenFork(honest.AID, rm[:2], rm[2], hm[2], "BWitness"); err != nil || fresh {
				t.Fatalf("a witness of the rival log was told the fork is new: %v %v", fresh, err)
			}
			open := openDuplicityAlerts(t, ws, honest.AID)
			if len(open) != 1 {
				t.Fatalf("%d open alerts about one fork", len(open))
			}
			if err := ws.ResolveAlert(open[0].ID, "confirmed with them"); err != nil {
				t.Fatal(err)
			}
			if err := setStanding(ws, deadWatcherURL); err != nil {
				t.Fatal(err)
			}
			if res := verifying(t, ws, honest); !res.OK {
				t.Fatalf("resolving the one alert left the identifier held: %+v", res)
			}
		})
	}
}

// The service's rule for one fork and the store's are one rule: over pairs of
// alerts with real proof, without names in it, and without any, sameFork agrees
// with store.ForkKeySQL wherever both name the events or neither does.
func TestTheServiceAndTheStoreAgreeOnWhatOneForkIs(t *testing.T) {
	_, db := migratedWatcher(t)
	base := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")
	logs := []*signedlog.Log{base.Fork().Interact("a"), base.Fork().Interact("b"), base.Fork().Interact("c")}
	var alerts []DuplicityAlert
	for i := range logs {
		for j := range logs {
			if i == j {
				continue
			}
			p := judgeWatcherLog(base.AID, logs[i].Messages(), &WatcherLog{Messages: logs[j].Messages()})
			if p.Kind != proofFork {
				t.Fatalf("control: not a fork: %+v", p)
			}
			alerts = append(alerts, DuplicityAlert{SequenceNum: 2, OurDigest: fmt.Sprint("log", i), TheirDigest: fmt.Sprint("log", j), Evidence: p.Evidence.json()})
		}
	}
	for _, d := range [][2]string{{"x", "y"}, {"y", "x"}, {"x", ""}, {"y", ""}} {
		alerts = append(alerts, DuplicityAlert{SequenceNum: 2, OurDigest: d[0], TheirDigest: d[1]},
			DuplicityAlert{SequenceNum: 3, OurDigest: d[0], TheirDigest: d[1], Evidence: "not json"})
	}
	key := func(a DuplicityAlert) (k string) {
		t.Helper()
		if err := db.QueryRow(`WITH a (sequence_num, our_digest, their_digest, evidence_json) AS (VALUES (?, ?, ?, ?)) SELECT `+store.ForkKeySQL("a.")+` FROM a`,
			a.SequenceNum, a.OurDigest, a.TheirDigest, a.Evidence).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	same := 0
	for _, a := range alerts {
		for _, b := range alerts {
			if got, want := sameFork(a, b), key(a) == key(b); got != want {
				t.Errorf("sameFork is %v and the store's key %v for %+v and %+v", got, want, a, b)
			} else if got {
				same++
			}
		}
	}
	if same <= len(alerts) {
		t.Fatal("no two alerts here are about one fork, so nothing was compared")
	}
}

// aForker is one identity whose holder signs one second event after another.
type aForker struct {
	base *signedlog.Log
	n    int
}

func (f *aForker) another() *signedlog.Log {
	f.n++
	return f.base.Fork().Interact(fmt.Sprint("rival ", f.n))
}

// Whoever can sign one second event can sign any number. A bounded number of
// alerts is kept, the first ones, and every rival is refused all the same.
func TestTheOpenAlertsKeptAboutOneIdentityAreBounded(t *testing.T) {
	ws, db := migratedWatcher(t)
	var ticks int
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ws.Now = func() time.Time { ticks++; return at.Add(time.Duration(ticks) * time.Second) }
	f := &aForker{base: signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")}
	honest := f.another()
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	// Two alerts from before alerts held proof take no proof's place.
	for _, d := range []string{"old one", "old two"} {
		if _, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{AID: honest.AID, SequenceNum: 1, OurDigest: d, DetectedAt: at.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	var first string
	for i := range 3 * maxOpenAlerts {
		res := verifying(t, ws, f.another())
		if !res.Duplicity() || res.duplicityAlert == nil {
			t.Fatalf("rival %d was not refused with the alert that stands: %+v", i, res)
		}
		if i == 0 {
			first = res.duplicityAlert.Evidence
		}
	}
	open := openDuplicityAlerts(t, ws, honest.AID)
	if len(open) != maxOpenAlerts+2 {
		t.Fatalf("%d open alerts are kept, want %d with proof and the 2 old ones", len(open), maxOpenAlerts)
	}
	if got := open[len(open)-3].Evidence; got != first {
		t.Fatal("the first proof is not among the alerts kept")
	}
	if res := verifying(t, ws, honest); res.OK {
		t.Fatalf("the identifier is not held: %+v", res)
	}

	// Resolving one makes room, for a rival met after that.
	if err := ws.ResolveAlert(open[0].ID, "seen"); err != nil {
		t.Fatal(err)
	}
	verifying(t, ws, f.another())
	verifying(t, ws, f.another())
	if n := len(openDuplicityAlerts(t, ws, honest.AID)); n != maxOpenAlerts+2 {
		t.Fatalf("%d open alerts after one was resolved and two rivals were met", n)
	}
	countStored(t, db, honest.AID, maxOpenAlerts+3)
}

// One watcher's answers fill no more than their own share.
func TestTheOpenAlertsAboutOneWatcherAreBounded(t *testing.T) {
	ws, db := migratedWatcher(t)
	flag := func(url string, seq int) {
		their := fmt.Sprint("digest ", seq)
		ws.flagWatcher(t.Context(), "EFlagged", seq, "ours", standingAnswer{w: StandingWatcher{URL: url}, resp: &DigestResponse{Digest: &their}}, "why", FaultLogDoesNotVerify, false)
	}
	for seq := range 3 * maxOpenAlerts {
		flag("https://one", seq)
	}
	flag("https://another", 1)
	countStored(t, db, "EFlagged", maxOpenAlerts+1)
}

func countStored(t *testing.T, db *sql.DB, aid string, want int) {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM duplicity_alerts WHERE aid = ?`, aid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != want {
		t.Fatalf("%d alerts are stored about %s, want %d", n, aid, want)
	}
}
