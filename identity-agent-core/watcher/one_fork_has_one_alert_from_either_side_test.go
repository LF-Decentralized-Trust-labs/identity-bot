package watcher

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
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

// One alert stands for a fork met at several tips, so the standing watchers are
// asked at the place of the fork and not only at the tip that alert was raised
// at: a watcher that holds the other branch no further than there disagrees
// there, and the log kept first stays held until the owner resolves the alert.
func TestTheWatchersAreAskedAtThePlaceOfTheFork(t *testing.T) {
	base := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")
	honest := base.Fork().Interact("h2").Interact("h3").Interact("h4").Interact("h5")
	short := base.Fork().Interact("r2")
	long := short.Fork().Interact("r3").Interact("r4").Interact("r5")
	for name, met := range map[string][]*signedlog.Log{"longer first": {long, short}, "shorter first": {short, long}} {
		t.Run(name, func(t *testing.T) {
			ws, _ := migratedWatcher(t)
			verifying(t, ws, honest)
			for _, rival := range met {
				if res := verifying(t, ws, rival); !res.Duplicity() {
					t.Fatalf("a rival was not refused: %+v", res)
				}
			}
			one, other := newTestWatcherKey(1), newTestWatcherKey(9)
			agrees, holdsTheRival := aWatcherHolding(t, &one, honest), aWatcherHolding(t, &other, short)
			ws.L2 = clientTrusting(one, other)
			if err := setStanding(ws, agrees.URL, holdsTheRival.URL); err != nil {
				t.Fatal(err)
			}
			if res := verifying(t, ws, honest); res.OK {
				t.Fatalf("the log kept first came back %q with the fork open", res.OverallOutcome)
			}
			open := openDuplicityAlerts(t, ws, honest.AID)
			if len(open) != 1 {
				t.Fatalf("%d open alerts about one fork", len(open))
			}
			if err := ws.ResolveAlert(open[0].ID, "confirmed with them"); err != nil {
				t.Fatal(err)
			}
			if err := setStanding(ws, agrees.URL); err != nil {
				t.Fatal(err)
			}
			if res := verifying(t, ws, honest); !res.OK {
				t.Fatalf("resolving the alert left the identifier held: %+v", res)
			}
		})
	}
}

// The default watcher keeps a digest only at the tip it met. It has no answer at
// the place of the fork, and none is needed: what it matched covers the log
// below that tip.
func TestADefaultWatcherThatKeepsOnlyTheTipFreesTheLogItMatches(t *testing.T) {
	base := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")
	honest := base.Fork().Interact("h2").Interact("h3").Interact("h4")
	rival := base.Fork().Interact("r2").Interact("r3").Interact("r4")
	ws, _ := migratedWatcher(t)
	verifying(t, ws, honest)
	if res := verifying(t, ws, rival); !res.Duplicity() {
		t.Fatalf("the rival was not refused: %+v", res)
	}
	if res := verifying(t, ws, honest); res.OK {
		t.Fatalf("control: nothing holds the identifier: %+v", res)
	}
	trusted := newTestWatcherKey(1)
	url, serving := servedBy(t, &trusted, nil)
	d, err := witnessproto.KelDigestAtSeq(digestBasis(presenting(t, honest, SourceOOBI)), 4)
	if err != nil {
		t.Fatal(err)
	}
	seen(t, serving, honest.AID, 4, d)
	ws.L2 = clientTrusting(trusted)
	if err := setStanding(ws, url); err != nil {
		t.Fatal(err)
	}
	if res := verifying(t, ws, honest); !res.OK {
		t.Fatalf("the log the default watcher matched is still refused: %+v", res)
	}
}

// An open alert from before alerts held proof is given the first proof there is
// of its fork, from whichever side it comes, and stays the one alert.
func TestAnAlertWithoutProofIsGivenTheFirstProofOfItsFork(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		honest, rival := twoHistories(t)
		ws, _ := migratedWatcher(t)
		ours := verifying(t, ws, honest).Digest
		theirs, err := digestThrough(rival.Messages()[:2], rival.Messages()[2], 2)
		if err != nil {
			t.Fatal(err)
		}
		if reversed {
			ours, theirs = theirs, ours
		}
		id, err := ws.Store.InsertDuplicityAlert(DuplicityAlert{AID: honest.AID, SequenceNum: 2, OurDigest: ours, TheirDigest: theirs, DetectedAt: time.Now().Add(-time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		res := verifying(t, ws, rival)
		open := openDuplicityAlerts(t, ws, honest.AID)
		if len(open) != 1 || open[0].ID != id {
			t.Fatalf("reversed %v: the open alerts are %+v, want the one there was", reversed, open)
		}
		var ev Evidence
		if err := json.Unmarshal([]byte(open[0].Evidence), &ev); err != nil || ev.Reverify() != nil {
			t.Fatalf("reversed %v: the alert holds no proof that verifies: %q", reversed, open[0].Evidence)
		}
		if res.duplicityAlert == nil || *res.duplicityAlert != open[0] {
			t.Fatalf("reversed %v: the alert handed back is not the one stored", reversed)
		}
	}
}

// A fork a witness holds past the bound is not said to be kept, so whoever
// found it shows it again, and it is kept once there is room.
func TestAWitnessedForkPastTheBoundIsSaidNotToBeKept(t *testing.T) {
	ws, _ := migratedWatcher(t)
	f := &aForker{base: signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")}
	honest := f.another()
	verifying(t, ws, honest)
	for range maxOpenAlerts {
		verifying(t, ws, f.another())
	}
	hm, rm := honest.Messages(), f.another().Messages()
	if fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); !errors.Is(err, ErrForkNotKept) || fresh {
		t.Fatalf("a fork that was not kept was answered %v, %v", fresh, err)
	}
	if held := ws.heldFor(honest.AID); len(held) != 0 {
		t.Fatalf("%d alerts are held for a store that takes them", len(held))
	}
	if err := ws.ResolveAlert(openDuplicityAlerts(t, ws, honest.AID)[0].ID, "seen"); err != nil {
		t.Fatal(err)
	}
	if fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); err != nil || !fresh {
		t.Fatalf("with room for it, the fork was answered %v, %v", fresh, err)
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

// Another rival of the same log is another fork, with its own proof kept.
func TestAnotherRivalOfTheSameLogIsAnotherAlert(t *testing.T) {
	ws, _ := migratedWatcher(t)
	f := &aForker{base: signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("first")}
	held, b, c := f.another(), f.another(), f.another()
	hm := held.Messages()
	for i, rival := range []*signedlog.Log{b, c, b, c} {
		fresh, err := ws.RecordProvenFork(held.AID, hm[:2], hm[2], rival.Messages()[2], "BWitness")
		if err != nil || fresh != (i < 2) {
			t.Fatalf("fork %d was said to be new: %v, %v", i, fresh, err)
		}
	}
	if n := len(openDuplicityAlerts(t, ws, held.AID)); n != 2 {
		t.Fatalf("%d open alerts about two forks", n)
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
