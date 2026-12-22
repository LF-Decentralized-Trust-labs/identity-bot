package store

import (
	"fmt"
	"strings"
	"testing"
)

// A restore puts a backup's alerts beside the ones here. One fork has one open
// alert, so what is carried is by the fork, not by when each side found it.
func TestARestoreMergesTheAlertsAboutOneFork(t *testing.T) {
	ab, ba := evidenceNaming(2, "A2", "B2", ""), evidenceNaming(2, "B2", "A2", "the backup's")
	here := storedAlert{id: 1, aid: "EFork", seq: 2, our: "a", their: "b", at: "2026-01-10T00:00:00Z", evidence: ab}
	theirs := storedAlert{id: 40, aid: "EFork", seq: 4, our: "longer", their: "", at: "2026-01-02T00:00:00Z", evidence: ba}
	bare := storedAlert{id: 9, aid: "EFork", seq: 2, our: "b", their: "a", at: "2026-01-01T00:00:00Z"}
	bareOther := storedAlert{id: 9, aid: "EFork", seq: 2, our: "a", their: "b", at: "2026-01-01T00:00:00Z"}
	proven := bare
	proven.evidence = ab
	at2 := func(a storedAlert) storedAlert { a.at = "2026-01-02T00:00:00Z"; return a }
	later := func(a storedAlert) storedAlert { a.at = "2026-01-13T00:00:00Z"; return a }
	at3 := func(a storedAlert) storedAlert { a.seq = 3; return a }
	against := func(a storedAlert, their string) storedAlert { a.their = their; return a }
	unnamed := at2(bareOther)
	unnamed.evidence = `{"kind":"duplicity","sequence_number":2}`
	with := func(a storedAlert, resolved int, acknowledged string) storedAlert {
		a.resolved, a.acknowledged = resolved, acknowledged
		return a
	}
	for _, tc := range []struct {
		name         string
		here, backup []storedAlert
		want         string
	}{
		{"open on both sides, seen before the backup",
			[]storedAlert{here}, []storedAlert{with(theirs, 0, "2026-01-03T00:00:00Z")},
			"1 proof=true resolved=0 2026-01-03T00:00:00Z"},
		{"open on both sides, seen on both: the time here stands",
			[]storedAlert{with(here, 0, "2026-01-11T00:00:00Z")}, []storedAlert{with(theirs, 0, "2026-01-03T00:00:00Z")},
			"1 proof=true resolved=0 2026-01-11T00:00:00Z"},
		{"resolved in the backup and met again here: not seen, still open",
			[]storedAlert{here}, []storedAlert{with(theirs, 1, "2026-01-03T00:00:00Z")},
			"1 proof=true resolved=0\n2 proof=true resolved=1 2026-01-03T00:00:00Z"},
		{"seen in the backup, then resolved and met again here: not seen",
			[]storedAlert{with(theirs, 1, "2026-01-03T00:00:00Z"), with(here, 0, "")}, []storedAlert{with(theirs, 0, "2026-01-03T00:00:00Z")},
			"1 proof=true resolved=0\n40 proof=true resolved=1 2026-01-03T00:00:00Z"},
		{"without proof in the backup and seen, then resolved and met again here with proof: not seen",
			[]storedAlert{with(bare, 1, ""), here}, []storedAlert{with(bareOther, 0, "2026-01-02T00:00:00Z")},
			"1 proof=true resolved=0\n9 proof=false resolved=1"},
		{"one alert, with proof only in the backup: given it",
			[]storedAlert{bare}, []storedAlert{with(proven, 0, "")},
			"9 proof=true resolved=0"},
		{"one alert, given proof here, and resolved without it in the backup: open",
			[]storedAlert{with(proven, 0, "")}, []storedAlert{with(bare, 1, "2026-01-10T00:00:00Z")},
			"9 proof=true resolved=0"},
		{"one alert, resolved here without proof, and open with it in the backup: open, not seen",
			[]storedAlert{with(bare, 1, "2026-01-10T00:00:00Z")}, []storedAlert{with(proven, 0, "")},
			"9 proof=true resolved=0"},
		{"the same, and the fork is open here with proof already: that one stands",
			[]storedAlert{with(bare, 1, "2026-01-10T00:00:00Z"), here}, []storedAlert{with(proven, 0, "")},
			"1 proof=true resolved=0\n9 proof=true resolved=1 2026-01-10T00:00:00Z"},
		{"one alert, open here without proof, and resolved with it in the backup: resolved, with proof",
			[]storedAlert{bare}, []storedAlert{with(proven, 1, "")},
			"9 proof=true resolved=1"},
		{"two of one fork: resolved here without proof and open with it, and the other way round in the backup: open",
			[]storedAlert{with(bare, 1, ""), theirs}, []storedAlert{with(proven, 0, ""), with(theirs, 1, "")},
			"9 proof=true resolved=0\n40 proof=true resolved=1"},
		{"resolved here without proof, and open with proof in the backup: open",
			[]storedAlert{with(bare, 1, "2026-01-10T00:00:00Z")}, []storedAlert{at2(here)},
			"9 proof=false resolved=1 2026-01-10T00:00:00Z\n10 proof=true resolved=0"},
		{"seen here without proof, resolved at another tip in the backup and met again: not seen",
			[]storedAlert{with(bare, 0, "2026-01-02T00:00:00Z")}, []storedAlert{with(theirs, 1, ""), here},
			"10 proof=true resolved=0\n11 proof=true resolved=1"},
		{"resolved here without proof and met again, and seen in the backup: not seen",
			[]storedAlert{with(bare, 1, ""), here}, []storedAlert{with(theirs, 0, "2026-01-04T00:00:00Z")},
			"1 proof=true resolved=0\n9 proof=false resolved=1"},
		{"resolved here after the backup: not opened again from its other side",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")}, []storedAlert{theirs},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z"},
		{"resolved here with proof after the backup, which holds it without: not opened again",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")}, []storedAlert{bare},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z"},
		{"the same, and the backup's was raised after that: open",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")}, []storedAlert{later(bare)},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n2 proof=false resolved=0"},
		{"the same, and the owner had not seen the one resolved here: open",
			[]storedAlert{with(here, 1, "")}, []storedAlert{bare},
			"1 proof=true resolved=1\n2 proof=false resolved=0"},
		{"the same, and the backup holds it resolved as well: open",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")},
			[]storedAlert{with(here, 1, "2026-01-11T00:00:00Z"), bare},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n3 proof=false resolved=0"},
		{"resolved here with proof, and the backup's is about another log: open",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")}, []storedAlert{against(bareOther, "c")},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n2 proof=false resolved=0"},
		{"resolved here with proof, and the backup's is at another place: open",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")}, []storedAlert{at3(bareOther)},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n2 proof=false resolved=0"},
		{"resolved here with proof, and neither names the other log: open",
			[]storedAlert{with(against(here, ""), 1, "2026-01-12T00:00:00Z")}, []storedAlert{against(bareOther, "")},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n2 proof=false resolved=0"},
		{"resolved here without proof, and the backup's proof names no events: open",
			[]storedAlert{with(bare, 1, "2026-01-12T00:00:00Z")}, []storedAlert{unnamed},
			"9 proof=false resolved=1 2026-01-12T00:00:00Z\n10 proof=true resolved=0"},
		// A limit ADR-075 states: nothing stored joins the two.
		{"without proof here, and with proof from another tip in the backup: both open",
			[]storedAlert{bare}, []storedAlert{theirs},
			"9 proof=false resolved=0\n10 proof=true resolved=0"},
		{"resolved here, and the backup's was raised after that: open",
			[]storedAlert{with(here, 1, "2026-01-01T00:00:00Z")}, []storedAlert{theirs},
			"1 proof=true resolved=1 2026-01-01T00:00:00Z\n2 proof=true resolved=0"},
		{"resolved on both sides, and open again in the backup: open",
			[]storedAlert{with(here, 1, "2026-01-12T00:00:00Z")},
			[]storedAlert{with(here, 1, "2026-01-11T00:00:00Z"), theirs},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n3 proof=true resolved=0"},
		{"resolved only in the backup, and open again in it: open",
			[]storedAlert{with(here, 0, "2026-01-12T00:00:00Z")},
			[]storedAlert{with(here, 1, "2026-01-11T00:00:00Z"), theirs},
			"1 proof=true resolved=1 2026-01-12T00:00:00Z\n3 proof=true resolved=0"},
		{"with proof only in the backup: that one, with what was seen here",
			[]storedAlert{{id: 1, aid: "EFork", seq: 2, our: "b", their: "a", at: "2026-01-01T00:00:00Z", acknowledged: "2026-01-02T00:00:00Z"}}, []storedAlert{here},
			"2 proof=true resolved=0 2026-01-02T00:00:00Z"},
		{"with proof only here: this one, with what was seen in the backup",
			[]storedAlert{here}, []storedAlert{{id: 9, aid: "EFork", seq: 2, our: "b", their: "a", at: "2026-01-01T00:00:00Z", acknowledged: "2026-01-02T00:00:00Z"}},
			"1 proof=true resolved=0 2026-01-02T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, from := openStore(t)
			insertAlerts(t, from.db, tc.backup)
			snap := snapshotOf(t, from)
			_, into := openStore(t)
			insertAlerts(t, into.db, tc.here)
			if err := into.ImportSnapshot(snap); err != nil {
				t.Fatal(err)
			}
			if got := alertsIn(t, into.db); got != tc.want {
				t.Fatalf("after the restore:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

// Every way the two sides of a restore can hold one alert, or two about one
// fork: no proof is lost, and the fork stays open unless it was resolved by
// somebody who had as much proof as the side that holds it open.
func TestARestoreLosesNoProofAndClosesNothingOnLess(t *testing.T) {
	type side struct{ proven, resolved bool }
	proof := evidenceNaming(2, "A2", "B2", "")
	sides := []side{{false, false}, {false, true}, {true, false}, {true, true}}
	for _, at := range []string{"2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"} {
		for _, here := range sides {
			for _, backup := range sides {
				alert := func(s side, at string) storedAlert {
					a := storedAlert{id: 1, aid: "EFork", seq: 2, our: "a", their: "b", at: at}
					if s.proven {
						a.evidence = proof
					}
					if s.resolved {
						a.resolved = 1
					}
					return a
				}
				_, from := openStore(t)
				insertAlerts(t, from.db, []storedAlert{alert(backup, at)})
				snap := snapshotOf(t, from)
				_, into := openStore(t)
				insertAlerts(t, into.db, []storedAlert{alert(here, "2026-01-01T00:00:00Z")})
				if err := into.ImportSnapshot(snap); err != nil {
					t.Fatal(err)
				}
				got := alertsIn(t, into.db)
				name := fmt.Sprintf("here %+v, in the backup %+v raised %s: %q", here, backup, at, got)
				if (here.proven || backup.proven) && !strings.Contains(got, "proof=true") {
					t.Errorf("the proof is lost: %s", name)
				}
				heldOn := func(open, other side) bool {
					return open.proven && !open.resolved && !(other.proven && other.resolved)
				}
				if (heldOn(here, backup) || heldOn(backup, here)) && !strings.Contains(got, "proof=true resolved=0") {
					t.Errorf("no alert with proof is open: %s", name)
				}
				if !here.resolved && !backup.resolved && strings.Count(got, "resolved=0") != 1 {
					t.Errorf("one fork has not one open alert: %s", name)
				}
			}
		}
	}
}
