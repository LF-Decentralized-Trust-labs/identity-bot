package watcher

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
)

// Two validly signed events at one place, handed over by a witness, are kept
// as one open duplicity alert whose evidence verifies from what it stores,
// named by the digests an alert from a watcher's answer is named by, and
// reported once.
func TestTwoSignedEventsAWitnessShowsAreKeptAsOneAlert(t *testing.T) {
	ws, _ := aFreshService(t)
	var reported []map[string]interface{}
	ws.OnEvent = func(kind string, payload map[string]interface{}) {
		if kind == "kel_duplicity_detected" {
			reported = append(reported, payload)
		}
	}
	honest, rival := twoHistories(t)
	hm, rm := honest.Messages(), rival.Messages()

	fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness")
	if err != nil || !fresh {
		t.Fatalf("the fork was not kept: %v %v", fresh, err)
	}
	alerts, _ := ws.Store.listDuplicityAlerts(honest.AID)
	if len(alerts) != 1 || alerts[0].Resolved || !isDuplicity(alerts[0]) || alerts[0].SequenceNum != 2 {
		t.Fatalf("the alerts kept are %+v", alerts)
	}
	// What a check of each log, presented whole, digests it to.
	ours, _ := witnessproto.KelDigestAtSeq(digestBasis(presenting(t, honest, SourceOOBI)), 2)
	theirs, _ := witnessproto.KelDigestAtSeq(digestBasis(presenting(t, rival, SourceOOBI)), 2)
	if alerts[0].OurDigest != ours || alerts[0].TheirDigest != theirs || ours == theirs {
		t.Fatalf("the alert names %s and %s, not the two logs' digests %s and %s", alerts[0].OurDigest, alerts[0].TheirDigest, ours, theirs)
	}
	var ev Evidence
	if err := json.Unmarshal([]byte(alerts[0].Evidence), &ev); err != nil {
		t.Fatal(err)
	}
	if err := ev.Reverify(); err != nil || ev.Witness != "BWitness" || len(ev.Events) != 2 {
		t.Fatalf("the evidence kept is %+v: %v", ev, err)
	}
	// The open alert holds the log it is about, as any duplicity alert does.
	if !ws.openAlertFor(honest.AID, 2, ours) {
		t.Fatal("the alert does not hold the log it is about")
	}

	// Shown again, by this witness or another, it is the same fork.
	for _, source := range []string{"BWitness", "BAnotherWitness"} {
		if fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], source); err != nil || fresh {
			t.Fatalf("the same fork shown again by %s: %v %v", source, fresh, err)
		}
	}
	if alerts, _ := ws.Store.listDuplicityAlerts(honest.AID); len(alerts) != 1 || len(reported) != 1 {
		t.Fatalf("one fork is kept as %d alerts and was reported %d times", len(alerts), len(reported))
	}
	if reported[0]["aid"] != honest.AID || reported[0]["seq"] != 2 {
		t.Fatalf("what was reported is %v", reported[0])
	}
}

// Nothing is kept on a pair that does not prove a fork, whoever hands it
// over: a recovery rotation and the interaction it replaces, put either way
// round, are one history and its repair; an event of another identity, the
// same event twice, a log below the place that is not the identity's, and
// bytes that are no signed event prove nothing.
func TestNothingIsKeptOnTwoEventsThatDoNotProveAFork(t *testing.T) {
	_, stale, recovered := aRecoveryAfterATheft(t)
	rec, ret := recovered.Messages(), stale.Messages()
	honest, rival := twoHistories(t)
	hm, rm := honest.Messages(), rival.Messages()
	// A signature that is not the key's: another log's signature over its own
	// event, attached to this one.
	unsigned, err := keri.EventOfMessage(rm[2])
	other, err2 := keri.EventOfMessage(ret[2])
	if err != nil || err2 != nil || len(unsigned) >= len(rm[2]) {
		t.Fatalf("the rival event's bytes could not be read apart from its signature: %v %v", err, err2)
	}
	wrongKey := append(append([]byte(nil), unsigned...), ret[2][len(other):]...)

	for _, c := range []struct {
		name        string
		aid         string
		prior       [][]byte
		held, rival []byte
	}{
		{"the kept log holds the recovery rotation, the witness the interaction it replaces", recovered.AID, rec[:2], rec[2], ret[2]},
		{"the witness holds a recovery rotation that replaces the kept interaction", recovered.AID, ret[:2], ret[2], rec[2]},
		{"the rival is another identity's event", honest.AID, hm[:2], hm[2], ret[2]},
		{"the two are one event", honest.AID, hm[:2], hm[2], hm[2]},
		{"the log below the place is another identity's", honest.AID, rec[:2], hm[2], rm[2]},
		{"the rival carries no signature", honest.AID, hm[:2], hm[2], unsigned},
		{"the rival is signed by a key that is not the identity's", honest.AID, hm[:2], hm[2], wrongKey},
		{"the rival is not an event", honest.AID, hm[:2], hm[2], []byte("not an event")},
	} {
		ws, _ := aFreshService(t)
		reported := 0
		ws.OnEvent = func(string, map[string]interface{}) { reported++ }
		fresh, err := ws.RecordProvenFork(c.aid, c.prior, c.held, c.rival, "BWitness")
		if !errors.Is(err, ErrNotProvenFork) || fresh {
			t.Errorf("%s: answered %v %v", c.name, fresh, err)
		}
		if alerts, _ := ws.Store.listAllAlerts(); len(alerts) != 0 || reported != 0 {
			t.Errorf("%s: %d alerts were kept and %d reported", c.name, len(alerts), reported)
		}
	}
}

// Shown the same fork by many callers at once, one alert is kept and it is
// reported once.
func TestOneForkShownByManyAtOnceIsReportedOnce(t *testing.T) {
	ws, _ := aFreshService(t)
	var reported atomic.Int32
	ws.OnEvent = func(string, map[string]interface{}) { reported.Add(1) }
	honest, rival := twoHistories(t)
	hm, rm := honest.Messages(), rival.Messages()
	var fresh atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if was, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); err != nil {
				t.Error(err)
			} else if was {
				fresh.Add(1)
			}
		}()
	}
	wg.Wait()
	alerts, _ := ws.Store.listDuplicityAlerts(honest.AID)
	if len(alerts) != 1 || fresh.Load() != 1 || reported.Load() != 1 {
		t.Fatalf("%d alerts are kept, %d callers were told it was new, and it was reported %d times", len(alerts), fresh.Load(), reported.Load())
	}
}
