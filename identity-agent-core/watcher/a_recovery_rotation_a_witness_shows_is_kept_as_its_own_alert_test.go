package watcher

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers/signedlog"
)

// recoveriesReported counts the recoveries a service reports.
func recoveriesReported(ws *Service) *atomic.Int32 {
	var n atomic.Int32
	ws.OnEvent = func(kind string, _ map[string]interface{}) {
		if kind == "kel_recovery_rotation_found" {
			n.Add(1)
		}
	}
	return &n
}

// A recovery rotation a witness holds, where the log kept holds an
// interaction, is kept as one alert of its own kind, whose evidence verifies
// from what it stores. It is not a duplicity alert and holds no log back. The
// person is told once: not again when it is shown again, by this witness or
// another, and not again once they have closed it.
func TestARecoveryRotationAWitnessShowsIsKeptAsItsOwnAlert(t *testing.T) {
	ws, _ := aFreshService(t)
	reported := recoveriesReported(ws)
	_, kept, recovered := aRecoveryAfterATheft(t)
	km, rm := kept.Messages(), recovered.Messages()

	fresh, err := ws.RecordProvenRecovery(kept.AID, km[:2], km[2], rm[2], "BWitness")
	if err != nil || !fresh {
		t.Fatalf("the recovery was not kept: %v %v", fresh, err)
	}
	alerts, _ := ws.Store.listDuplicityAlerts(kept.AID)
	if len(alerts) != 1 || alerts[0].Kind != AlertKindRecovery || alerts[0].Resolved || alerts[0].SequenceNum != 2 {
		t.Fatalf("the alerts kept are %+v", alerts)
	}
	if isDuplicity(alerts[0]) || ws.openAlertFor(kept.AID, 2, alerts[0].OurDigest) {
		t.Fatal("a recovery is kept as a duplicity, which holds the log back")
	}
	var ev Evidence
	if err := json.Unmarshal([]byte(alerts[0].Evidence), &ev); err != nil {
		t.Fatal(err)
	}
	if err := ev.Reverify(); err != nil || ev.Kind != "recovery" || ev.Witness != "BWitness" || len(ev.Events) != 2 {
		t.Fatalf("the evidence kept is %+v: %v", ev, err)
	}
	if ev.Events[0].Type != "ixn" || ev.Events[1].Type != "rot" || len(ev.Events[1].SigningKeys) != 1 || ev.Events[1].SigningKeys[0] != recovered.Key() {
		t.Fatalf("the evidence names the two events as %+v, not the kept interaction and the rotation to %s", ev.Events, recovered.Key())
	}
	// The same evidence called a duplicity proves none.
	asFork := ev
	asFork.Kind = "duplicity"
	if asFork.Reverify() == nil {
		t.Fatal("a recovery rotation and the interaction it replaces verify as duplicity")
	}

	for _, source := range []string{"BWitness", "BAnotherWitness"} {
		if fresh, err := ws.RecordProvenRecovery(kept.AID, km[:2], km[2], rm[2], source); err != nil || fresh {
			t.Fatalf("the same recovery shown again by %s: %v %v", source, fresh, err)
		}
	}
	if err := ws.ResolveAlert(alerts[0].ID, "that was my other computer"); err != nil {
		t.Fatal(err)
	}
	if fresh, err := ws.RecordProvenRecovery(kept.AID, km[:2], km[2], rm[2], "BWitness"); err != nil || fresh {
		t.Fatalf("a recovery the person closed was raised again: %v %v", fresh, err)
	}
	if alerts, _ := ws.Store.listDuplicityAlerts(kept.AID); len(alerts) != 1 || reported.Load() != 1 {
		t.Fatalf("one recovery is kept as %d alerts and was reported %d times", len(alerts), reported.Load())
	}
}

// Nothing is kept as a recovery on a pair that does not prove one, whoever
// hands it over: a rotation the identity's next key did not sign, one with no
// signature, a rotation of another identity, two interactions (which are a
// fork, not a recovery), the pair put the other way round, and bytes that are
// no signed event.
func TestNothingIsKeptOnARotationThatProvesNoRecovery(t *testing.T) {
	base, kept, recovered := aRecoveryAfterATheft(t)
	km, rm := kept.Messages(), recovered.Messages()
	forged := base.Fork().RotateTo(signedlog.NewKeys(t, 2)).Messages()[2]
	unsigned, err := keri.EventOfMessage(rm[2])
	if err != nil || len(unsigned) >= len(rm[2]) {
		t.Fatalf("the rotation's bytes could not be read apart from its signature: %v", err)
	}
	stranger := signedlog.Incept(t, signedlog.NewKeys(t, 3)).Interact("one").Rotate().Messages()[2]
	other := base.Fork().Interact("another").Messages()[2]

	for _, c := range []struct {
		name           string
		prior          [][]byte
		held, rotation []byte
	}{
		{"the rotation is signed by a key the identity never committed to", km[:2], km[2], forged},
		{"the rotation carries no signature", km[:2], km[2], unsigned},
		{"the rotation is another identity's", km[:2], km[2], stranger},
		{"the second event is an interaction", km[:2], km[2], other},
		{"the kept log holds the rotation, and the witness the interaction it replaces", rm[:2], rm[2], km[2]},
		{"the two are one event", km[:2], km[2], km[2]},
		{"the log below the place is cut short", km[:1], km[2], rm[2]},
		{"the rotation is not an event", km[:2], km[2], []byte("not an event")},
	} {
		ws, _ := aFreshService(t)
		reported := 0
		ws.OnEvent = func(string, map[string]interface{}) { reported++ }
		fresh, err := ws.RecordProvenRecovery(kept.AID, c.prior, c.held, c.rotation, "BWitness")
		if !errors.Is(err, ErrNotProvenRecovery) || fresh {
			t.Errorf("%s: answered %v %v", c.name, fresh, err)
		}
		if alerts, _ := ws.Store.listAllAlerts(); len(alerts) != 0 || reported != 0 {
			t.Errorf("%s: %d alerts were kept and %d reported", c.name, len(alerts), reported)
		}
	}
}

// Shown the same recovery by many callers at once, one alert is kept and it
// is reported once.
func TestOneRecoveryShownByManyAtOnceIsReportedOnce(t *testing.T) {
	ws, _ := aFreshService(t)
	reported := recoveriesReported(ws)
	_, kept, recovered := aRecoveryAfterATheft(t)
	km, rm := kept.Messages(), recovered.Messages()
	var fresh atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if was, err := ws.RecordProvenRecovery(kept.AID, km[:2], km[2], rm[2], "BWitness"); err != nil {
				t.Error(err)
			} else if was {
				fresh.Add(1)
			}
		}()
	}
	wg.Wait()
	alerts, _ := ws.Store.listDuplicityAlerts(kept.AID)
	if len(alerts) != 1 || fresh.Load() != 1 || reported.Load() != 1 {
		t.Fatalf("%d alerts are kept, %d callers were told it was new, and it was reported %d times", len(alerts), fresh.Load(), reported.Load())
	}
}
