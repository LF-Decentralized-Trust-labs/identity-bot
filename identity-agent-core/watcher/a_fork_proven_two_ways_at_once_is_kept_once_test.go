package watcher

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// aCheckBetweenTheLookAndTheWrite is a store at which a check of a presented
// log runs between one recorder's look for the alert already kept and its
// write: the recorder's first look starts the check, gives it time to finish,
// and is then answered with what the store held before the check ran.
type aCheckBetweenTheLookAndTheWrite struct {
	Store
	armed atomic.Bool
	check func()
	done  chan struct{}
}

func (s *aCheckBetweenTheLookAndTheWrite) listDuplicityAlerts(aid string) ([]DuplicityAlert, error) {
	if !s.armed.CompareAndSwap(true, false) {
		return s.Store.listDuplicityAlerts(aid)
	}
	before, err := s.Store.listDuplicityAlerts(aid)
	go func() {
		defer close(s.done)
		s.check()
	}()
	select {
	case <-s.done:
	case <-time.After(300 * time.Millisecond):
		// The check is waiting for this recorder: the two are kept apart.
	}
	return before, err
}

// witnessNamedBy is the witness an alert's evidence names.
func witnessNamedBy(t *testing.T, a DuplicityAlert) string {
	t.Helper()
	var ev Evidence
	if err := json.Unmarshal([]byte(a.Evidence), &ev); err != nil {
		t.Fatal(err)
	}
	return ev.Witness
}

// One fork can be proven two ways at the same moment: by a check of a
// presented log (VerifyKel), and by a witness handing over the second event
// (RecordProvenFork). Both keep the alert one way, so one alert is kept, and
// the witness's finding is said to be new, and reported, only where the alert
// kept is the one it wrote.
func TestAForkProvenTwoWaysAtOnceIsKeptOnceAndIsNewToOne(t *testing.T) {
	honest, rival := twoHistories(t)
	hm, rm := honest.Messages(), rival.Messages()
	// A service that has kept the rival log, so that a check of the honest
	// log proves the same fork a witness holding the rival event proves of
	// the honest log, under the same two digests.
	aServiceThatKeptTheRival := func(t *testing.T) *Service {
		ws, _ := migratedWatcher(t)
		if res := verifying(t, ws, rival); res.Blocked {
			t.Fatalf("the first sighting was refused: %+v", res)
		}
		return ws
	}
	openForks := func(t *testing.T, ws *Service) []DuplicityAlert {
		t.Helper()
		all, err := ws.Store.listDuplicityAlerts(honest.AID)
		if err != nil {
			t.Fatal(err)
		}
		var open []DuplicityAlert
		for _, a := range all {
			if isDuplicity(a) && !a.Resolved {
				open = append(open, a)
			}
		}
		return open
	}

	t.Run("a check that proves it between the witness recorder's look and its write", func(t *testing.T) {
		ws := aServiceThatKeptTheRival(t)
		var fromTheWitness atomic.Int32
		ws.OnEvent = func(kind string, payload map[string]interface{}) {
			if reason, _ := payload["reason"].(string); kind == "kel_duplicity_detected" && strings.HasSuffix(reason, "held by a witness") {
				fromTheWitness.Add(1)
			}
		}
		between := &aCheckBetweenTheLookAndTheWrite{Store: ws.Store, done: make(chan struct{})}
		between.check = func() {
			if res, err := ws.VerifyKel(context.Background(), presenting(t, honest, SourceOOBI)); err != nil || !res.Blocked {
				t.Errorf("the check of the honest log against the kept rival: %+v %v", res, err)
			}
		}
		ws.Store = between
		between.armed.Store(true)
		fresh, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness")
		if err != nil {
			t.Fatal(err)
		}
		<-between.done
		open := openForks(t, ws)
		if len(open) != 1 {
			t.Fatalf("%d open duplicity alerts are kept for one fork: %+v", len(open), open)
		}
		wrote := witnessNamedBy(t, open[0]) == "BWitness"
		if fresh != wrote || int(fromTheWitness.Load()) != map[bool]int{true: 1, false: 0}[wrote] {
			t.Fatalf("the witness's finding was said to be new: %v, and reported %d times, while the alert kept is the witness recorder's: %v",
				fresh, fromTheWitness.Load(), wrote)
		}
	})

	t.Run("many of both at once", func(t *testing.T) {
		ws := aServiceThatKeptTheRival(t)
		var fresh atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				if was, err := ws.RecordProvenFork(honest.AID, hm[:2], hm[2], rm[2], "BWitness"); err != nil {
					t.Error(err)
				} else if was {
					fresh.Add(1)
				}
			}()
			go func() {
				defer wg.Done()
				if res, err := ws.VerifyKel(context.Background(), presenting(t, honest, SourceOOBI)); err != nil || !res.Blocked {
					t.Errorf("a check of the honest log against the kept rival: %+v %v", res, err)
				}
			}()
		}
		wg.Wait()
		open := openForks(t, ws)
		if len(open) != 1 {
			t.Fatalf("%d open duplicity alerts are kept for one fork", len(open))
		}
		wrote := 0
		if witnessNamedBy(t, open[0]) == "BWitness" {
			wrote = 1
		}
		if int(fresh.Load()) != wrote {
			t.Fatalf("%d witness recorders were told the fork was new, and the alert kept is the witness recorder's: %v", fresh.Load(), wrote == 1)
		}
	})
}
