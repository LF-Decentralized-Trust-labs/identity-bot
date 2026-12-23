package watcher

import (
	"log"
	"sync"
	"time"
)

const defaultStaleTTL = 2 * 365 * 24 * time.Hour

// heldAlertsEvery is how often an alert the store refused is offered to it
// again when no check of its identity does so first.
const heldAlertsEvery = time.Minute

// StartPruneLoop runs daily retention pruning (first+latest per AID, stale
// TTL), and between prunes writes the alerts the store refused earlier, a last
// time when it is stopped.
//
// It returns what ends the loop and waits for a prune under way to finish, so a
// store is not closed beneath one.
func StartPruneLoop(svc *Service, interval time.Duration) (stop func()) {
	return startPruneLoop(svc, interval, heldAlertsEvery)
}

func startPruneLoop(svc *Service, interval, heldEvery time.Duration) (stop func()) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		held := time.NewTicker(heldEvery)
		defer held.Stop()
		for {
			select {
			case <-quit:
				svc.writeEveryHeldAlert()
				return
			case <-held.C:
				svc.writeEveryHeldAlert()
				continue
			case <-ticker.C:
			}
			if err := svc.Prune(); err != nil {
				log.Printf("[watcher] prune error: %v", err)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(quit) })
		<-done
	}
}
