package server

import (
	"errors"
	"log"
	"os"
	"time"
)

// What the Identity Agent does on every tick, until it stops: anchor its record
// where it anchors one, adopt what the device that holds the key has signed,
// ask again for withdrawals still waiting, ask issuers about credentials received
// from them, check again that the key log kept
// here is level with its witnesses, write into it any machine's removal that
// could not be written when it was made, keep its witnesses up to date.
// Every Identity Agent runs this loop, whatever add-ons it includes.

// keepAnchoring runs a tick every anchorTick until stop closes.
func (s *CoreServer) keepAnchoring(stop <-chan struct{}) {
	t := time.NewTicker(anchorTick())
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.tick()
			if s.record.afterTick != nil {
				s.record.afterTick()
			}
		}
	}
}

// tick is what runs every anchorTick.
func (s *CoreServer) tick() {
	if s.itIsNotTheIdentityYet() {
		return // nothing is anchored, adopted or witnessed as an identity not live, or being put back
	}
	if _, err := s.anchorRecord(); err != nil && !errors.Is(err, errKeyElsewhere) {
		log.Printf("[record] anchoring: %v", err)
	}
	// What the device that holds the key signed and is not here yet.
	if _, err := s.adoptWhatTheDeviceSigned(nil); err != nil {
		log.Printf("[grants] %v", err)
	}
	s.askAgainForWithdrawals()
	s.askTheIssuers()
	// After what the device signed, so that a removal it signed is taken up
	// the ordinary way first.
	s.keepTheLogLevel()
	s.recordRemovalsNotInTheLog()
	s.witnessOwnLog()
	if _, err := s.forgetUncollectedResults(time.Now()); err != nil {
		log.Printf("[login] forgetting uncollected sign-in results: %v", err)
	}
}

var (
	// anchorInterval is how far apart two ticks are, unless an add-on needs
	// them closer.
	anchorInterval = settingOf(durationFromEnv("RECORD_ANCHOR_INTERVAL", 5*time.Minute))
)

func durationFromEnv(name string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil && d > 0 {
		return d
	}
	return def
}

// anchorTick is how often the loop ticks: the interval, or sooner where an
// add-on needs it (the record's anchoring ticks within half the time a quiet
// conversation takes to close, so a conversation's last entry is anchored
// before it closes).
func anchorTick() time.Duration {
	if at := addonsTickAtMost(); at > 0 && at < anchorInterval.get() {
		return at
	}
	return anchorInterval.get()
}
