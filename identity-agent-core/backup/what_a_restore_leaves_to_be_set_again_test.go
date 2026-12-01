package backup

import (
	"strings"
	"testing"
)

// A restored machine is asked for each thing the restore left out until it has
// it again, and a machine that was never restored is asked for nothing.
func TestARestoredMachineIsAskedForWhatTheRestoreLeftOut(t *testing.T) {
	if got := SetAgainAfterRestore(Config{}); got != nil {
		t.Fatalf("a machine never restored is asked for %v", got)
	}
	cfg := Config{Restored: &WhatARestoreLeftOut{At: "2026-11-30T00:00:00Z", WasSplit: true}}
	want := strings.Join([]string{SetAgainDestinations, SetAgainSchedule, SetAgainSplit}, ",")
	if got := strings.Join(SetAgainAfterRestore(cfg), ","); got != want {
		t.Fatalf("asked for %q, want %q", got, want)
	}
	cfg.Enabled = true
	cfg.Destinations = []Destination{{ID: "d", Enabled: true}}
	cfg.Split = HowTheWayInIsSplit{Needed: 2, Holders: []ShareHolder{{ID: "a"}, {ID: "b"}}}
	if got := SetAgainAfterRestore(cfg); len(got) != 0 {
		t.Fatalf("given everything again, still asked for %v", got)
	}
}
