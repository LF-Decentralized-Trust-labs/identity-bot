// Package storage holds room on an Identity Agent's data volume back for the
// writes an identity cannot do without.
//
// On a black box the data directory is a volume of its own, and a full volume
// stops everything that writes, key events included. A check of free space
// followed by a write races with every other writer, so a check alone cannot
// keep room back. The filesystem can: a preallocated file, .storage-reserve,
// holds the room, and giving it back is truncating that file.
//
// What this package does today: it makes the file when the volume has room for
// it, sizes it to the volume at each start (so it follows a grow), and gives it
// back a step at a time whenever free space outside it runs out, so it never
// holds room nothing can use. It is made again when room comes back. Deciding
// which writes may use the room, and refusing the others while any of it is
// given back, comes with the storage state and its gate.
//
// The file is never carried in a backup (package backup's skipReason) and is
// made again after a restore, at the next start.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ReserveFile is the reserve's name in the data directory.
const ReserveFile = ".storage-reserve"

// SettingsFile is where an organisation's storage settings are kept, in the
// data directory. Nothing in this package writes it: an owner does, through
// the owner's route. When it is absent every setting has its default.
const SettingsFile = "storage-settings.json"

const mib = int64(1) << 20

// Settings are the reserve's numbers. Every one is a setting with a default
// (Default), never a constant: nobody knows yet what the best numbers are.
type Settings struct {
	// Share of the volume the reserve holds, between Least and Most.
	ReserveShare float64 `json:"reserve_share"`
	ReserveLeast int64   `json:"reserve_least_bytes"`
	ReserveMost  int64   `json:"reserve_most_bytes"`
	// ReleaseStep is how much is given back at a time.
	ReleaseStep int64 `json:"reserve_release_step_bytes"`
	// LastTranche is the part of the reserve kept for key events alone.
	LastTranche int64 `json:"reserve_last_tranche_bytes"`
	// The reserve is made, or made larger, only when at least this much of
	// the volume would still be free afterwards: FreeShare of it, and never
	// less than FreeLeast.
	FreeShare float64 `json:"free_share"`
	FreeLeast int64   `json:"free_least_bytes"`
}

// Default is every setting's value when the organisation has set none.
func Default() Settings {
	return Settings{
		ReserveShare: 0.02,
		ReserveLeast: 48 * mib,
		ReserveMost:  512 * mib,
		ReleaseStep:  8 * mib,
		LastTranche:  16 * mib,
		FreeShare:    0.01,
		FreeLeast:    8 * mib,
	}
}

// Check refuses settings that would break what the reserve is for. Each
// refusal says why; nothing is quietly moved into range.
func (s Settings) Check() error {
	switch {
	case s.ReserveShare <= 0 || s.ReserveShare > 0.2:
		return fmt.Errorf("the reserve's share of the volume must be above 0 and at most 20%%, not %g", s.ReserveShare)
	case s.ReleaseStep < mib:
		return fmt.Errorf("the reserve is given back at least 1 MiB at a time, not %d bytes", s.ReleaseStep)
	case s.LastTranche < 8*mib:
		return fmt.Errorf("the part of the reserve kept for key events must be at least 8 MiB, not %d bytes", s.LastTranche)
	case s.ReserveLeast < s.LastTranche+2*s.ReleaseStep:
		return fmt.Errorf("the reserve's least size (%d bytes) must be at least the part kept for key events plus two release steps (%d bytes)",
			s.ReserveLeast, s.LastTranche+2*s.ReleaseStep)
	case s.ReserveMost < s.ReserveLeast:
		return fmt.Errorf("the reserve's most (%d bytes) is below its least (%d bytes)", s.ReserveMost, s.ReserveLeast)
	case s.FreeShare < 0 || s.FreeShare > 0.2:
		return fmt.Errorf("the free share must be from 0 to 20%%, not %g", s.FreeShare)
	case s.FreeLeast < s.ReleaseStep:
		return fmt.Errorf("the least free room (%d bytes) must be at least one release step (%d bytes)", s.FreeLeast, s.ReleaseStep)
	}
	return nil
}

// LoadSettings reads the organisation's settings from the data directory,
// each one it does not give taking its default. Settings that fail Check are
// refused and the defaults used, and the error says so.
func LoadSettings(dataDir string) (Settings, error) {
	s := Default()
	b, err := os.ReadFile(filepath.Join(dataDir, SettingsFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return Default(), fmt.Errorf("could not read the storage settings, so the defaults are used: %w", err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Default(), fmt.Errorf("the storage settings are not readable, so the defaults are used: %w", err)
	}
	if err := s.Check(); err != nil {
		return Default(), fmt.Errorf("the storage settings were refused, so the defaults are used: %w", err)
	}
	return s, nil
}

// Target is the reserve's size on a volume of total bytes.
func (s Settings) Target(total int64) int64 {
	t := int64(float64(total) * s.ReserveShare)
	if t < s.ReserveLeast {
		t = s.ReserveLeast
	}
	if t > s.ReserveMost {
		t = s.ReserveMost
	}
	return t
}

// floor is the room that must stay free outside the reserve when it is made
// or made larger.
func (s Settings) floor(total int64) int64 {
	f := int64(float64(total) * s.FreeShare)
	if f < s.FreeLeast {
		f = s.FreeLeast
	}
	return f
}

// Space is what the volume says about itself.
type Space struct{ Total, Free int64 }

// Step is one decision: how large the reserve should be, given how large it
// is now and what the volume has free. It is the whole policy, apart from the
// filesystem calls, so every case can be tested.
//
//   - Free space outside the reserve under one release step: give a step back
//     (never below zero).
//   - The reserve larger than its target (the settings changed): shrink to it.
//   - Smaller than its target: grow, to the target or as far as leaves the
//     floor free, and only by a whole release step or more, so it is never
//     topped up a few bytes at a time on a full volume.
//   - Otherwise, leave it.
func (s Settings) Step(held int64, sp Space) int64 {
	target := s.Target(sp.Total)
	if sp.Free < s.ReleaseStep {
		if held <= s.ReleaseStep {
			return 0
		}
		return held - s.ReleaseStep
	}
	if held > target {
		return target
	}
	room := sp.Free - s.floor(sp.Total)
	if room <= 0 {
		return held
	}
	grow := target - held
	if grow > room {
		grow = room
	}
	if grow < s.ReleaseStep && held+grow < target {
		return held
	}
	return held + grow
}
