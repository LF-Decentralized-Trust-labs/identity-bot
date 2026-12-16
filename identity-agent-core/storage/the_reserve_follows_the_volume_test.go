package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gib = int64(1) << 30

// The reserve holds room back for the writes an identity cannot do without.
// These hold Step, the whole policy, to what the reserve promises: it is made
// only when there is room for it, follows the volume's size, gives room back a
// step at a time when the volume is full, and does not flap.

func TestTheReserveIsTwoPercentBetweenItsLeastAndMost(t *testing.T) {
	s := Default()
	for _, c := range []struct{ total, want int64 }{
		{256 * mib, 48 * mib}, {2 * gib, 48 * mib}, {4 * gib, 4 * gib / 50},
		{16 * gib, 16 * gib / 50}, {256 * gib, 512 * mib},
	} {
		if got := s.Target(c.total); got != c.want {
			t.Errorf("volume %d: reserve %d, want %d", c.total, got, c.want)
		}
	}
}

func TestTheReserveIsMadeWhenItFitsWithTheFloorFree(t *testing.T) {
	s := Default()
	if got := s.Step(0, Space{Total: 2 * gib, Free: 1 * gib}); got != 48*mib {
		t.Fatalf("made %d", got)
	}
	// 2 GiB volume: floor is 1%, about 20 MiB. With 40 MiB free only 20 MiB
	// may be taken, which is a whole step or more, so it is made that far.
	if got := s.Step(0, Space{Total: 2 * gib, Free: 40 * mib}); got <= 0 || got > 40*mib-s.floor(2*gib) {
		t.Fatalf("partly made %d", got)
	}
	// Less than a step of room above the floor: nothing is made.
	if got := s.Step(0, Space{Total: 2 * gib, Free: s.floor(2*gib) + 4*mib}); got != 0 {
		t.Fatalf("made %d on a nearly full volume", got)
	}
}

func TestAFullVolumeGetsTheReserveBackAStepAtATime(t *testing.T) {
	s := Default()
	held := int64(48 * mib)
	for i := 0; i < 10; i++ {
		next := s.Step(held, Space{Total: 2 * gib, Free: 1 * mib})
		if held > 0 && next != held-8*mib && !(held <= 8*mib && next == 0) {
			t.Fatalf("held %d became %d", held, next)
		}
		held = next
	}
	if held != 0 {
		t.Fatalf("a full volume kept %d bytes of reserve", held)
	}
}

func TestAReleasedReserveIsNotTakenStraightBack(t *testing.T) {
	s := Default()
	// Just after a release the volume has about a step free: under the floor,
	// so the reserve stays as it is until room comes back.
	if got := s.Step(40*mib, Space{Total: 2 * gib, Free: 9 * mib}); got != 40*mib {
		t.Fatalf("topped up to %d on a full volume", got)
	}
	// Room came back.
	if got := s.Step(40*mib, Space{Total: 2 * gib, Free: 500 * mib}); got != 48*mib {
		t.Fatalf("not made again: %d", got)
	}
}

func TestTheReserveFollowsAGrowAndASmallerSetting(t *testing.T) {
	s := Default()
	if got := s.Step(48*mib, Space{Total: 16 * gib, Free: 15 * gib}); got != s.Target(16*gib) {
		t.Fatalf("after a grow: %d", got)
	}
	s.ReserveMost = 64 * mib
	if got := s.Step(300*mib, Space{Total: 16 * gib, Free: 15 * gib}); got != 64*mib {
		t.Fatalf("after a smaller setting: %d", got)
	}
}

func TestSettingsThatBreakTheReserveAreRefused(t *testing.T) {
	if err := Default().Check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"no share":                 func(s *Settings) { s.ReserveShare = 0 },
		"least under last tranche": func(s *Settings) { s.ReserveLeast = 16 * mib },
		"tiny last tranche":        func(s *Settings) { s.LastTranche = 1 * mib },
		"most under least":         func(s *Settings) { s.ReserveMost = 32 * mib },
		"tiny step":                func(s *Settings) { s.ReleaseStep = 1024 },
		"floor under a step":       func(s *Settings) { s.FreeLeast = 1 * mib },
	} {
		s := Default()
		change(&s)
		if err := s.Check(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSettingsAreReadWithDefaultsForWhatIsNotGiven(t *testing.T) {
	dir := t.TempDir()
	if s, err := LoadSettings(dir); err != nil || s != Default() {
		t.Fatalf("no file: %+v %v", s, err)
	}
	os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"reserve_most_bytes": 134217728}`), 0o600)
	s, err := LoadSettings(dir)
	if err != nil || s.ReserveMost != 128*mib || s.ReserveLeast != Default().ReserveLeast {
		t.Fatalf("%+v %v", s, err)
	}
	os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"reserve_least_bytes": 1}`), 0o600)
	s, err = LoadSettings(dir)
	if err == nil || !strings.Contains(err.Error(), "defaults") || s != Default() {
		t.Fatalf("a refused setting: %+v %v", s, err)
	}
}
