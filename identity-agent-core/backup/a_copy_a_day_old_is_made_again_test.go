package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// theCopiesOnTheDeviceAreDated dates every copy in svc's exports folder at at.
func theCopiesOnTheDeviceAreDated(t *testing.T, svc *Service, at time.Time) {
	t.Helper()
	copies, err := filepath.Glob(filepath.Join(svc.DataDir, "exports", "*.iab"))
	if err != nil || len(copies) == 0 {
		t.Fatalf("no copy on the device: %v", err)
	}
	for _, c := range copies {
		if err := os.Chtimes(c, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// A copy is made again once it is a day old though nothing only a backup
// brings back changed, and it is not called behind for its age.
func TestACopyADayOldIsMadeAgain(t *testing.T) {
	for _, c := range []struct {
		name string
		age  time.Duration
		owed bool
	}{
		{"an hour old", time.Hour, false},
		{"a minute short of a day", ACopyIsKeptFor - time.Minute, false},
		{"a day old", ACopyIsKeptFor, true},
		{"a month old", 30 * ACopyIsKeptFor, true},
		{"dated a little ahead", -time.Hour, false},
		{"dated months ahead, by a clock since put back", -90 * ACopyIsKeptFor, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc, _ := anOwnedService(t)
			if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("first.iab", noSeedIsAsked(t)); err != nil || !wrote {
				t.Fatalf("the first copy: wrote=%v %v", wrote, err)
			}
			theCopiesOnTheDeviceAreDated(t, svc, time.Now().Add(-c.age))

			if s := theCopyStands(t, svc); s.IsBehind || s.IsOwed != c.owed {
				t.Fatalf("behind=%v owed=%v, want a copy that is not behind and owed=%v", s.IsBehind, s.IsOwed, c.owed)
			}
			if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("second.iab", noSeedIsAsked(t)); err != nil || wrote != c.owed {
				t.Fatalf("wrote=%v %v, want %v", wrote, err, c.owed)
			}
		})
	}
}

// Once made again, the copy is not made a third time.
func TestACopyMadeAgainForItsAgeIsNotOwedAnother(t *testing.T) {
	svc, _ := anOwnedService(t)
	for i, name := range []string{"first.iab", "second.iab"} {
		if wrote, err := svc.WriteACopyIfTheOneHereIsBehind(name, noSeedIsAsked(t)); err != nil || !wrote {
			t.Fatalf("%s: wrote=%v %v", name, wrote, err)
		}
		if i == 0 {
			theCopiesOnTheDeviceAreDated(t, svc, time.Now().Add(-2*ACopyIsKeptFor))
		}
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("third.iab", noSeedIsAsked(t)); err != nil || wrote {
		t.Fatalf("a copy just made was made again: %v %v", wrote, err)
	}
}
