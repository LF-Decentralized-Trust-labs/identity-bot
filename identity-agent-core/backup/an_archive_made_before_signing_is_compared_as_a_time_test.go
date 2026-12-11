package backup

import "testing"

// Whether a destination's last full archive was made before this Identity
// Agent's archives were signed is a comparison of times. As text, a fraction
// of a second sorts before the same second written without one, and an
// offset other than Z sorts by its local hour, so a signed archive could be
// counted as unsigned and an unsigned one as signed.
func TestAnArchiveMadeBeforeSigningIsComparedAsATime(t *testing.T) {
	cfg := Config{ArchivesSignedSince: "2026-12-11T10:00:00Z"}
	for _, c := range []struct {
		at     string
		before bool
	}{
		{"2026-12-11T09:59:59Z", true},
		{"2026-12-11T10:00:00Z", false},
		{"2026-12-11T10:00:00.5Z", false},    // half a second after; as text it sorts before
		{"2026-12-11T11:00:00+02:00", true},  // 09:00 UTC; as text it sorts after
		{"2026-12-11T09:30:00-01:00", false}, // 10:30 UTC; as text it sorts before
		{"not a time", true},                 // unreadable counts as before: a full archive is made
	} {
		if got := cfg.madeBeforeArchivesWereSigned(c.at); got != c.before {
			t.Errorf("%s: before signing %v, want %v", c.at, got, c.before)
		}
	}
	if !(Config{}).madeBeforeArchivesWereSigned("2026-12-11T10:00:00Z") {
		t.Error("with no time recorded for signing, an archive is not counted as made before it")
	}
}
