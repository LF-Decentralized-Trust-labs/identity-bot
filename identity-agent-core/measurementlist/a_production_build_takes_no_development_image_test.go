package measurementlist

import (
	"errors"
	"testing"
	"time"
)

// handoverDoc is baseDoc as a list whose entries also carry what a handover
// needs, every one of them marked for production.
func handoverDoc() map[string]any {
	d := baseDoc()
	d["list_version"] = VersionHandover
	for _, entries := range d["images"].(map[string]any) {
		for _, e := range entries.([]any) {
			m := e.(map[string]any)
			m["environment"], m["svn"], m["smt"] = EnvironmentProduction, 6, false
		}
	}
	return d
}

func firstIndividual(d map[string]any) map[string]any {
	return d["images"].(map[string]any)["individual"].([]any)[0].(map[string]any)
}

// One entry marked development refuses the whole list, wherever it sits and
// whether or not it is in its window or retired: there is no partial acceptance.
func TestAProductionBuildRefusesAListThatNamesADevelopmentImage(t *testing.T) {
	if l, err := read(t, handoverDoc(), rules()); err != nil || len(l.Measurements("individual")) != 2 {
		t.Fatalf("a list of production images was not taken: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"accepted now":  func(map[string]any) {},
		"not yet valid": func(e map[string]any) { e["valid_from"] = "2026-11-30T00:00:00Z" },
		"withdrawn":     func(e map[string]any) { e["retired"] = map[string]any{"kind": Revoked, "at": "2026-11-02T00:00:00Z"} },
	} {
		d := handoverDoc()
		e := firstIndividual(d)
		e["environment"] = EnvironmentDevelopment
		change(e)
		// Rules that say nothing of the build are a production build's.
		if l, err := read(t, d, rules()); !errors.Is(err, ErrDevelopmentEntry) || l != nil {
			t.Errorf("%s: got %v, want ErrDevelopmentEntry and no list", name, err)
		}
	}
}

func TestADevelopmentBuildReadsAListThatNamesADevelopmentImage(t *testing.T) {
	d := handoverDoc()
	firstIndividual(d)["environment"] = EnvironmentDevelopment
	r := rules()
	r.Development = true
	l, err := read(t, d, r)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(l.Measurements("individual")); got != 2 {
		t.Fatalf("%d measurements are accepted, want the development and the production one", got)
	}
}

// A retired image is not taken as a new machine from the time it is retired,
// whatever its window says, and a retirement nobody can read holds at once.
func TestARetiredImageIsNotAccepted(t *testing.T) {
	const at = "2026-11-10T00:00:00Z"
	before := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		retired     any
		before, now int // how many of the two images are accepted
	}{
		"not retired":                {nil, 2, 2},
		"retired for update":         {map[string]any{"kind": RetiredForUpdate, "at": at, "source_until": "2026-12-01T00:00:00Z"}, 2, 1},
		"revoked":                    {map[string]any{"kind": Revoked, "at": at}, 2, 1},
		"a kind nobody knows":        {map[string]any{"kind": "paused", "at": at}, 1, 1},
		"a retirement with no date":  {map[string]any{"kind": Revoked}, 1, 1},
		"a retirement not yet begun": {map[string]any{"kind": Revoked, "at": "2026-11-20T00:00:00Z"}, 2, 2},
	} {
		d := handoverDoc()
		firstIndividual(d)["retired"] = c.retired
		l, err := read(t, d, rules())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(l.MeasurementsAt("individual", before)); got != c.before {
			t.Errorf("%s: %d accepted before the date, want %d", name, got, c.before)
		}
		if c.now < c.before { // retired from that very instant, and not a second sooner
			on, _ := time.Parse(time.RFC3339, at)
			if got := len(l.MeasurementsAt("individual", on.Add(-time.Second))); got != c.before {
				t.Errorf("%s: %d accepted a second before the date, want %d", name, got, c.before)
			}
			if got := len(l.MeasurementsAt("individual", on)); got != c.now {
				t.Errorf("%s: %d accepted at the date, want %d", name, got, c.now)
			}
		}
		if got := len(l.Measurements("individual")); got != c.now {
			t.Errorf("%s: %d accepted now, want %d", name, got, c.now)
		}
	}
}
