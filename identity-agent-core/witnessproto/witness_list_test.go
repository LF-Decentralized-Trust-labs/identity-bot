package witnessproto

import (
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// The witness list in force, as witnessproto states it to a watcher that imports
// nothing else: an inception names it, a rotation cuts br then adds ba once each,
// delegated events the same, and nothing else touches it.
func TestTheWitnessListInForceFollowsBrAndBa(t *testing.T) {
	for _, ilk := range []string{"icp", "dip"} {
		ev := &keri.Event{Ilk: ilk, Witnesses: []string{"BW1", "BW2"}}
		got, touched := WitnessesAfter([]string{"BOld"}, ev)
		if !touched || strings.Join(got, ",") != "BW1,BW2" {
			t.Errorf("%s: %v, %v", ilk, got, touched)
		}
		got[0] = "BChanged"
		if ev.Witnesses[0] != "BW1" {
			t.Errorf("%s: the list given back shares the event's", ilk)
		}
	}
	for _, ilk := range []string{"rot", "drt"} {
		ev := &keri.Event{Ilk: ilk, WitnessCut: []string{"BW1"}, WitnessAdd: []string{"BW3", "BW2", "BW3"}}
		got, touched := WitnessesAfter([]string{"BW1", "BW2"}, ev)
		if !touched || strings.Join(got, ",") != "BW2,BW3" {
			t.Errorf("%s: %v, %v; want BW2,BW3", ilk, got, touched)
		}
	}
	// ba adds a name once, but a name the list already holds twice stays twice,
	// and br takes out both.
	for _, ilk := range []string{"rot", "drt"} {
		for _, c := range []struct {
			cut  []string
			want string
		}{{nil, "BW1,BW1,BW2"}, {[]string{"BW1"}, "BW2"}} {
			got, touched := WitnessesAfter([]string{"BW1", "BW1"}, &keri.Event{Ilk: ilk, WitnessCut: c.cut, WitnessAdd: []string{"BW2"}})
			if !touched || strings.Join(got, ",") != c.want {
				t.Errorf("%s on a list with a name twice, cutting %v: %v, %v; want %s", ilk, c.cut, got, touched, c.want)
			}
		}
	}
	for _, ilk := range []string{"ixn", "rot", "drt"} {
		held := []string{"BW1", "BW2"}
		got, touched := WitnessesAfter(held, &keri.Event{Ilk: ilk})
		if touched || strings.Join(got, ",") != "BW1,BW2" || &got[0] != &held[0] {
			t.Errorf("%s that names no witness: %v, %v", ilk, got, touched)
		}
	}
}
