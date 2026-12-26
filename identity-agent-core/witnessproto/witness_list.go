package witnessproto

import keri "github.com/grapeid/keri-go"

// WitnessesAfter is the one rule for the witness list in force: what an event
// leaves it as, given what it was before. An inception (or delegated
// inception) names the list outright; a rotation (or delegated rotation) cuts
// the witnesses in br, then adds those in ba that are not already in it, so a
// witness is in the list once and stands at one place; every other event, and a
// rotation that names no witness, leaves it as it was, and gives back the same
// list. The bool is whether the event touched the list.
//
// A witness's receipt carries its place in this list, so everything that
// reads a list, from a log's own events to a receipt arriving late, reads it
// here.
func WitnessesAfter(current []string, ev *keri.Event) ([]string, bool) {
	switch ev.Ilk {
	case "icp", "dip":
		return append([]string{}, ev.Witnesses...), true
	case "rot", "drt":
		if len(ev.WitnessCut)+len(ev.WitnessAdd) == 0 {
			return current, false
		}
		cut := make(map[string]bool, len(ev.WitnessCut))
		for _, w := range ev.WitnessCut {
			cut[w] = true
		}
		out := make([]string, 0, len(current)+len(ev.WitnessAdd))
		listed := make(map[string]bool, cap(out))
		for _, w := range current {
			if !cut[w] {
				out = append(out, w)
				listed[w] = true
			}
		}
		for _, w := range ev.WitnessAdd {
			if !listed[w] {
				out = append(out, w)
				listed[w] = true
			}
		}
		return out, true
	}
	return current, false
}
