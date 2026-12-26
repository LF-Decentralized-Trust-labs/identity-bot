package witness

import (
	"fmt"
	"slices"
	"testing"
)

// withThePools gives the Identity Agent one list to choose from and one only to find in.
func withThePools(t *testing.T, choose, lookup []BootstrapWitness) {
	t.Helper()
	wasChoose, wasLookup := BootstrapWitnesses, LookupWitnesses
	BootstrapWitnesses = func() []BootstrapWitness { return choose }
	LookupWitnesses = func() []BootstrapWitness { return lookup }
	t.Cleanup(func() { BootstrapWitnesses, LookupWitnesses = wasChoose, wasLookup })
}

func aWitnessAt(key, url string) BootstrapWitness {
	return BootstrapWitness{AID: key, WitnessKey: key, URL: url, Operator: "tests"}
}

// Nothing that names a witness for an identity takes one that may only be found:
// not the default of a root identity, not even when the entry says it is the
// default and there is nobody else; not the one of a one-relationship
// identifier; not the drift report, which speaks of witnesses in use.
func TestAWitnessThatMayOnlyBeFoundIsNeverChosen(t *testing.T) {
	keys := witnessesOf(4).keys
	mine, found := aWitnessAt(keys[0], "https://mine.example"), []BootstrapWitness{}
	for _, k := range keys[1:] {
		w := aWitnessAt(k, "https://"+k[1:5]+".example")
		w.Default = true
		found = append(found, w)
	}
	s, _ := testService(t)
	for _, choose := range [][]BootstrapWitness{nil, {mine}} {
		withThePools(t, choose, found)
		var named []string
		for _, w := range withBootstrap(nil, 3) {
			named = append(named, w.WitnessKey)
		}
		if b, ok := defaultBootstrapWitness(); ok {
			named = append(named, b.WitnessKey)
		}
		for i := 0; i < 500; i++ {
			if w, ok := oneBootstrapFor(fmt.Sprintf("EPairwise%d", i)); ok {
				named = append(named, w.WitnessKey)
			}
		}
		_, used := s.DesignationDrift(nil)
		named = append(named, used...)
		for _, kind := range []AidKind{AidKindRoot, AidKindPairwise} {
			out, err := s.enrolledWitnesses(kind, "EAnybody")
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range out {
				named = append(named, w.WitnessKey)
			}
		}
		for _, k := range named {
			if len(choose) == 0 || k != mine.WitnessKey {
				t.Fatalf("with %d to choose from, %s was chosen, which may only be found", len(choose), k)
			}
		}
		if len(choose) > 0 && len(named) == 0 {
			t.Fatal("nobody was chosen at all, so this proves nothing")
		}
	}
}

// A witness that may only be found is found by the key a log names, for sending
// events to it and for reading what it holds.
func TestAWitnessThatMayOnlyBeFoundIsFoundByItsKey(t *testing.T) {
	keys := witnessesOf(2).keys
	withThePools(t, []BootstrapWitness{aWitnessAt(keys[0], "https://a.example")}, []BootstrapWitness{aWitnessAt(keys[1], "https://b.example")})
	s, _ := testService(t)
	if got := s.designatedTargets(keys); got[keys[0]].URL != "https://a.example" || got[keys[1]].URL != "https://b.example" {
		t.Errorf("events would be sent to %+v", got)
	}
	var at []string
	for _, w := range s.KnownAddresses() {
		at = append(at, w.URL)
	}
	if !slices.Equal(at, []string{"https://a.example", "https://b.example"}) {
		t.Errorf("witnesses are read at %v", at)
	}
}

// An event is sent to a witness that may only be found where the identity's log
// names it, and to none it does not name.
func TestAWitnessThatMayOnlyBeFoundGetsOnlyWhatNamesIt(t *testing.T) {
	keys := witnessesOf(3).keys
	withThePools(t, nil, []BootstrapWitness{aWitnessAt(keys[0], "https://a.example"), aWitnessAt(keys[1], "https://b.example")})
	s, _ := testService(t)
	for _, kind := range []AidKind{AidKindRoot, AidKindPairwise} {
		out, err := s.witnessesToReach(kind, "EAnybody", []string{keys[1], keys[2]})
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 1 || out[0].WitnessKey != keys[1] {
			t.Errorf("%v: the event goes to %+v, want only the named one that can be found", kind, out)
		}
	}
}

// A witness in both lists stays where the first says it is, once; an entry for
// lookup with no key is no witness, and none is a default.
func TestAnEntryForLookupMovesNoWitnessThatMayBeChosen(t *testing.T) {
	keys := witnessesOf(2).keys
	marked := aWitnessAt(keys[1], "https://b.example")
	marked.Default = true
	choose := make([]BootstrapWitness, 0, 8) // with room, so that adding to it in place would show
	choose = append(choose, aWitnessAt(keys[0], "https://a.example"))
	withThePools(t, choose, []BootstrapWitness{aWitnessAt(keys[0], "https://elsewhere.example"), aWitnessAt("", "https://nobody.example"), marked, marked})
	got := FindableWitnesses()
	if len(got) != 2 || got[0].URL != "https://a.example" || got[1].URL != "https://b.example" || got[1].Default {
		t.Fatalf("the witnesses to be found are %+v", got)
	}
	if spare := choose[:2][1]; spare.WitnessKey != "" {
		t.Fatal("finding wrote into the list to choose from")
	}
	BootstrapWitnesses, LookupWitnesses = nil, nil
	if got := FindableWitnesses(); len(got) != 0 {
		t.Fatalf("with no registry these are found: %+v", got)
	}
}
