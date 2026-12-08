package drivers

import (
	"reflect"
	"testing"
)

func ownerSealFor(aid string) map[string]interface{} {
	return map[string]interface{}{"i": aid, "s": "0", "d": aid}
}

func sealsOf(aids ...string) []interface{} {
	out := []interface{}{}
	for _, a := range aids {
		out = append(out, ownerSealFor(a))
	}
	return out
}

// A founding lists the machine's key and then the owner's, and commits to the
// owner's next pair only.
func foundingWithOneOwner() []map[string]interface{} {
	return []map[string]interface{}{{
		"t": "icp", "s": "0", "i": "EORG",
		"k": []interface{}{"DMACHINE", "DOWNER0"},
		"n": []interface{}{"EOWNER1", "EOWNER1PQ"},
		"a": sealsOf("EFOUNDER"),
	}}
}

func TestEachOwnerGoesWithItsKeyByOrder(t *testing.T) {
	kel := foundingWithOneOwner()
	got, err := OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	want := []NamedOwner{{AID: "EFOUNDER", Key: "DOWNER0", Next: []string{"EOWNER1", "EOWNER1PQ"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("founding read as %+v, want %+v", got, want)
	}

	// A rotation that names two owners, keeping a machine key first.
	kel = append(kel, map[string]interface{}{
		"t": "rot", "s": "1", "i": "EORG",
		"k": []interface{}{"DMACHINE2", "DOWNER1", "DSECOND0"},
		"n": []interface{}{"EOWNER2", "EOWNER2PQ", "ESECOND1", "ESECOND1PQ"},
		"a": sealsOf("EFOUNDER", "ESECOND"),
	})
	got, err = OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	want = []NamedOwner{
		{AID: "EFOUNDER", Key: "DOWNER1", Next: []string{"EOWNER2", "EOWNER2PQ"}},
		{AID: "ESECOND", Key: "DSECOND0", Next: []string{"ESECOND1", "ESECOND1PQ"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("two owners read as %+v, want %+v", got, want)
	}

	// A hand-over lists no machine key: the owners' keys are the whole list.
	kel = append(kel, map[string]interface{}{
		"t": "rot", "s": "2", "i": "EORG",
		"k": []interface{}{"DOWNER2", "DSECOND1"},
		"n": []interface{}{"EOWNER3", "EOWNER3PQ", "ESECOND2", "ESECOND2PQ"},
		"a": sealsOf("EFOUNDER", "ESECOND"),
	})
	got, err = OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Key != "DOWNER2" || got[1].Key != "DSECOND1" {
		t.Fatalf("after a hand-over the owners read as %+v", got)
	}
}

// A founding whose owners hold no key in it is not paired: reading its machine
// key as the owner's would be wrong.
func TestAFoundingWhoseOwnersHoldNoKeyIsNotPaired(t *testing.T) {
	kel := []map[string]interface{}{{
		"t": "icp", "s": "0", "i": "EORG",
		"k": []interface{}{"DMACHINE"},
		"n": []interface{}{"EMACHINE1"},
		"a": sealsOf("EFOUNDER"),
	}}
	if got, err := OwnersWithKeys(kel); err == nil {
		t.Fatalf("a founding with no owner key paired as %+v", got)
	}
}

// Each owner commits to two next keys. A list of next digests that is not two
// for each owner cannot be paired.
func TestNextDigestsThatAreNotTwoForEachOwnerAreNotPaired(t *testing.T) {
	kel := foundingWithOneOwner()
	kel[0]["n"] = []interface{}{"EOWNER1"}
	if got, err := OwnersWithKeys(kel); err == nil {
		t.Fatalf("one next digest for one owner paired as %+v", got)
	}
}

// An identity that names no owner has none.
func TestAnUnownedIdentityHasNoOwnersToPair(t *testing.T) {
	kel := []map[string]interface{}{{"t": "icp", "s": "0", "i": "EME", "k": []interface{}{"DME"}, "n": []interface{}{"EME1"}}}
	got, err := OwnersWithKeys(kel)
	if err != nil || len(got) != 0 {
		t.Fatalf("an unowned identity read as %+v, %v", got, err)
	}
}

// The pairing and the owner set are one reading: the identifiers paired are
// exactly the owners, in the same order.
func TestThePairedOwnersAreTheOwnerSet(t *testing.T) {
	kel := foundingWithOneOwner()
	kel = append(kel, map[string]interface{}{
		"t": "rot", "s": "1", "i": "EORG",
		"k": []interface{}{"DMACHINE2", "DSECOND0", "DOWNER1"},
		"n": []interface{}{"ESECOND1", "ESECOND1PQ", "EOWNER2", "EOWNER2PQ"},
		"a": sealsOf("ESECOND", "EFOUNDER"),
	})
	owners, err := OwnersFromKEL(kel)
	if err != nil {
		t.Fatal(err)
	}
	paired, err := OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	var aids []string
	for _, p := range paired {
		aids = append(aids, p.AID)
	}
	if !reflect.DeepEqual(owners, aids) {
		t.Fatalf("the owner set %v and the paired owners %v differ", owners, aids)
	}
}
