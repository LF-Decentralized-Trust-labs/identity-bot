package store

import (
	"errors"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
)

// The database merge of a restore writes the identity row of an identity
// whose keys its machine handed to its owners only with the evidence of a
// restore an owner approved, and only where the approver is an owner now. A
// test of the merge's check: no restore gives that evidence for such an
// identity today (foundingproof.HandOver).
func TestAHandedOverIdentityMergesOnlyWithItsApprovedRestore(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	present := o.ApprovedBy(o.B, o.Log)
	// The machine that wrote the backup held the identity, recorded behind
	// its proof.
	proof, err := foundingproof.Check(foundingproof.Inputs{Kind: devicekind.Machine, Seed: o.Seed, AID: o.Log.AID,
		Log: o.Log.Events, HandOver: present})
	if err != nil {
		t.Fatal(err)
	}
	_, from := openStore(t)
	if err := from.SaveRestoredIdentity(eventsOf(o.Log), IdentityState{AID: o.Log.AID, EventCount: len(o.Log.Events)},
		proof); err != nil {
		t.Fatal(err)
	}
	snap := snapshotOf(t, from)

	for _, c := range []struct {
		what     string
		handOver *foundingproof.HandOver
	}{
		{"a restore nobody approved", nil},
		{"approved by an owner the last change removed", o.ApprovedBy(o.A, o.Log)},
	} {
		_, into := openStore(t)
		_, err := into.ImportSnapshotProving(snap, SeedAndKind{Seed: o.Seed, Kind: devicekind.Machine, HandOver: c.handOver})
		if !errors.Is(err, foundingproof.ErrHandOverNotBorneOut) {
			t.Fatalf("%s: the merge answered %v", c.what, err)
		}
		if got, _ := into.GetIdentity(); got != nil {
			t.Fatalf("%s: a refused merge left %+v", c.what, got)
		}
	}

	_, into := openStore(t)
	if _, err := into.ImportSnapshotProving(snap, SeedAndKind{Seed: o.Seed, Kind: devicekind.Machine, HandOver: present}); err != nil {
		t.Fatalf("approved by an owner now: %v", err)
	}
	got, _ := into.GetIdentity()
	if got == nil || got.AID != o.Log.AID || !got.HandedOver || got.PublicKey != o.BKeys.Public(1) {
		t.Fatalf("the handed-over identity was not recorded as its log stands: %+v", got)
	}
}
