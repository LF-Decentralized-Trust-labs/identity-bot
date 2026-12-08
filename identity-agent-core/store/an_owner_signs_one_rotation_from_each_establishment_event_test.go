package store

import (
	"errors"
	"testing"
	"time"
)

// One rotation of an organisation is kept from each establishment event, for
// good: the same rotation is answered as it was first kept, a different one
// from that establishment event is refused at any place, whichever owner
// identity on this device asks, and both hold after the store is opened again.
func TestAnOwnersDeviceKeepsOneRotationFromEachEstablishmentEvent(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := AnOwnersRotationSignature{OrganisationAID: "EOrg", EstSN: 1, EstDigest: "EEst", SN: 3, PriorDigest: "EInteraction",
		Digest: "EFirst", OwnerAID: "EOwner", Generation: 1, Index: 1}
	if kept, err := s.KeepTheRotationSignedAt(first); err != nil || kept != first {
		t.Fatalf("the first rotation from an establishment event was not kept: %+v %v", kept, err)
	}
	again := first
	again.Generation, again.Index = 7, 4
	if kept, err := s.KeepTheRotationSignedAt(again); err != nil || kept != first {
		t.Fatalf("the same rotation asked again was not answered as first kept: %+v %v", kept, err)
	}
	s.Close()
	if s, err = NewSQLiteStore(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, r := range map[string]AnOwnersRotationSignature{
		"a different rotation at the same place":         {OrganisationAID: "EOrg", EstSN: 1, EstDigest: "EEst", SN: 3, PriorDigest: "EInteraction", Digest: "ESecond", OwnerAID: "EOwner"},
		"a different rotation straight after the event":  {OrganisationAID: "EOrg", EstSN: 1, EstDigest: "EEst", SN: 2, PriorDigest: "EEst", Digest: "ESecond", OwnerAID: "EOwner"},
		"a different rotation by another owner identity": {OrganisationAID: "EOrg", EstSN: 1, EstDigest: "EEst", SN: 2, PriorDigest: "EEst", Digest: "ESecond", OwnerAID: "EOther"},
	} {
		if _, err := s.KeepTheRotationSignedAt(r); !errors.Is(err, ErrAnotherRotationSignedThere) {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
	if signed, err := s.RotationSigned("EOrg", "EFirst", "EOwner"); err != nil || signed == nil || *signed != first {
		t.Fatalf("what was signed reads %+v %v", signed, err)
	}
	if another, err := s.AnotherRotationSignedFrom("EOrg", "EEst", "ESecond"); err != nil || !another {
		t.Fatalf("a different rotation from the establishment event is not read as one: %v %v", another, err)
	}
	// Another establishment event, another organisation: nothing kept there.
	for _, r := range []AnOwnersRotationSignature{
		{OrganisationAID: "EOrg", EstSN: 3, EstDigest: "EFirst", SN: 4, PriorDigest: "EFirst", Digest: "ESecond", OwnerAID: "EOwner"},
		{OrganisationAID: "EOtherOrg", EstSN: 1, EstDigest: "EEst", SN: 2, PriorDigest: "EEst", Digest: "ESecond", OwnerAID: "EOwner"},
	} {
		if _, err := s.KeepTheRotationSignedAt(r); err != nil {
			t.Errorf("%+v was refused: %v", r, err)
		}
	}
}

// A rotation an owner's device signed and whose machine never added its own
// signature must not hold the device at that establishment event for good.
// With the person's confirmation, a different rotation from the same event is
// kept once every rotation signed from it before was signed before the bound
// given, and those are then recorded as abandoned, never signed again. Before
// the bound, the different one is refused and nothing is abandoned.
func TestAnEarlierRotationIsAbandonedOnlyPastItsBound(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	first := AnOwnersRotationSignature{OrganisationAID: "EOrg", EstSN: 1, EstDigest: "EEst", SN: 2, PriorDigest: "EEst",
		Digest: "EFirst", OwnerAID: "EOwner", Generation: 1, Index: 1}
	if _, err := s.KeepTheRotationSignedAt(first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Digest = "ESecond"
	if _, err := s.KeepTheRotationSignedAbandoningTheEarlier(second, time.Now().Add(-time.Hour)); !errors.Is(err, ErrTheEarlierRotationIsTooRecent) {
		t.Fatalf("a different rotation, with the earlier one inside its bound, was answered %v", err)
	}
	if signed, _ := s.RotationSigned("EOrg", "EFirst", "EOwner"); signed == nil || signed.Abandoned {
		t.Fatalf("the earlier rotation was abandoned by a refused request: %+v", signed)
	}
	if kept, err := s.KeepTheRotationSignedAbandoningTheEarlier(second, time.Now().Add(time.Minute)); err != nil || kept != second {
		t.Fatalf("a different rotation, with the earlier one past its bound, was not kept: %+v %v", kept, err)
	}
	if signed, _ := s.RotationSigned("EOrg", "EFirst", "EOwner"); signed == nil || !signed.Abandoned {
		t.Fatalf("the earlier rotation is not recorded as abandoned: %+v", signed)
	}
	if another, err := s.AnotherRotationSignedFrom("EOrg", "EEst", "ESecond"); err != nil || another {
		t.Fatalf("an abandoned rotation still counts as another one signed: %v %v", another, err)
	}
	// The abandoned rotation is never signed again, however it is asked for.
	if _, err := s.KeepTheRotationSignedAt(first); !errors.Is(err, ErrTheRotationWasAbandoned) {
		t.Fatalf("the abandoned rotation asked for again was answered %v", err)
	}
	if _, err := s.KeepTheRotationSignedAbandoningTheEarlier(first, time.Now().Add(time.Minute)); !errors.Is(err, ErrTheRotationWasAbandoned) {
		t.Fatalf("the abandoned rotation asked for again, abandoning the later one, was answered %v", err)
	}
	// The one kept in its place is the one from that event now.
	third := first
	third.Digest = "EThird"
	if _, err := s.KeepTheRotationSignedAt(third); !errors.Is(err, ErrAnotherRotationSignedThere) {
		t.Fatalf("a third rotation from the event was answered %v", err)
	}
}
