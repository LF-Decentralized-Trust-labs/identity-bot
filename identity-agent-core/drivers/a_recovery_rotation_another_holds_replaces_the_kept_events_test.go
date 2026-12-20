package drivers_test

import (
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
)

// heldAt judges the event of theirs at place sn against mine, the log kept,
// as whoever keeps a log judges what another party holds of it.
func heldAt(t *testing.T, mine, theirs *signedlog.Log, sn int) drivers.TakenPlace {
	t.Helper()
	log, err := keri.ValidateSignedKEL(mine.Messages())
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(theirs.Raws[sn])
	if err != nil {
		t.Fatal(err)
	}
	found, _ := drivers.JudgeHeldAtTakenPlace(log, mine.Messages(), ev, theirs.Messages()[sn])
	return found
}

// A recovery rotation somebody else holds, at a place where the log kept
// holds only interactions from there on, replaces them: it is not a fork.
// Judged one way only (JudgeAtTakenPlace) it reads as one, which is what the
// kept log's keeper must not record as duplicity.
func TestARecoveryRotationAnotherHoldsReplacesTheKeptInteractions(t *testing.T) {
	base := signedlog.Incept(t, signedlog.NewKeys(t, 4))
	recovered := base.Fork().Rotate()

	for name, kept := range map[string]*signedlog.Log{
		"one interaction":    base.Fork().Interact("one"),
		"three interactions": base.Fork().Interact("one").Interact("two").Interact("three"),
	} {
		if found := heldAt(t, kept, recovered, 1); found != drivers.TakenReplaces {
			t.Errorf("a recovery rotation over %s kept: %v, want it to replace them", name, found)
		}
		log, _ := keri.ValidateSignedKEL(kept.Messages())
		ev, _ := keri.ParseEvent(recovered.Raws[1])
		if one, _ := drivers.JudgeAtTakenPlace(log, kept.Messages(), ev, recovered.Messages()[1]); one != drivers.TakenFork {
			t.Errorf("control: judged one way, a recovery over %s reads %v", name, one)
		}
	}

	// The kept log went on to an establishment event of its own: no recovery
	// replaces that, so the controller signed two establishment branches.
	if found := heldAt(t, base.Fork().Interact("one").Rotate(), recovered, 1); found != drivers.TakenFork {
		t.Errorf("a rotation over a branch that holds a later rotation: %v, want a fork", found)
	}
	// Two rotations at one place are a fork.
	if found := heldAt(t, base.Fork().RotateSealing([]byte(`{"d":"EOther"}`)), recovered, 1); found != drivers.TakenFork {
		t.Errorf("two rotations at one place: %v, want a fork", found)
	}
	// Two interactions at one place are a fork, and the other way round the
	// kept log's own recovery still retires what the other holds.
	if found := heldAt(t, base.Fork().Interact("a"), base.Fork().Interact("b"), 1); found != drivers.TakenFork {
		t.Errorf("two interactions at one place: %v, want a fork", found)
	}
	if found := heldAt(t, recovered, base.Fork().Interact("one"), 1); found != drivers.TakenRetired {
		t.Errorf("an interaction the kept log's recovery replaces: %v, want retired", found)
	}
	// A rotation of this identity that its next key did not sign, but a key
	// the log never committed to, replaces nothing.
	forged := base.Fork().RotateTo(signedlog.NewKeys(t, 2))
	log, _ := keri.ValidateSignedKEL(base.Fork().Interact("one").Messages())
	ev, _ := keri.ParseEvent(forged.Raws[1])
	if ev.Identifier != base.AID {
		t.Fatalf("the forged rotation is %s's, not the identity's", ev.Identifier)
	}
	if found, err := drivers.JudgeHeldAtTakenPlace(log, base.Fork().Interact("one").Messages(), ev, forged.Messages()[1]); found != drivers.TakenUnverified || err == nil {
		t.Errorf("a rotation the identity's next key did not sign: %v %v, want unverified", found, err)
	}
}
