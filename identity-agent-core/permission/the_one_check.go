package permission

import (
	"fmt"

	"identity-agent-core/authprovider"
)

// The one check every governed action passes.
//
// A person acting through a controller and an AI agent invoking a capability
// are judged by this one function (ADR-050), so the rule is written once.
//
// It asks two questions, in order:
//
//  1. Is this person's identity score at least the action's minimum? The
//     minimum is 80 unless the action sets another. An action marked
//     NoMinimumScore needs no score, so this question is not asked of it.
//  2. May this person do this action? Always yes until roles are built.
//
// It compares a score with a number, never one named level with another. A
// level is a rounded-off copy of the score, kept for display.
//
// What it does not decide: the owner-only actions, which no score opens. Those
// are refused before this is asked (see the controller rules in the server).

// DefaultMinimumScore is what an action needs when it sets nothing else.
const DefaultMinimumScore = 80

// NoMinimumScore marks an action that needs no identity score: anybody who may
// otherwise do it does so at every score, and with nothing measured.
//
// It is a mark and not a score, and is told apart from an action that says
// nothing (zero): an action somebody forgot to set still needs
// DefaultMinimumScore, and is not opened to everybody. It is the lowest 32-bit
// number so that no slip of the hand (-1, -80) is read as it: every other
// negative number is a mistake and refuses everybody.
const NoMinimumScore = -1 << 31

// Action is something a person asks to do.
type Action struct {
	// Name says which action, for the refusal and the record: a capability's
	// id, or a route as "METHOD /pattern".
	Name string
	// MinimumScore is the score the action needs. Zero means
	// DefaultMinimumScore, and NoMinimumScore means it needs none. Any other
	// negative value is a mistake in whatever set it, and refuses everybody
	// rather than quietly letting everybody through.
	MinimumScore int
}

// NeedsNoScore reports whether the action is marked as needing no score.
func (a Action) NeedsNoScore() bool { return a.MinimumScore == NoMinimumScore }

// TheScoreItNeeds is the action's minimum with the default applied, and zero
// for an action that needs none. Zero here does not mean that a score has to
// have been measured: ask NeedsNoScore for that.
func (a Action) TheScoreItNeeds() int {
	switch a.MinimumScore {
	case 0:
		return DefaultMinimumScore
	case NoMinimumScore:
		return 0
	}
	return a.MinimumScore
}

// Person is who is asking, as far as the check needs.
type Person struct {
	// AID identifies the person, or the AI agent acting under one.
	AID string
	// Authenticated is how sure this Identity Agent is that it is them.
	Authenticated authprovider.Result
}

// MayThisPersonDoThis is the one check. It returns why when it refuses, naming
// which of the two questions failed, so the person is told what would let them
// through rather than only that something stopped them.
func MayThisPersonDoThis(action Action, who Person) (bool, string) {
	if ok, why := theScoreIsEnough(action, who); !ok {
		return false, why
	}
	if ok, why := whatThisPersonMayDo(action, who); !ok {
		return false, why
	}
	return true, ""
}

// theScoreIsEnough is the score question.
func theScoreIsEnough(action Action, who Person) (bool, string) {
	if action.NeedsNoScore() {
		return true, ""
	}
	if action.MinimumScore < 0 {
		return false, fmt.Sprintf(
			"%s is set to need a score of %d, which is not a score, so nobody may do it until that is corrected",
			action.Name, action.MinimumScore)
	}
	if !who.Authenticated.Measured {
		return false, "nothing has measured how sure we are this is the person"
	}
	if needs := action.TheScoreItNeeds(); who.Authenticated.Score < needs {
		return false, fmt.Sprintf(
			"this needs an identity score of at least %d, and this person's is %d",
			needs, who.Authenticated.Score)
	}
	return true, ""
}

// whatThisPersonMayDo is the permission question: may this person do this
// action at all, whatever their score.
//
// A placeholder that always says yes, because roles (owner, admin, employee)
// are not built yet. When they are, this is the one function that changes.
func whatThisPersonMayDo(Action, Person) (bool, string) {
	return true, ""
}
