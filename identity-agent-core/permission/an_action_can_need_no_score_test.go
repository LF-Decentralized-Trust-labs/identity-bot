package permission

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
)

// An action marked as needing no score is open at every score, and to somebody
// nothing has measured.
func TestAnActionThatNeedsNoScoreIsOpenAtEveryScore(t *testing.T) {
	none := Action{Name: "everyday", MinimumScore: NoMinimumScore}
	for _, score := range []int{0, 1, 50, 79, 80, 100} {
		if ok, why := MayThisPersonDoThis(none, atScore(score)); !ok {
			t.Errorf("refused at a score of %d: %s", score, why)
		}
	}
	unmeasured := Person{AID: "ESomebody", Authenticated: authprovider.Unmeasured("nothing")}
	if ok, why := MayThisPersonDoThis(none, unmeasured); !ok {
		t.Errorf("refused with nothing measured: %s", why)
	}
	if !none.NeedsNoScore() || none.TheScoreItNeeds() != 0 {
		t.Errorf("the action says it needs %d", none.TheScoreItNeeds())
	}
}

// An action that says nothing needs 80: saying nothing, or 0, is not saying
// that none is needed.
func TestAnActionThatSaysNothingNeedsEighty(t *testing.T) {
	for _, silent := range []Action{{Name: "forgotten"}, {Name: "forgotten", MinimumScore: 0}} {
		if silent.NeedsNoScore() || silent.TheScoreItNeeds() != 80 {
			t.Errorf("an action that says nothing needs %d", silent.TheScoreItNeeds())
		}
		for _, score := range []int{0, 50, 79} {
			if ok, _ := MayThisPersonDoThis(silent, atScore(score)); ok {
				t.Errorf("open at a score of %d", score)
			}
		}
		if ok, why := MayThisPersonDoThis(silent, atScore(80)); !ok {
			t.Errorf("refused at 80: %s", why)
		}
		who := Person{AID: "ESomebody", Authenticated: authprovider.Unmeasured("nothing")}
		if ok, _ := MayThisPersonDoThis(silent, who); ok {
			t.Error("open with nothing measured")
		}
	}
}

// An action that names a score needs that score, below the default as above it.
func TestAnActionThatNamesAScoreNeedsThatScore(t *testing.T) {
	for _, needs := range []int{1, 50, 90} {
		a := Action{Name: "rated", MinimumScore: needs}
		if ok, _ := MayThisPersonDoThis(a, atScore(needs-1)); ok {
			t.Errorf("an action needing %d is open at %d", needs, needs-1)
		}
		if ok, why := MayThisPersonDoThis(a, atScore(needs)); !ok {
			t.Errorf("an action needing %d is refused at %d: %s", needs, needs, why)
		}
	}
}

// Only the mark itself opens an action. Every other negative number, the ones
// beside the mark too, refuses everybody.
func TestNoOtherNegativeNumberIsTheMark(t *testing.T) {
	who := Person{AID: "ESomebody", Authenticated: authprovider.UntilHumanAuthenticationIsBuilt(time.Now())}
	for _, slip := range []int{-1, -80, -100, NoMinimumScore + 1} {
		if ok, _ := MayThisPersonDoThis(Action{Name: "typo", MinimumScore: slip}, who); ok {
			t.Errorf("a minimum of %d let a caller through", slip)
		}
	}
}

// An app's manifest writes the mark as a number, so the published schema has to
// name the one the check reads.
func TestThePublishedSchemaNamesTheMark(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "contracts", "app-manifest", "app-manifest.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(NoMinimumScore) + " says that it needs no score"; !strings.Contains(string(raw), want) {
		t.Fatalf("the schema does not say %q", want)
	}
}
