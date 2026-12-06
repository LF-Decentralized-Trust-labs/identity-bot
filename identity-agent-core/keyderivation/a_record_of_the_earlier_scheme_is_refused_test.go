package keyderivation

import (
	"errors"
	"testing"
)

// A recorded key scheme is this contract's, the earlier tree's, which is
// refused as such, or one this build does not know.
func TestARecordOfTheEarlierSchemeIsRefused(t *testing.T) {
	if err := CheckScheme(Scheme); err != nil {
		t.Fatalf("the contract's own scheme was refused: %v", err)
	}
	if err := CheckScheme(0); !errors.Is(err, ErrEarlierScheme) {
		t.Fatalf("the earlier scheme was answered %v", err)
	}
	if err := CheckScheme(2); err == nil || errors.Is(err, ErrEarlierScheme) {
		t.Fatalf("an unknown scheme was answered %v", err)
	}
}
