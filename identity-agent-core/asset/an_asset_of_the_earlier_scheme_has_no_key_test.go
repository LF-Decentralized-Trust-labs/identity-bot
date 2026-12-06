package asset

import "testing"

// An asset made at an index of the earlier tree is not taken to have a key
// this Identity Agent makes (ADR-089 Amendment 1, decision 13).
func TestAnAssetOfTheEarlierSchemeHasNoKey(t *testing.T) {
	if (Asset{ID: "a1", KeyScheme: 0}).HasKey() {
		t.Fatal("an asset of the earlier scheme is said to have a key this Identity Agent makes")
	}
	if !(Asset{ID: "a2", KeyScheme: KeySchemeOfTheContract}).HasKey() {
		t.Fatal("an asset of the key derivation contract is said to have no key")
	}
}
