package asset

import (
	"os"
	"path/filepath"
	"testing"
)

// An asset made at an index of the earlier tree is not taken to have a key
// this Identity Agent makes, and is counted, so the Identity Agent that holds
// one refuses to start rather than treat it as one enrolled with a key held
// elsewhere (ADR-089 Amendment 1, decisions 13 and 14).
func TestAnAssetOfTheEarlierSchemeHasNoKeyAndIsCounted(t *testing.T) {
	if (Asset{ID: "a1", KeyScheme: 0}).HasKey() {
		t.Fatal("an asset of the earlier scheme is said to have a key this Identity Agent makes")
	}
	if !(Asset{ID: "a2", KeyScheme: KeySchemeOfTheContract}).HasKey() {
		t.Fatal("an asset of the key derivation contract is said to have no key")
	}
	dir := t.TempDir()
	if n := EarlierSchemeAssets(dir); n != 0 {
		t.Fatalf("no assets file counted %d", n)
	}
	held := `{"a1":{"id":"a1","signing_index":4},"a2":{"id":"a2","key_scheme":1},"a3":{"id":"a3"}}`
	if err := os.WriteFile(filepath.Join(dir, "assets.json"), []byte(held), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := EarlierSchemeAssets(dir); n != 1 {
		t.Fatalf("one asset of the earlier scheme was counted as %d", n)
	}
}
