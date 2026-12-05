package asset

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"hash/crc32"
	"regexp"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave/seedwraptest"
)

func aHandlerWithARoot(t *testing.T) (*Handler, []byte) {
	t.Helper()
	dir := t.TempDir()
	root := bytes.Repeat([]byte{0x5a}, 64)
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, root); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// As the core wires it, every id drawn through a record of draws; here a
	// plain draw stands in for one.
	h.DrawForAnID = func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := rand.Read(b)
		return b, err
	}
	return h, root
}

// A new asset's key is purpose 3 of the key derivation contract: made from
// the owner's root and the asset's own id, 32 lower-case hexadecimal
// characters of random bytes.
func TestANewAssetsKeyIsMadeFromItsID(t *testing.T) {
	h, root := aHandlerWithARoot(t)
	a, pub, next, err := h.aNewAssetsKey()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(a.ID) || a.KeyScheme != KeySchemeOfTheContract {
		t.Fatalf("a new asset is %+v", a)
	}
	want, err := keyderivation.Ed25519Key(root, keyderivation.Asset, 0, []byte(a.ID), 0)
	if err != nil {
		t.Fatal(err)
	}
	wantNext, _ := keyderivation.Ed25519Key(root, keyderivation.Asset, 0, []byte(a.ID), 1)
	if !pub.Equal(want.Public()) || !next.Equal(wantNext.Public()) {
		t.Fatal("the asset's keys are not the contract's keys for its id")
	}
	seed, err := AssetSigningSeed(h.dataDir, a)
	if err != nil || !bytes.Equal(seed, want.Seed()) {
		t.Fatalf("the asset signs with another key: %v", err)
	}
	if !a.HasKey() || (Asset{}).HasKey() {
		t.Fatal("HasKey does not say which assets this Identity Agent makes a key for")
	}
}

// Two assets cannot share a key. Before, an asset's key sat at an index taken
// from 28 bits of a checksum of its id, so two ids whose checksums agreed got
// one key. Found here: two such ids, which as assets of the earlier scheme
// share a key, and as assets of the contract have two.
func TestTwoAssetsWhoseEarlierIndexCollidedHaveTwoKeys(t *testing.T) {
	h, root := aHandlerWithARoot(t)
	earlierIndex := func(id string) int { return 0x40000000 + int(crc32.ChecksumIEEE([]byte(id))&0x0FFFFFFF) }
	seen := map[int]string{}
	var a, b string
	for i := 0; a == ""; i++ {
		id := fmt.Sprintf("%032x", i)
		if other, ok := seen[earlierIndex(id)]; ok {
			a, b = other, id
		}
		seen[earlierIndex(id)] = id
	}
	earlierKey := func(id string) ed25519.PublicKey {
		seed, err := backup.DerivePairwiseSeed(root, earlierIndex(id), 0)
		if err != nil {
			t.Fatal(err)
		}
		return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	}
	key := func(x Asset) ed25519.PublicKey {
		pub, _, err := DeriveAssetKeypair(h.dataDir, x)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	if !earlierKey(a).Equal(earlierKey(b)) {
		t.Fatal("the ids found do not collide under the earlier index")
	}
	if key(Asset{ID: a, KeyScheme: KeySchemeOfTheContract}).Equal(key(Asset{ID: b, KeyScheme: KeySchemeOfTheContract})) {
		t.Fatalf("%s and %s were given one key", a, b)
	}
}
