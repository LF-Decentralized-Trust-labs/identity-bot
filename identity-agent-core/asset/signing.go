package asset

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"identity-agent-core/drivers"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// An asset's key is purpose 3 of the key derivation contract
// (contracts/key-derivation/): made from the owner's root and the asset's own
// id, 16 random bytes written as 32 lower-case hexadecimal characters. Two
// assets cannot share a key, because two ids cannot be the same without a
// broken random source, and the key is found again from the words and the
// asset's record.

// KeySchemeOfTheContract is the KeyScheme of an asset whose key is made by the
// key derivation contract.
const KeySchemeOfTheContract = 1

// HasKey reports whether this Identity Agent makes a key for the asset: one
// made from its id. An asset enrolled with a key held elsewhere has none.
func (a Asset) HasKey() bool {
	return a.KeyScheme == KeySchemeOfTheContract
}

// EarlierSchemeAssets counts the assets in dataDir's assets.json whose key was
// made at an index of the earlier tree: a record with a signing index and no
// key scheme. This build does not read their keys, and would take each for an
// asset enrolled with a key held elsewhere (ADR-089 Amendment 1). A file that
// cannot be read counts none: the store reports that itself.
func EarlierSchemeAssets(dataDir string) int {
	raw, err := os.ReadFile(filepath.Join(dataDir, "assets.json"))
	if err != nil {
		return 0
	}
	var held map[string]struct {
		SigningIndex int `json:"signing_index"`
		KeyScheme    int `json:"key_scheme"`
	}
	if json.Unmarshal(raw, &held) != nil {
		return 0
	}
	n := 0
	for _, a := range held {
		if a.SigningIndex != 0 && a.KeyScheme == 0 {
			n++
		}
	}
	return n
}

// newAssetID is a new asset's id: 16 random bytes in lower-case hexadecimal.
// The asset's key is made from its id (purpose 3), so the draw goes through
// draw, which records it before anything is made from it and draws again on a
// repeat (ADR-089 Amendment 1). Where no random bytes can be had, no asset is
// made.
func newAssetID(draw func(n int) ([]byte, error)) (string, error) {
	if draw == nil {
		// An id drawn with no record of the draw could be drawn again: an
		// asset is made only where draws are recorded.
		return "", fmt.Errorf("no asset was made: this handler records no draws")
	}
	b, err := draw(16)
	if err != nil {
		return "", fmt.Errorf("no asset was made: %w", err)
	}
	return fmt.Sprintf("%x", b), nil
}

// assetSeedAt is the asset's key of generation.
func assetSeedAt(root []byte, a Asset, generation uint32) ([]byte, error) {
	if a.KeyScheme == KeySchemeOfTheContract {
		key, err := keyderivation.Ed25519Key(root, keyderivation.Asset, 0, []byte(a.ID), generation)
		if err != nil {
			return nil, err
		}
		return key.Seed(), nil
	}
	return nil, fmt.Errorf("%s has no key this Identity Agent makes", a.DisplayName)
}

// AssetSigningSeed is the asset's signing seed, made again from the owner's
// root seed. The raw seed is never stored.
func AssetSigningSeed(dataDir string, a Asset) ([]byte, error) {
	root, err := secureenclave.LoadRootSeed(dataDir)
	if err != nil {
		return nil, err
	}
	return assetSeedAt(root, a, 0)
}

// FoundingSigner signs an asset's founding with its key, which the engine
// does not hold until the asset exists.
func FoundingSigner(dataDir string, a Asset) drivers.FoundingSigner {
	return func(raw []byte) (string, error) {
		seed, err := AssetSigningSeed(dataDir, a)
		if err != nil {
			return "", err
		}
		return login.FoundingSigner(seed)(raw)
	}
}

// DeriveAssetKeypair makes the asset's current and next public keys again, so
// its founding event, and so its identifier, can be made again after a
// restart (the engine's state is in memory).
func DeriveAssetKeypair(dataDir string, a Asset) (pub, nextPub ed25519.PublicKey, err error) {
	root, err := secureenclave.LoadRootSeed(dataDir)
	if err != nil {
		return nil, nil, err
	}
	seed, err := assetSeedAt(root, a, 0)
	if err != nil {
		return nil, nil, err
	}
	nextSeed, err := assetSeedAt(root, a, 1)
	if err != nil {
		return nil, nil, err
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey),
		ed25519.NewKeyFromSeed(nextSeed).Public().(ed25519.PublicKey), nil
}

// aNewAssetsKey is the id and the keys of an asset about to be made.
func (h *Handler) aNewAssetsKey() (Asset, ed25519.PublicKey, ed25519.PublicKey, error) {
	id, err := newAssetID(h.DrawForAnID)
	if err != nil {
		return Asset{}, nil, nil, err
	}
	a := Asset{ID: id, KeyScheme: KeySchemeOfTheContract}
	pub, nextPub, err := DeriveAssetKeypair(h.dataDir, a)
	if err != nil {
		return Asset{}, nil, nil, err
	}
	return a, pub, nextPub, nil
}
