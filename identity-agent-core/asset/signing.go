package asset

import (
	"crypto/ed25519"
	"hash/crc32"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// assetIndexBase keeps asset HD indices in a high namespace, separate from the low
// sequential indices used by per-user login relationships, so the two never collide.
const assetIndexBase = 0x40000000

// signingIndexForID derives a stable HD index for an asset from its immutable ID.
// Deterministic + stable (survives restarts), unique per asset for any realistic count.
func signingIndexForID(id string) int {
	return assetIndexBase + int(crc32.ChecksumIEEE([]byte(id))&0x0FFFFFFF)
}

// storedRootSeed is the root seed stored here. It is read, never made: where
// none is stored an asset has no key (secureenclave.ErrNoRootSeed).
func storedRootSeed(dataDir string) ([]byte, error) {
	return secureenclave.LoadRootSeed(dataDir)
}

// AssetSigningSeed re-derives an asset's Ed25519 signing seed from the controller root seed
// (secure storage) and the asset's persisted SigningIndex. The raw seed is never
// stored — only the root (in the enclave) and the index (on the asset record).
func AssetSigningSeed(dataDir string, signingIndex int) ([]byte, error) {
	root, err := secureenclave.LoadRootSeed(dataDir)
	if err != nil {
		return nil, err
	}
	return backup.DerivePairwiseSeed(root, signingIndex, 0)
}

// FoundingSigner signs an asset's founding with the key derived at
// signingIndex, which the engine does not hold until the asset exists.
func FoundingSigner(dataDir string, signingIndex int) drivers.FoundingSigner {
	return func(raw []byte) (string, error) {
		seed, err := AssetSigningSeed(dataDir, signingIndex)
		if err != nil {
			return "", err
		}
		return login.FoundingSigner(seed)(raw)
	}
}

// DeriveAssetKeypair re-derives an asset's current + next Ed25519 public keys
// (HD: root + signing index). The derivation is deterministic, so an asset's
// inception event — and therefore its AID — can be regenerated after a restart
// (the KERI driver's state is in-memory).
func DeriveAssetKeypair(dataDir string, signingIndex int) (pub, nextPub ed25519.PublicKey, err error) {
	return deriveAssetKeypair(dataDir, signingIndex)
}

// deriveAssetKeypair derives the current + next Ed25519 public keys for an asset at the
// given signing index, used at inception so the asset's KEL key == the key it signs with.
func deriveAssetKeypair(dataDir string, signingIndex int) (pub, nextPub ed25519.PublicKey, err error) {
	root, err := storedRootSeed(dataDir)
	if err != nil {
		return nil, nil, err
	}
	seed, err := backup.DerivePairwiseSeed(root, signingIndex, 0)
	if err != nil {
		return nil, nil, err
	}
	nextSeed, err := backup.DerivePairwiseSeed(root, signingIndex, 1)
	if err != nil {
		return nil, nil, err
	}
	pub = ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	nextPub = ed25519.NewKeyFromSeed(nextSeed).Public().(ed25519.PublicKey)
	return pub, nextPub, nil
}
