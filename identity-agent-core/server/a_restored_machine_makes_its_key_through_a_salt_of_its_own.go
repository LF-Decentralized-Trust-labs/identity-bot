package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/ownkeys"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A MACHINE RESTORED BY ITS OWNERS' APPROVAL MAKES ITS NEW KEY THROUGH A SALT
// OF ITS OWN (ADR-087 Amendment 6, rule 10; ADR-029 Amendment 12).
//
// The archive brings the restored machine the root seed and the identity's key
// path, which the machine it replaces holds too. A new key taken from them
// alone, at any generation, is one the old machine can also make, so the old
// machine, if it is still running, finds its own key in the recovery rotation
// and never stops signing. So the restored machine makes a salt of its own,
// at random, the first time it names its new key, and takes that key, and
// every own key after it, through that salt. The old machine never sees it:
// it is held here under the gate until the restore is live, and from the
// recovery rotation on it is kept in the identity record in place of the
// archive's salt; a backup of an owned machine is sealed only to its owners.
//
// The archive's seed still makes everything else the identity holds: its data
// and its relationships (the pairwise identifiers and the messaging keys).

// restoredKeySaltFile is where the salt waits, under the gate, from the moment
// the restored machine names its new key until the restore is live. It is not
// carried in a backup.
var restoredKeySaltFile = filepath.Join("secureenclave", "restored_key_salt")

// restoredKeySaltUse names the salt to the wrapper and the gate.
const restoredKeySaltUse = "restored machine key salt"

func init() {
	secureenclave.RegisterGateSealedKeyFile(restoredKeySaltFile, restoredKeySaltUse)
}

// theRestoredMachinesSalt is the salt held for the restored machine's new key,
// made and held first where create is true and none is held. nil, nil where none
// is held and create is false.
func (s *CoreServer) theRestoredMachinesSalt(create bool) ([]byte, error) {
	path := filepath.Join(s.DataDir, restoredKeySaltFile)
	held, err := os.ReadFile(path)
	switch {
	case err == nil:
		salt, _, _, err := secureenclave.OpenKeyHeldUnderTheGate(s.DataDir, restoredKeySaltUse, held)
		if err != nil {
			return nil, fmt.Errorf("the salt of this machine's new key cannot be opened: %w", err)
		}
		if len(salt) != ownkeys.FoundingSaltSize {
			return nil, fmt.Errorf("the salt held for this machine's new key is %d bytes", len(salt))
		}
		return salt, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("the salt of this machine's new key cannot be read: %w", err)
	case !create:
		return nil, nil
	}
	salt := make([]byte, ownkeys.FoundingSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	letGo := secureenclave.KeepTheGateKey(s.DataDir) // across the seal and the write
	sealed, err := secureenclave.HoldKeyUnderTheGate(s.DataDir, restoredKeySaltUse, salt)
	if err != nil {
		letGo()
		return nil, fmt.Errorf("the salt of this machine's new key cannot be held: %w", err)
	}
	// Create, not Write: where another pass made one first, its salt is the
	// one the new key was named with.
	err = atomicfile.Create(path, sealed, 0600)
	letGo()
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return s.theRestoredMachinesSalt(false)
		}
		return nil, err
	}
	return salt, nil
}

// forgetTheRestoredMachinesSalt removes the held salt: once the restore is
// live, the identity record keeps it, and once an owner abandons the restore,
// nothing is to sign with it. A restore that ends refused keeps it, even
// where its rotation was recorded before the refusal put the database back:
// the rotation may already be with the witnesses, and the restore begun again
// from the same archive takes that rotation, whose machine key only this salt
// makes.
func (s *CoreServer) forgetTheRestoredMachinesSalt() {
	_ = os.Remove(filepath.Join(s.DataDir, restoredKeySaltFile))
}

// restoredPathOf is identity's key path through salt in place of its own.
func restoredPathOf(identity *store.IdentityState, salt []byte) backup.OwnKeyPath {
	return backup.OwnKeyPath{Index: identity.DerivationIndex, Salt: salt}
}

// theRestoredMachinesNewSeed is the seed of the key the restored machine names
// for itself in its recovery rotation: the generation after the one in force,
// through the salt it made. The caller clears it.
func (s *CoreServer) theRestoredMachinesNewSeed(identity *store.IdentityState, root []byte) ([]byte, error) {
	salt, err := s.theRestoredMachinesSalt(true)
	if err != nil {
		return nil, err
	}
	defer clear(salt)
	return restoredPathOf(identity, salt).SigningSeed(root, identity.KeyGeneration+1)
}

// theRestoredSaltMakes reports whether key is the restored machine's new key,
// made through the salt held for it at the generation after identity's, and
// answers the salt and the seed where it is. The caller clears both.
func (s *CoreServer) theRestoredSaltMakes(identity *store.IdentityState, key string) (salt, seed []byte, ok bool) {
	salt, err := s.theRestoredMachinesSalt(false)
	if err != nil || salt == nil {
		return nil, nil, false
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		clear(salt)
		return nil, nil, false
	}
	defer clear(root)
	seed, err = restoredPathOf(identity, salt).SigningSeed(root, identity.KeyGeneration+1)
	if err != nil || iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) != key {
		clear(salt)
		clear(seed)
		return nil, nil, false
	}
	return salt, seed, true
}

// moveToTheRestoredSalt sets own, about to be saved with key as the key in
// force, to the restored machine's salt and the generation after its own,
// where key is the restored machine's new key. It reports whether it did.
func (s *CoreServer) moveToTheRestoredSalt(own *store.IdentityState, key string) bool {
	salt, seed, ok := s.theRestoredSaltMakes(own, key)
	if !ok {
		return false
	}
	clear(seed)
	own.FoundingSalt = salt
	own.KeyGeneration++
	return true
}

// theRestoredMachinesNextKey is the restored machine's new key, for the
// owners' ceremony a restore opens: inForce must be the key the archive's path
// makes now, as for theMachinesNextKey.
func (s *CoreServer) theRestoredMachinesNextKey(identity *store.IdentityState, inForce string) (string, error) {
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return "", fmt.Errorf("no key material to derive the machine's new key from: %w", err)
	}
	defer clear(root)
	current, err := ownKeyPathOf(identity).SigningSeed(root, identity.KeyGeneration)
	if err != nil {
		return "", err
	}
	made := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(current).Public().(ed25519.PublicKey))
	clear(current)
	if made != inForce {
		return "", fmt.Errorf("the key the organisation lists for its machine is not this machine's, so this machine names no new one")
	}
	seed, err := s.theRestoredMachinesNewSeed(identity, root)
	if err != nil {
		return "", err
	}
	defer clear(seed)
	return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)), nil
}

// theRestoredSaltMakesWith reports whether one of seeds makes key through the
// salt held for the restored machine's new key, at the generation after
// identity's: a restore's check of the witnessed log, before the archive's
// seed is stored.
func (s *CoreServer) theRestoredSaltMakesWith(identity *store.IdentityState, key string, seeds [][]byte) bool {
	salt, err := s.theRestoredMachinesSalt(false)
	if err != nil || salt == nil {
		return false
	}
	defer clear(salt)
	for _, root := range seeds {
		seed, err := restoredPathOf(identity, salt).SigningSeed(root, identity.KeyGeneration+1)
		if err != nil {
			continue
		}
		made := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		clear(seed)
		if made == key {
			return true
		}
	}
	return false
}
