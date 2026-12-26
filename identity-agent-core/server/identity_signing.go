package server

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// The agent's own signing key, where it can derive one.
//
// This is all that remains of the exchange-signing layer. Introductions used to
// be signed as the identity and posted as plaintext, and the signing could not
// work: the identity's key belongs to the owner's device and never reaches the
// agent, so the signature was absent and the far side refused it. Introductions
// now ride the envelope, which is authenticated by the messaging keys the agent
// does hold.
//
// What is left is the weaker vouching for a published keyset — used only by
// identities whose keys this agent derived, and which an identifier that
// commits to its keys does not need at all.
// identitySigningSeed recovers the seed for this agent's current signing key.
//
// Re-derived rather than stored: an identity records the branch its key came
// from and how far along it, precisely so it can be found again. The result is
// checked against the public key the identity actually published, so a wrong
// index fails here rather than producing signatures nobody can verify.
func (s *CoreServer) identitySigningSeed() ([]byte, error) {
	_, seed, err := s.theIdentitySignedAs()
	return seed, err
}

// theIdentitySignedAs is identitySigningSeed with the record it was judged
// and derived on. What this machine signs with the identity's key in force
// asks here, at the moment it signs, and takes no record it read earlier for
// the answer.
func (s *CoreServer) theIdentitySignedAs() (*store.IdentityState, []byte, error) {
	// Nothing is signed as an identity that is being taken away again.
	if s.aPutBackIsUnfinished() {
		return nil, nil, errBeingPutBack
	}
	return s.theIdentityAndItsKey()
}

// theIdentityAndItsKey is theIdentitySignedAs for a put-back, which asks where
// the key is and signs nothing.
func (s *CoreServer) theIdentityAndItsKey() (*store.IdentityState, []byte, error) {
	here, err := s.theIdentityAsItStands()
	if err != nil || here.identity == nil {
		return nil, nil, fmt.Errorf("this agent has no identity to sign as")
	}
	identity := here.identity
	// An identity handed to its owners' devices is not signed for here, whatever
	// its record still says of the key this Identity Agent once held.
	if identity.HandedOver {
		return nil, nil, errKeyElsewhere
	}
	// Nor one whose witnessed log no longer lists this machine's key: its
	// owners named another machine (ADR-087 Amendment 6, rule 10).
	if identity.NoLongerListed != "" {
		return nil, nil, errNoLongerListed
	}
	// Nor one that somebody else rotated, until it is recovered on this
	// device: the rotation retired the keys this copy holds.
	if s.signsNothingAfterARotationElsewhere(here) {
		return nil, nil, errRotatedElsewhere
	}
	// Two different failures, told apart because they call for different
	// things. A seed stored here that cannot be read right now (a keychain or
	// enclave not available to this process) is a fault to report, and the
	// key is still this machine's. A seed that derives some other key than the
	// one this identity published, such as a machine's own device-local seed,
	// means the key is held on another device.
	rootSeed, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errKeyUnavailable, err)
	}
	// Where the log already names a later key than the record does, the log
	// is what everybody verifies by.
	key, err := here.theKeyTheLogNames()
	if err != nil {
		return nil, nil, err
	}
	if key != "" {
		seed, _, err := s.ownKeyOf(identity, key)
		return identity, seed, err
	}
	seed, err := identitySigningSeedFrom(identity, rootSeed)
	return identity, seed, err
}

// identitySigningSeedFrom is the one derivation of the identity's current signing key from a root seed, checked
// against the public key the identity recorded (errKeyElsewhere when it is another).
func identitySigningSeedFrom(identity *store.IdentityState, rootSeed []byte) ([]byte, error) {
	seed, err := ownKeyPathOf(identity).SigningSeed(rootSeed, identity.KeyGeneration)
	if err != nil {
		return nil, fmt.Errorf("%w: could not derive this identity's signing key: %w", errKeyUnavailable, err)
	}
	derived := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if identity.PublicKey != "" && derived != identity.PublicKey {
		return nil, errKeyElsewhere
	}
	return seed, nil
}

// errKeyUnavailable is the identity's key held here and not readable right
// now. Nothing waits for another device on it: there is none.
// ownSeedForKey is the seed of key, one of this identity's own signing keys,
// where this Identity Agent derives it: any generation from founding to the
// one after next, at the identity's recorded derivation index. A key it does
// not derive is elsewhere, whatever this Identity Agent's own seed is.
func (s *CoreServer) ownSeedForKey(key string) ([]byte, error) {
	seed, _, err := s.ownKeyAt(key)
	return seed, err
}

// ownKeyAt is ownSeedForKey with the generation the key is at.
func (s *CoreServer) ownKeyAt(key string) ([]byte, int, error) {
	identity, current, err := s.theIdentitySignedAs()
	if err != nil {
		return nil, 0, err
	}
	clear(current)
	return s.ownKeyOf(identity, key)
}

// ownKeyOf is ownKeyAt without asking whether this machine signs as the
// identity now: the seed of key, where the identity's key path makes it at a
// generation up to two past the one recorded, and its generation.
func (s *CoreServer) ownKeyOf(identity *store.IdentityState, key string) ([]byte, int, error) {
	rootSeed, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errKeyUnavailable, err)
	}
	defer clear(rootSeed)
	// The restored machine's new key, before the rotation naming it is
	// recorded, comes through the salt held for it.
	if salt, seed, ok := s.theRestoredSaltMakes(identity, key); ok {
		clear(salt)
		return seed, identity.KeyGeneration + 1, nil
	}
	path := ownKeyPathOf(identity)
	for gen := 0; gen <= identity.KeyGeneration+2; gen++ {
		seed, err := path.SigningSeed(rootSeed, gen)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %w", errKeyUnavailable, err)
		}
		if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) == key {
			return seed, gen, nil
		}
	}
	return nil, 0, errKeyElsewhere
}

// foundingSeedForKey is the seed of key where it is the founding key this
// Identity Agent derives for an identity of its own (index 0, generation 0, as
// foundingKeyIsOurs reads it), before any identity is recorded here.
//
// It signs only a founding whose whole key chain is this Identity Agent's: the
// key it names, and a next-key commitment to the key it derives next (with,
// where it makes one, its own post-quantum commitment), so a founding that
// pairs this Identity Agent's key with somebody else's next key is not signed
// here, since that would hand the next rotation to them.
func (s *CoreServer) foundingSeedForKey(key string, raw []byte) ([]byte, error) {
	rootSeed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return nil, err
	}
	seed, err := deviceFoundingPath.SigningSeed(rootSeed, 0)
	if err != nil {
		return nil, err
	}
	if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) != key {
		return nil, errKeyElsewhere
	}
	nextSeed, err := deviceFoundingPath.SigningSeed(rootSeed, 1)
	if err != nil {
		return nil, err
	}
	next := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(nextSeed).Public().(ed25519.PublicKey))
	ev, err := keri.ParseEvent(raw)
	if err != nil || (ev.Ilk != "icp" && ev.Ilk != "dip") {
		return nil, errKeyElsewhere
	}
	classical, err := iacrypto.NextKeyDigest(next)
	if err != nil {
		return nil, err
	}
	allowed := [][]string{{classical}}
	if withPQ, _ := s.postQuantumPreRotationAt(deviceFoundingPath, next, 0); len(withPQ) == 2 {
		allowed = append(allowed, withPQ)
	}
	for _, want := range allowed {
		if slices.Equal(ev.NextDigest, want) {
			return seed, nil
		}
	}
	return nil, fmt.Errorf("%w: the founding commits to a next key this Identity Agent does not derive", errKeyElsewhere)
}

// ownKeyPathOf is where identity's own keys are derived: its index and, for
// an identity founded by an exchange, its founding salt (ADR-087 Amendment 1
// item 4). Every derivation of this Identity Agent's own classical or
// post-quantum keys goes through it.
func ownKeyPathOf(identity *store.IdentityState) backup.OwnKeyPath {
	return backup.OwnKeyPath{Index: identity.DerivationIndex, Salt: identity.FoundingSalt}
}

// ownKeyPath is ownKeyPathOf for the identity this Identity Agent holds, or
// the device founding path where it holds none yet.
func (s *CoreServer) ownKeyPath() backup.OwnKeyPath {
	if s.DataStore != nil {
		if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
			return ownKeyPathOf(identity)
		}
	}
	return deviceFoundingPath
}

// deviceFoundingPath is where an identity founded on the device that holds its
// recovery phrase takes its keys: branch 0, with no founding salt.
var deviceFoundingPath = backup.OwnKeyPath{Index: 0}

var errKeyUnavailable = errors.New("this machine holds the identity's key and cannot read it right now")

var errBeingPutBack = fmt.Errorf("%w: an earlier recovery is being put back on this device", errKeyUnavailable)

// keyCanSign says whether this Identity Agent can sign as its identity now:
// nil, errKeyElsewhere where the key is held on another device, or
// errKeyUnavailable where it is held here and cannot be read.
func (s *CoreServer) keyCanSign() error {
	_, err := s.identitySigningSeed()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errKeyElsewhere):
		return errKeyElsewhere
	case errors.Is(err, errKeyUnavailable):
		return err
	}
	return fmt.Errorf("%w: %w", errKeyUnavailable, err)
}

// keyIsElsewhere reports whether the identity's key is genuinely held on
// another device.
func (s *CoreServer) keyIsElsewhere() bool {
	return errors.Is(s.keyCanSign(), errKeyElsewhere)
}

// foundingKeyIsOurs says whether publicKey and nextPublicKey, offered as the
// keys an identity is to be founded with and commit to, are the keys this
// agent derives itself for a new identity: generations 0 and 1 on branch 0 of
// the root seed it holds, the chain identitySigningSeed and ownRotationKeys
// follow once it is founded. Both, so that "ours" means the whole founding
// chain is this agent's: a founding with this agent's first key and somebody
// else's next key is not one it may add its own keys to. False where no root
// seed is held or either key is any other.
func (s *CoreServer) foundingKeyIsOurs(publicKey, nextPublicKey string) bool {
	rootSeed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return false
	}
	for gen, offered := range []string{publicKey, nextPublicKey} {
		seed, err := deviceFoundingPath.SigningSeed(rootSeed, gen)
		if err != nil {
			return false
		}
		canonical, err := iacrypto.CanonicalVerkeyQB64(offered)
		if err != nil || canonical != iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) {
			return false
		}
	}
	return true
}
