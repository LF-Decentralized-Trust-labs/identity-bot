package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/atomicfile"
	"log"
	"net/http"
	"path/filepath"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"
)

// Where the post-quantum pre-rotation key is derived from is
// backup.OwnKeyPath's to say: a fixed branch for an identity with no founding
// salt, so the recovery phrase alone reproduces it, and the identity's own
// branch through its salt for an identity founded by an exchange.

// postQuantumCommitmentRecord is what was committed, kept so a later rotation
// can check it still reproduces before publishing anything.
type postQuantumCommitmentRecord struct {
	// Digest is the commitment written into the founding event's `n`.
	Digest string `json:"digest"`
	// Verkey is the encoded key the digest was taken over.
	Verkey string `json:"verkey"`
	// Code records which CESR code the encoding assumed. Written down because
	// it is the thing most likely to be wrong: if the specification assigns a
	// different code than the one proposed, a rotation must be able to see that
	// this commitment was made under the old assumption rather than discovering
	// it as an unexplained mismatch.
	Code string `json:"code"`
}

func (s *CoreServer) postQuantumCommitmentPath() string {
	return filepath.Join(s.DataDir, "post_quantum_commitment.json")
}

// postQuantumPreRotation builds the pre-rotation commitments for a new identity.
//
// Returns the full digest set for `n` — the classical commitment first, so the
// event keeps the shape every existing reader expects, with the post-quantum
// one added alongside it.
//
// Returns nil on any failure, which leaves the caller founding the identity
// with its single classical commitment exactly as before. That is the right
// trade: what is lost is the option to rotate to a post-quantum key later, and
// refusing to found an identity at all would be a much larger harm than losing
// a future option.
func (s *CoreServer) postQuantumPreRotation(nextPublicKey string) ([]string, *iacrypto.PostQuantumNextKey) {
	return s.postQuantumPreRotationAt(deviceFoundingPath, nextPublicKey, 0)
}

// postQuantumPreRotationAt derives the commitment for a given key generation.
//
// A fresh key per generation, not one key committed over and over. Pre-rotation
// commits to a successor, and a successor that is the same key every time is
// the same key sitting behind every event's commitment — so revealing it once,
// whenever that becomes possible, would spend it for the whole chain rather
// than for one rotation. Generation is what keeps each commitment its own.
//
// Still derived, so a recovery phrase reproduces any generation without a copy
// of anything: the generation is a count the identity already keeps. path is
// the identity's own (ownKeyPathOf), so an identity founded by an exchange
// derives it through its founding salt.
func (s *CoreServer) postQuantumPreRotationAt(path backup.OwnKeyPath, nextPublicKey string, generation int) ([]string, *iacrypto.PostQuantumNextKey) {
	if nextPublicKey == "" {
		return nil, nil
	}

	rootSeed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		log.Printf("[identity-agent-core] INCEPTION: no root seed, so this identity commits "+
			"to no post-quantum key and cannot rotate to one later: %v", err)
		return nil, nil
	}

	seed, err := path.PostQuantumSeed(rootSeed, generation)
	if err != nil {
		log.Printf("[identity-agent-core] INCEPTION: could not derive the post-quantum "+
			"pre-rotation seed: %v", err)
		return nil, nil
	}

	pq, err := iacrypto.PostQuantumNextKeyFromSeed(seed)
	if err != nil {
		log.Printf("[identity-agent-core] INCEPTION: could not derive the post-quantum "+
			"pre-rotation key: %v", err)
		return nil, nil
	}

	// The classical commitment has to be computed here too, because passing a
	// digest set replaces the single one the engine would otherwise derive from
	// the next public key. Getting this wrong is silent — the event still looks
	// right — so it is computed the same way a validator recomputes it, over
	// the key's qb64 text.
	classical, err := iacrypto.NextKeyDigest(nextPublicKey)
	if err != nil {
		log.Printf("[identity-agent-core] INCEPTION: could not commit to the classical "+
			"next key, so no post-quantum commitment is made either: %v", err)
		return nil, nil
	}

	return []string{classical, pq.Digest}, &pq
}

// recordPostQuantumCommitment writes down what the identity committed to.
//
// The key itself is not stored. It derives from the root seed at a fixed
// branch, so the phrase reproduces it and a copy on disk would be one more
// secret to protect for no gain. What is worth keeping is the commitment: a
// rotation can then check it reproduces before publishing, rather than
// discovering at the worst moment that it does not.
func (s *CoreServer) recordPostQuantumCommitment(pq *iacrypto.PostQuantumNextKey) error {
	if pq == nil {
		return nil
	}
	rec := postQuantumCommitmentRecord{
		Digest: pq.Digest,
		Verkey: pq.Verkey,
		Code:   iacrypto.CESRMLDSA65Verkey,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("could not encode the post-quantum commitment: %w", err)
	}
	if err := atomicfile.Write(s.postQuantumCommitmentPath(), data, 0600); err != nil {
		return fmt.Errorf("could not record the post-quantum commitment: %w", err)
	}
	return nil
}

// rotateCarryingTheCommitment rotates an identity, re-committing to a
// post-quantum key in the new next-key set.
//
// KERI replaces `n` wholesale at every event. A commitment is therefore a
// property of the latest event, not of the identity, and one made only at
// founding is gone the moment anything rotates. Renewing it here is what makes
// it durable.
//
// Falls back to the ordinary rotation whenever the commitment cannot be
// derived, for the same reason inception does: an identity that cannot rotate
// is an identity that cannot recover from anything, and losing a future option
// is a far smaller harm than refusing a rotation somebody may be performing
// because they have just been compromised.
func (s *CoreServer) rotateCarryingTheCommitment(name, newPublicKey, newNextPublicKey string) (*drivers.DriverRotationResponse, error) {
	if err := s.mayRotateHere(name); err != nil {
		return nil, err
	}
	if err := s.refuseARotationTheOwnersName(name); err != nil {
		return nil, err
	}
	// On a person's device the keys asked for are the ones its seed derives
	// next, or nothing is built: asked before the engine adds anything, so a
	// refusal leaves the engine and the store agreeing.
	if err := s.refuseKeysThisSeedDoesNotDeriveNext(name, newPublicKey, newNextPublicKey); err != nil {
		return nil, err
	}
	// The generation the identity is rotating INTO, so the commitment made here
	// is not the one the founding event already made.
	generation := 1
	if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
		generation = identity.KeyGeneration + 1
	}
	// AN OWNED IDENTITY KEEPS ITS OWNERS. An establishment event that names
	// no owner leaves the identity owned by nobody (ADR-087 Amendment 6, rule
	// 7), so a rotation of an identity whose log names owners anchors their
	// seals again, in the same order. This is the shape an identity founded
	// with one key and an owner seal at its inception keeps.
	seals, err := s.theOwnerSealsInForce(name)
	if err != nil {
		return nil, err
	}
	digests, _ := s.postQuantumPreRotationAt(s.ownKeyPath(), newNextPublicKey, generation)
	if len(digests) < 2 {
		if len(seals) == 0 {
			return s.KeriDriver.RotateAid(name, newPublicKey, newNextPublicKey)
		}
		d, err := iacrypto.NextKeyDigest(newNextPublicKey)
		if err != nil {
			return nil, fmt.Errorf("the next key cannot be committed to: %w", err)
		}
		digests = []string{d}
	}
	// One key now, two commitments for next — so the signing threshold is one
	// and the next threshold is one. Two would mean an unusable post-quantum
	// commitment leaves the identity unable to rotate again at all.
	var anchors []interface{}
	if len(seals) > 0 {
		anchors = seals
	}
	return s.KeriDriver.RotateToMultisig(name, []string{newPublicKey}, digests, "1", "1", anchors)
}

// codeTheOwnersNameTheMachinesKey refuses a rotation the machine would make by
// itself of an organisation whose owners name its keys (ADR-087 Amendment 6,
// rule 9). The machine's routine change of key is a ceremony that asks for
// one (POST /api/owners/ceremony with "new_machine_key"), which the owners
// sign and the new key signs.
const codeTheOwnersNameTheMachinesKey = "owners_name_the_machines_key"

// errTheOwnersNameTheMachinesKey is codeTheOwnersNameTheMachinesKey's error.
var errTheOwnersNameTheMachinesKey = errors.New("this organisation's owners name its machine's key: " +
	"the machine never rotates by itself, so ask the owners for a new key for the machine")

// refuseARotationTheOwnersName refuses the machine's own rotation of the
// organisation name whose newest establishment event pairs every owner with
// a key: whatever the machine committed to by itself, its signature alone
// meets no next threshold the owners set.
func (s *CoreServer) refuseARotationTheOwnersName(name string) error {
	if s.KeriDriver == nil {
		return nil
	}
	kel, err := s.KeriDriver.GetKel(name)
	if err != nil || kel == nil {
		return nil
	}
	if _, ok := ownersWhoNameTheMachinesKey(kel.KEL); ok {
		return errTheOwnersNameTheMachinesKey
	}
	return nil
}

// writeTheOwnersNameTheMachinesKey answers a refused rotation of the machine
// alone, naming the route that makes it.
func writeTheOwnersNameTheMachinesKey(w http.ResponseWriter) {
	jsonreply.Write(w, http.StatusConflict, map[string]string{
		"error":   codeTheOwnersNameTheMachinesKey,
		"details": errTheOwnersNameTheMachinesKey.Error(),
		"ask":     "POST /api/owners/ceremony {\"new_machine_key\": true}",
	})
}

// errRotationElsewhere is a rotation of this identity asked for where its key
// is on another device.
var errRotationElsewhere = fmt.Errorf("%w: a rotation of this identity is not made here", errKeyElsewhere)

// mayRotateHere refuses a rotation of this identity where its key is on
// another device. The rotation would be appended here unsigned and the key
// logs would no longer agree; a rotation there is made on that device.
func (s *CoreServer) mayRotateHere(name string) error {
	if s.DataStore == nil || s.KeriDriver == nil {
		return nil
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return nil
	}
	if name != identity.AID {
		if kel, err := s.KeriDriver.GetKel(name); err != nil || kel == nil || kel.AID != identity.AID {
			return nil
		}
	}
	if s.keyIsElsewhere() {
		return errRotationElsewhere
	}
	return nil
}

// keyNotHeldHere is what a person is told when an event of their identity is
// asked of this Identity Agent and its key is not held here: on another
// device, or in the app itself.
const keyNotHeldHere = "This identity's key is not held by this Identity Agent: it is on your device or in your app. " +
	"This Identity Agent doesn't make this event itself; the app that holds the key makes it, " +
	"signing it before it is added."

// writeKeyNotHeldHere answers a request that would extend the key log of an
// identity whose key is not held here.
//
// It names the routes a signer that holds the key uses instead: the event is
// prepared there, signed by that signer, and committed signed (ADR-061).
func writeKeyNotHeldHere(w http.ResponseWriter) {
	jsonreply.Write(w, http.StatusConflict, map[string]string{
		"error":   "key_not_held_here",
		"details": keyNotHeldHere,
		"prepare": "POST /api/events/prepare",
		"commit":  "POST /api/events/commit",
	})
}
