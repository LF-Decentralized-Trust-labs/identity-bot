// Package keyderivation is the one reading of how every key an Identity Agent
// holds for a relationship, an asset or a role is made from its 64-byte root
// (contracts/key-derivation/key-derivation.md).
//
// Every such key is a SLIP-0010 Ed25519 hardened child of the root at
//
//	m / 44' / 0' / 1' / purpose' / n1' / ... / n8' / algorithm' / generation'
//
// where n1 to n8 are the whole SHA-256 of the instance (four bytes, little
// endian) followed by the context, read as eight little-endian 32-bit numbers
// with the top bit of each cleared. The first four are the numbers SLIP-0013
// makes for the same input. The identity's own keys are not made here: they
// stay on the earlier tree under m/44'/0'/0' (package ownkeys), and the two
// trees part at the third step.
//
// A derived child seed is one algorithm's key for ever. The algorithm is a
// hardened step of the path, and this package hands a caller a key of the
// algorithm it asked for, never a bare seed, so no seed can be given to two.
package keyderivation

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"identity-agent-core/iacrypto"
	"identity-agent-core/ownkeys"
)

// tick is what a tick adds: x' is the path element x + 2^31.
const tick = 0x80000000

// RootSize is the only length of root this contract accepts.
const RootSize = 64

// Scheme is the third step of every path made here. The earlier tree, which
// holds the identity's own keys and the rows made before this contract, is 0.
const Scheme = 1

// ErrEarlierScheme refuses a key recorded as made at an index of the earlier
// tree (scheme 0). State from before ADR-089 Amendment 1 is not supported, so
// nothing made there is read but the identity's own keys and a sign-in made
// before sign-ins moved to this contract: an Identity Agent that holds any
// other is founded again.
var ErrEarlierScheme = errors.New("it was made at an index of the earlier tree (key scheme 0), which this build does not read")

// CheckScheme refuses a recorded key scheme other than this contract's: with
// ErrEarlierScheme for 0, and as a scheme this build does not know for any
// other.
func CheckScheme(scheme int) error {
	switch scheme {
	case Scheme:
		return nil
	case 0:
		return ErrEarlierScheme
	}
	return fmt.Errorf("it is of key scheme %d, which this build does not know", scheme)
}

// RandomContextSize is the length of every context that is drawn at random.
const RandomContextSize = 32

// Purpose is the step under the scheme. A purpose not listed here is refused.
type Purpose uint32

const (
	// Contact: a contact, and every other pairwise identifier made for one
	// relationship before the other party is known. Context: 32 random bytes
	// kept in the relationship's row. No instance.
	Contact Purpose = 1
	// NamedParty: a relationship with a named party. Context: the party's
	// KERI identifier, after its key log has been verified to derive it.
	// Instance 0 first; a later instance is a fresh identifier with that party.
	NamedParty Purpose = 2
	// Asset: an asset. Context: the asset record's id, 32 lower-case
	// hexadecimal characters. No instance.
	Asset Purpose = 3
	// RelayEnrolment: an enrolment at a URL relay. Context: "private:" or
	// "public:" and the relay's address in its one form. Instance 0 first.
	RelayEnrolment Purpose = 4
	// Witnessing: the witnessing key. Context: 32 random bytes. No instance.
	Witnessing Purpose = 5
	// LogSigner: the log signer. Context: 32 random bytes. No instance.
	LogSigner Purpose = 6
	// OrganisationOwner: the key a person owns an organisation with. Context:
	// the KERI identifier by which the organisation's key log names this owner.
	// No instance.
	OrganisationOwner Purpose = 7
	// MachineOwner: the owner identity a person owns a machine with. Context:
	// 32 random bytes the machine and its backups carry. No instance.
	MachineOwner Purpose = 8
)

// Algorithm is the step after the eight numbers.
type Algorithm uint32

const (
	// Ed25519: the 32-byte child seed is an Ed25519 seed (RFC 8032).
	Ed25519 Algorithm = 0
	// MLDSA65: the 32-byte child seed is the seed of ML-DSA-65 key generation
	// (FIPS 204).
	MLDSA65 Algorithm = 1
)

// Refusal is a named reason an input is refused. Its Code is stable.
type Refusal struct {
	Code   string
	Detail string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Detail }

func refuse(code, format string, a ...any) error {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...)}
}

var (
	// A KERI identifier as a context: E, H or I (a self-addressing
	// identifier under BLAKE3-256, SHA3-256 or SHA2-256) or D (an Ed25519 key
	// that can rotate), then the text of one zero byte and 32 bytes, so the
	// second character carries four bits and is one of A to P.
	identifierForm = regexp.MustCompile(`^[EHID][A-P][A-Za-z0-9_-]{42}$`)
	assetIDForm    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	relayForm      = regexp.MustCompile(`^(private|public):https://([a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::([1-9][0-9]{0,4}))?$`)
)

// Check refuses every input the contract refuses, and says which rule.
func Check(p Purpose, instance uint32, context []byte, a Algorithm, generation uint32) error {
	switch p {
	case Contact, Witnessing, LogSigner, MachineOwner:
		if len(context) != RandomContextSize {
			return refuse("context_not_32_bytes", "purpose %d takes exactly %d random bytes, not %d", p, RandomContextSize, len(context))
		}
		if instance != 0 {
			return refuse("instance_not_taken", "purpose %d has no instance", p)
		}
	case NamedParty, OrganisationOwner:
		if !identifierForm.Match(context) {
			return refuse("context_not_an_identifier", "purpose %d takes a 44-character identifier of code E, H, I or D", p)
		}
		if p == OrganisationOwner && instance != 0 {
			return refuse("instance_not_taken", "purpose %d has no instance", p)
		}
	case Asset:
		if !assetIDForm.Match(context) {
			return refuse("context_not_an_asset_id", "an asset's context is its id, 32 lower-case hexadecimal characters")
		}
		if instance != 0 {
			return refuse("instance_not_taken", "purpose %d has no instance", p)
		}
	case RelayEnrolment:
		if err := checkRelay(context); err != nil {
			return err
		}
	default:
		return refuse("purpose_not_defined", "purpose %d is not defined", p)
	}
	if a != Ed25519 && a != MLDSA65 {
		return refuse("algorithm_not_defined", "algorithm %d is not defined", a)
	}
	if generation >= tick {
		return refuse("generation_too_large", "generation %d is not below 2^31", generation)
	}
	return nil
}

// checkRelay holds a relay's context to its one form: the mode, https://, a
// host of lower-case labels (RFC 1123: 1 to 63 characters, neither beginning
// nor ending with a hyphen; at most 253 in all), and a port only where it is
// not 443, in decimal with no leading zero.
func checkRelay(context []byte) error {
	m := relayForm.FindSubmatch(context)
	if m == nil {
		return refuse("relay_not_its_one_form", "a relay's context is private: or public:, then https:// and the host, and :port only where the port is not 443")
	}
	host := string(m[2])
	if len(host) > 253 {
		return refuse("relay_not_its_one_form", "a relay's host is at most 253 characters")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return refuse("relay_not_its_one_form", "a label of a relay's host is 1 to 63 characters and neither begins nor ends with a hyphen")
		}
	}
	if port := string(m[3]); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 || n == 443 {
			return refuse("relay_not_its_one_form", "a relay's port is 1 to 65535, and is left out when it is 443")
		}
	}
	return nil
}

// hashInput is the bytes that are hashed for the eight numbers: the instance
// as four little-endian bytes, then the context. Nothing else.
func hashInput(instance uint32, context []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, instance), context...)
}

// nameNumbers is n1 to n8: the SHA-256 of the hash input read as eight
// little-endian 32-bit numbers, the top bit of each cleared.
func nameNumbers(instance uint32, context []byte) [8]uint32 {
	sum := sha256.Sum256(hashInput(instance, context))
	var out [8]uint32
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(sum[4*i:]) &^ tick
	}
	return out
}

// Path is the fourteen path elements of one key, each with its tick applied.
func Path(p Purpose, instance uint32, context []byte, a Algorithm, generation uint32) ([]uint32, error) {
	if err := Check(p, instance, context, a, generation); err != nil {
		return nil, err
	}
	path := make([]uint32, 0, 14)
	path = append(path, 44+tick, 0+tick, Scheme+tick, uint32(p)+tick)
	for _, n := range nameNumbers(instance, context) {
		path = append(path, n+tick)
	}
	return append(path, uint32(a)+tick, generation+tick), nil
}

// childSeed is the 32-byte SLIP-0010 child seed at the path. It is not
// exported: a caller is given a key of one algorithm, never the seed.
func childSeed(root []byte, p Purpose, instance uint32, context []byte, a Algorithm, generation uint32) ([]byte, error) {
	if len(root) != RootSize {
		return nil, refuse("root_not_64_bytes", "a root is %d bytes, not %d", RootSize, len(root))
	}
	path, err := Path(p, instance, context, a, generation)
	if err != nil {
		return nil, err
	}
	return ownkeys.DeriveAt(root, path)
}

// Ed25519Key is the Ed25519 key of this purpose, instance, context and
// generation: the child seed at algorithm 0, used as an RFC 8032 seed.
func Ed25519Key(root []byte, p Purpose, instance uint32, context []byte, generation uint32) (ed25519.PrivateKey, error) {
	seed, err := childSeed(root, p, instance, context, Ed25519, generation)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PostQuantumKey is an ML-DSA-65 key made by this contract. It keeps its
// seed to itself: a caller can sign with it and commit to it, and cannot take
// the seed and make a key of another algorithm from it.
type PostQuantumKey struct {
	// Verkey is the public key's text form under the code 2AAE.
	Verkey string
	// Digest is the commitment to it: the BLAKE3-256 digest, under the code
	// E, of the 2,608 characters of Verkey.
	Digest string
	seed   []byte
}

// Sign is the ML-DSA-65 signature over msg, deterministic and with no context.
func (k PostQuantumKey) Sign(msg []byte) ([]byte, error) {
	return iacrypto.SignMLDSA65FromSeed(k.seed, msg)
}

// DerivePostQuantumKey is the ML-DSA-65 key of this purpose, instance,
// context and generation: the child seed at algorithm 1, used as the 32-byte
// seed of FIPS 204 key generation.
func DerivePostQuantumKey(root []byte, p Purpose, instance uint32, context []byte, generation uint32) (PostQuantumKey, error) {
	seed, err := childSeed(root, p, instance, context, MLDSA65, generation)
	if err != nil {
		return PostQuantumKey{}, err
	}
	k, err := iacrypto.PostQuantumNextKeyFromSeed(seed)
	if err != nil {
		return PostQuantumKey{}, err
	}
	return PostQuantumKey{Verkey: k.Verkey, Digest: k.Digest, seed: k.Seed}, nil
}

// Founding is the founding event of an identifier made from keys of this
// contract, and the identifier it makes.
type Founding struct {
	Raw        []byte
	Identifier string
	// Key is the classical key of generation 0, in force at founding.
	Key ed25519.PrivateKey
}

// NamedPartyFounding is the founding event of a person's relationship with a
// named party, and its identifier: one key (Ed25519, generation 0), two
// next-key digests (Ed25519 generation 1, then the ML-DSA-65 key of
// generation 1), next threshold "1", no witnesses, nothing anchored, under the
// digest code E.
//
// party must be the identifier the party's own verified key log fixes (its
// delegator's where its founding is a delegated one). This function does not
// fetch or verify a key log: a caller that has not verified one has no
// context to give it.
func NamedPartyFounding(root []byte, party string, instance uint32) (Founding, error) {
	context := []byte(party)
	key0, err := Ed25519Key(root, NamedParty, instance, context, 0)
	if err != nil {
		return Founding{}, err
	}
	key1, err := Ed25519Key(root, NamedParty, instance, context, 1)
	if err != nil {
		return Founding{}, err
	}
	pq1, err := DerivePostQuantumKey(root, NamedParty, instance, context, 1)
	if err != nil {
		return Founding{}, err
	}
	res, err := iacrypto.BuildEd25519Inception(
		key0.Public().(ed25519.PublicKey), key1.Public().(ed25519.PublicKey), pq1.Digest)
	if err != nil {
		return Founding{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(res.RawBytesB64)
	if err != nil {
		return Founding{}, err
	}
	return Founding{Raw: raw, Identifier: res.AID, Key: key0}, nil
}

// MachineOwnerSealKey is the X25519 key a machine's backups are sealed to for
// one owner identity: HKDF-SHA256 (RFC 5869) with the root as the input key,
// "identity-agent-backup-seal-salt-v1" as the salt, and as the info
// "identity-agent-backup-seal-owner-v2" followed by the owner identity's 32
// bytes. The 32 bytes of output are the private key as they are, not clamped;
// the public key is X25519 of them and the base point (RFC 7748).
func MachineOwnerSealKey(root, ownerBytes []byte) (private, public []byte, err error) {
	if len(root) != RootSize {
		return nil, nil, refuse("root_not_64_bytes", "a root is %d bytes, not %d", RootSize, len(root))
	}
	if len(ownerBytes) != RandomContextSize {
		return nil, nil, refuse("context_not_32_bytes", "an owner identity's bytes are %d, not %d", RandomContextSize, len(ownerBytes))
	}
	info := append([]byte("identity-agent-backup-seal-owner-v2"), ownerBytes...)
	private, err = hkdf.Key(sha256.New, root, []byte("identity-agent-backup-seal-salt-v1"), string(info), 32)
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return private, key.PublicKey().Bytes(), nil
}
