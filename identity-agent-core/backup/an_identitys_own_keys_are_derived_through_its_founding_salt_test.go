package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
)

// founding-salt-key-vectors.json is how the keys of an identity founded by an
// exchange come from its root seed and its founding salt (ADR-087 Amendment 1
// item 4): for one fixed phrase, index and salt, each key's path, the child
// seed at the end of it, the seed HMAC-SHA-256 keyed by the salt makes of it,
// and the key made from that. An independent implementation reads it to found
// and recover such an identity as this core does.
//
// When the derivation changes on purpose, regenerate it with
// IA_WRITE_CONTRACTS=1 go test ./backup -run TestFoundingSaltKeyVectorsHold
// and review the diff.
const foundingSaltKeyVectorsPath = "founding-salt-key-vectors.json"

type foundingSaltKeyVectors struct {
	About           string               `json:"about"`
	Mnemonic        string               `json:"mnemonic"`
	BIP39SeedHex    string               `json:"bip39_seed_hex"`
	DerivationIndex int                  `json:"derivation_index"`
	SaltHex         string               `json:"salt_hex"`
	Keys            []saltedClassicalKey `json:"keys"`
	PostQuantum     []saltedPostQuantum  `json:"post_quantum"`
	// FoundingNext is the founding's next-key commitment n: the digest of
	// classical key 1, then the digest of post-quantum key 0.
	FoundingNext []string `json:"founding_next"`
}

type saltedClassicalKey struct {
	Generation    int    `json:"generation"`
	Path          string `json:"path"`
	ChildSeedHex  string `json:"child_seed_hex"`
	SeedHex       string `json:"seed_hex"`
	PublicKeyQB64 string `json:"public_key_qb64"`
}

type saltedPostQuantum struct {
	Generation   int    `json:"generation"`
	Path         string `json:"path"`
	ChildSeedHex string `json:"child_seed_hex"`
	SeedHex      string `json:"seed_hex"`
	Digest       string `json:"digest"`
}

// The vector's salt is a fixed value anybody can recompute, so nothing about
// it depends on a random source.
func vectorSalt() []byte {
	sum := sha256.Sum256([]byte("founding salt test vector"))
	return sum[:]
}

const vectorIndex = 3000001

func computeFoundingSaltKeyVectors(mnemonic string) (foundingSaltKeyVectors, error) {
	bip39, err := MnemonicToBIP39Seed(mnemonic, "")
	if err != nil {
		return foundingSaltKeyVectors{}, err
	}
	salt := vectorSalt()
	path := OwnKeyPath{Index: vectorIndex, Salt: salt}
	out := foundingSaltKeyVectors{
		About: "How the keys of an identity founded by an exchange come from the root seed and its founding salt " +
			"(32 bytes). With r the identity's derivation index, classical key j's child seed is SLIP-0010 Ed25519 at " +
			"m/44'/0'/0'/r'/j' and post-quantum next key j's at m/44'/0'/0'/r'/(7000001+j)', every step hardened. Each " +
			"32-byte child seed is replaced by HMAC-SHA-256 keyed by the salt over it (seed_hex), and the key is made " +
			"from that as from any child seed: Ed25519 for a classical key (public_key_qb64, CESR code D), ML-DSA-65 for a " +
			"post-quantum key, committed to as Blake3-256 over its qb64 text under code 2AAE (digest, code E). " +
			"founding_next is the founding's next-key commitment: classical key 1's digest, then post-quantum key 0's.",
		Mnemonic:        mnemonic,
		BIP39SeedHex:    hex.EncodeToString(bip39),
		DerivationIndex: vectorIndex,
		SaltHex:         hex.EncodeToString(salt),
	}
	for j := 0; j < 3; j++ {
		child, err := DerivePairwiseSeed(bip39, vectorIndex, j)
		if err != nil {
			return out, err
		}
		seed, err := path.SigningSeed(bip39, j)
		if err != nil {
			return out, err
		}
		out.Keys = append(out.Keys, saltedClassicalKey{
			Generation:    j,
			Path:          fmt.Sprintf("m/44'/0'/0'/%d'/%d'", vectorIndex, j),
			ChildSeedHex:  hex.EncodeToString(child),
			SeedHex:       hex.EncodeToString(seed),
			PublicKeyQB64: iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)),
		})
	}
	for j := 0; j < 2; j++ {
		child, err := DerivePairwisePostQuantumSeed(bip39, vectorIndex, j)
		if err != nil {
			return out, err
		}
		seed, err := path.PostQuantumSeed(bip39, j)
		if err != nil {
			return out, err
		}
		pq, err := iacrypto.PostQuantumNextKeyFromSeed(seed)
		if err != nil {
			return out, err
		}
		out.PostQuantum = append(out.PostQuantum, saltedPostQuantum{
			Generation:   j,
			Path:         fmt.Sprintf("m/44'/0'/0'/%d'/%d'", vectorIndex, PostQuantumBranch+j),
			ChildSeedHex: hex.EncodeToString(child),
			SeedHex:      hex.EncodeToString(seed),
			Digest:       pq.Digest,
		})
	}
	next, err := iacrypto.NextKeyDigest(out.Keys[1].PublicKeyQB64)
	if err != nil {
		return out, err
	}
	out.FoundingNext = []string{next, out.PostQuantum[0].Digest}
	return out, nil
}

func TestFoundingSaltKeyVectorsHold(t *testing.T) {
	identity := readIdentityKeyVectors(t)
	got, err := computeFoundingSaltKeyVectors(identity.Phrases[0].Mnemonic)
	if err != nil {
		t.Fatal(err)
	}
	// The salt is applied to the child seed and nothing else, so a salted key
	// is never the unsalted one at the same place.
	for _, k := range got.Keys {
		if k.SeedHex == k.ChildSeedHex {
			t.Fatalf("classical key %d was not derived through the salt", k.Generation)
		}
	}
	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(foundingSaltKeyVectorsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(foundingSaltKeyVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatalf("%s is not what this core derives:\n%s", foundingSaltKeyVectorsPath, out)
	}
	contractcheck.IndependentlyWith(t, "../contracts/check_founding_salt_key_vectors.py", foundingSaltKeyVectorsPath, "blake3")
}

// An identity with no founding salt derives byte for byte as before: the
// published identity key vectors hold through OwnKeyPath, for the classical
// keys at index 0 and the post-quantum keys on their fixed branch.
func TestAnIdentityWithNoSaltDerivesAsBefore(t *testing.T) {
	v := readIdentityKeyVectors(t)
	for _, p := range v.Phrases {
		bip39, _ := hex.DecodeString(p.BIP39SeedHex)
		path := OwnKeyPath{Index: 0}
		for _, k := range p.Keys {
			seed, err := path.SigningSeed(bip39, k.Index)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(seed) != k.SeedHex {
				t.Fatalf("classical key %d moved for an identity with no salt", k.Index)
			}
		}
		for _, pq := range p.PostQuantum {
			seed, err := path.PostQuantumSeed(bip39, pq.Generation)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(seed) != pq.SeedHex {
				t.Fatalf("post-quantum key %d moved for an identity with no salt", pq.Generation)
			}
		}
		// Any other index with no salt is the plain derivation at that index.
		for gen := 0; gen < 3; gen++ {
			want, _ := DerivePairwiseSeed(bip39, 3000001, gen)
			got, err := OwnKeyPath{Index: 3000001}.SigningSeed(bip39, gen)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("an unsalted identity at another index does not derive as before (gen %d)", gen)
			}
		}
	}
}

func TestAFoundingSaltOfTheWrongLengthIsRefused(t *testing.T) {
	root := bytes.Repeat([]byte{7}, 64)
	for _, n := range []int{1, 16, 31, 33, 64} {
		p := OwnKeyPath{Index: 1, Salt: bytes.Repeat([]byte{1}, n)}
		if _, err := p.SigningSeed(root, 0); err == nil {
			t.Fatalf("a %d-byte salt derived a signing key", n)
		}
		if _, err := p.PostQuantumSeed(root, 0); err == nil {
			t.Fatalf("a %d-byte salt derived a post-quantum key", n)
		}
	}
	// Two salts give two different keys at the same place.
	a, _ := OwnKeyPath{Index: 1, Salt: bytes.Repeat([]byte{1}, 32)}.SigningSeed(root, 0)
	b, _ := OwnKeyPath{Index: 1, Salt: bytes.Repeat([]byte{2}, 32)}.SigningSeed(root, 0)
	if bytes.Equal(a, b) {
		t.Fatal("two founding salts gave one key")
	}
	if _, err := (OwnKeyPath{Index: 1}).SigningSeed(root, PostQuantumBranch); err == nil {
		t.Fatal("a classical generation reached the post-quantum branch")
	}
}

func readIdentityKeyVectors(t *testing.T) identityKeyVectors {
	t.Helper()
	raw, err := os.ReadFile(identityKeyVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v identityKeyVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Phrases) == 0 {
		t.Fatal("the identity key vectors hold no phrase")
	}
	return v
}
