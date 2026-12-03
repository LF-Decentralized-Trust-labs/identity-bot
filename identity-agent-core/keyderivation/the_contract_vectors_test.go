package keyderivation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/keriengine"
	"identity-agent-core/ownkeys"
)

const vectorsPath = "../contracts/key-derivation/key-derivation-vectors.json"

type vectorFile struct {
	Phrase      string `json:"phrase"`
	RootSeedHex string `json:"root_seed_hex"`
	Vectors     []struct {
		Name              string   `json:"name"`
		Purpose           uint32   `json:"purpose"`
		Instance          uint32   `json:"instance"`
		ContextHex        string   `json:"context_hex"`
		Algorithm         uint32   `json:"algorithm"`
		Generation        uint32   `json:"generation"`
		HashInputHex      string   `json:"hash_input_hex"`
		SHA256Hex         string   `json:"sha256_hex"`
		Path              []uint32 `json:"path"`
		SeedHex           string   `json:"seed_hex"`
		PublicHex         string   `json:"public_hex"`
		PostQuantumDigest string   `json:"post_quantum_digest"`
	} `json:"vectors"`
	Relationships []struct {
		Name            string `json:"name"`
		Instance        uint32 `json:"instance"`
		ContextHex      string `json:"context_hex"`
		DigestCode      string `json:"digest_code"`
		Key0Hex         string `json:"ed25519_generation_0_public_hex"`
		Key1Hex         string `json:"ed25519_generation_1_public_hex"`
		PostQuantumSeed string `json:"ml_dsa_65_generation_1_seed_hex"`
		PostQuantumKey  string `json:"ml_dsa_65_generation_1_public_hex"`
		Identifier      string `json:"identifier"`
		Inception       string `json:"inception"`
	} `json:"named_party_relationships"`
	SealKeys []struct {
		Name       string `json:"name"`
		ContextHex string `json:"context_hex"`
		PrivateHex string `json:"x25519_private_hex"`
		PublicHex  string `json:"x25519_public_hex"`
	} `json:"machine_owner_seal_keys"`
	Refused []struct {
		Name       string `json:"name"`
		Purpose    uint32 `json:"purpose"`
		Instance   uint32 `json:"instance"`
		ContextHex string `json:"context_hex"`
		Algorithm  uint32 `json:"algorithm"`
		Generation uint32 `json:"generation"`
	} `json:"refused"`
}

func readVectors(t *testing.T) (vectorFile, []byte) {
	t.Helper()
	b, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	root, err := hex.DecodeString(f.RootSeedHex)
	if err != nil || len(root) != RootSize {
		t.Fatalf("the vectors' root is not 64 bytes of hex: %v", err)
	}
	return f, root
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The published values the contract rests on come first, so that agreement
// with our own vectors is not agreement between two copies of one mistake.
func TestTheDerivationAgreesWithThePublishedVectorsOfSLIP0010AndSLIP0013(t *testing.T) {
	// SLIP-0010, Ed25519, test vector 1, chain m/0'.
	got, err := ownkeys.DeriveAt(unhex(t, "000102030405060708090a0b0c0d0e0f"), []uint32{tick})
	if err != nil {
		t.Fatal(err)
	}
	if want := "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"; hex.EncodeToString(got) != want {
		t.Fatalf("SLIP-0010 m/0': got %x, want %s", got, want)
	}
	// SLIP-0013's worked example: the hash and its first four numbers.
	uri := []byte("https://satoshi@bitcoin.org/login")
	sum := sha256.Sum256(hashInput(0, uri))
	if want := "d0e2389d4c8394a9f3e32de01104bf6e8db2d9e2bb0905d60fffa5a18fd696db"; hex.EncodeToString(sum[:]) != want {
		t.Fatalf("SLIP-0013 hash: got %x, want %s", sum, want)
	}
	n := nameNumbers(0, uri)
	for i, want := range []uint32{2637750992, 2845082444, 3761103859, 4005495825} {
		if n[i]+tick != want {
			t.Fatalf("SLIP-0013 number %d: got %d, want %d", i, n[i]+tick, want)
		}
	}
}

// Every vector: the bytes hashed, the hash, the fourteen path elements, the
// child seed and the key, and for ML-DSA-65 the key FIPS 204 makes from the
// seed and the commitment to it. No two vectors share a seed, and none is a
// key of the earlier tree at the branches that tree keeps.
func TestEveryKeyIsTheOneTheContractsVectorsGive(t *testing.T) {
	f, root := readVectors(t)
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	seen := map[string]string{}
	for _, v := range f.Vectors {
		ctx := unhex(t, v.ContextHex)
		p, a := Purpose(v.Purpose), Algorithm(v.Algorithm)
		if got := hex.EncodeToString(hashInput(v.Instance, ctx)); got != v.HashInputHex {
			t.Fatalf("%s: hash input %s, want %s", v.Name, got, v.HashInputHex)
		}
		sum := sha256.Sum256(hashInput(v.Instance, ctx))
		if got := hex.EncodeToString(sum[:]); got != v.SHA256Hex {
			t.Fatalf("%s: hash %s, want %s", v.Name, got, v.SHA256Hex)
		}
		path, err := Path(p, v.Instance, ctx, a, v.Generation)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if len(path) != 14 || len(v.Path) != 14 {
			t.Fatalf("%s: a path is fourteen steps", v.Name)
		}
		for i := range path {
			if path[i] != v.Path[i] {
				t.Fatalf("%s: path element %d is %d, want %d", v.Name, i, path[i], v.Path[i])
			}
		}
		seed, err := childSeed(root, p, v.Instance, ctx, a, v.Generation)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(seed); got != v.SeedHex {
			t.Fatalf("%s: seed %s, want %s", v.Name, got, v.SeedHex)
		}
		switch a {
		case Ed25519:
			key, err := Ed25519Key(root, p, v.Instance, ctx, v.Generation)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(key.Public().(ed25519.PublicKey)); got != v.PublicHex {
				t.Fatalf("%s: public key %s, want %s", v.Name, got, v.PublicHex)
			}
		case MLDSA65:
			key, err := DerivePostQuantumKey(root, p, v.Instance, ctx, v.Generation)
			if err != nil {
				t.Fatal(err)
			}
			want, err := iacrypto.MLDSA65VerkeyQB64(unhex(t, v.PublicHex))
			if err != nil {
				t.Fatal(err)
			}
			if key.Verkey != want {
				t.Fatalf("%s: the ML-DSA-65 key FIPS 204 makes from the seed is not the vectors'", v.Name)
			}
			if key.Digest != v.PostQuantumDigest {
				t.Fatalf("%s: commitment %s, want %s", v.Name, key.Digest, v.PostQuantumDigest)
			}
		default:
			t.Fatalf("%s: algorithm %d", v.Name, a)
		}
		if other, ok := seen[string(seed)]; ok {
			t.Fatalf("%s has the seed of %s", v.Name, other)
		}
		seen[string(seed)] = v.Name
	}
	// The earlier tree keeps the identity's own classical keys, its
	// post-quantum keys, its messaging keysets and the record identity.
	for _, branch := range []int{0, ownkeys.PostQuantumBranch, 7000002, 10000001} {
		for j := 0; j < 4; j++ {
			old, err := ownkeys.DerivePairwiseSeed(root, branch, j)
			if err != nil {
				t.Fatal(err)
			}
			if name, ok := seen[string(old)]; ok {
				t.Fatalf("%s is the earlier tree's key at %d/%d", name, branch, j)
			}
		}
	}
}

// The founding event of a relationship with a named party is fixed by the
// contract to the byte, because "found again from the words alone" is a claim
// about the identifier. The phone's builder and the engine's must both make
// exactly the vectors' bytes, with the post-quantum commitment in them.
func TestBothBuildersMakeTheFoundingEventOfANamedPartyByteForByte(t *testing.T) {
	f, root := readVectors(t)
	built := 0
	for _, r := range f.Relationships {
		ctx := unhex(t, r.ContextHex)
		k0, err := Ed25519Key(root, NamedParty, r.Instance, ctx, 0)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		k1, err := Ed25519Key(root, NamedParty, r.Instance, ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		pq1, err := DerivePostQuantumKey(root, NamedParty, r.Instance, ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		pub0, pub1 := k0.Public().(ed25519.PublicKey), k1.Public().(ed25519.PublicKey)
		if hex.EncodeToString(pub0) != r.Key0Hex || hex.EncodeToString(pub1) != r.Key1Hex {
			t.Fatalf("%s: the classical keys are not the vectors'", r.Name)
		}
		if hex.EncodeToString(pq1.seed) != r.PostQuantumSeed {
			t.Fatalf("%s: the post-quantum seed is not the vectors'", r.Name)
		}
		if want, _ := iacrypto.MLDSA65VerkeyQB64(unhex(t, r.PostQuantumKey)); pq1.Verkey != want {
			t.Fatalf("%s: the post-quantum key is not the vectors'", r.Name)
		}
		// The core writes the digest code E only. The founding events under
		// H and I are checked by the independent checker, and their keys here.
		if r.DigestCode != "E" {
			continue
		}
		phone, err := iacrypto.BuildEd25519Inception(pub0, pub1, pq1.Digest)
		if err != nil {
			t.Fatal(err)
		}
		phoneRaw, err := base64.StdEncoding.DecodeString(phone.RawBytesB64)
		if err != nil {
			t.Fatal(err)
		}
		engineRaw, err := keriengine.InceptionOf(iacrypto.VerkeyQB64(pub0), iacrypto.VerkeyQB64(pub1), pq1.Digest)
		if err != nil {
			t.Fatal(err)
		}
		founding, err := NamedPartyFounding(root, string(ctx), r.Instance)
		if err != nil {
			t.Fatal(err)
		}
		for who, raw := range map[string][]byte{"the phone's builder": phoneRaw, "the engine": engineRaw, "NamedPartyFounding": founding.Raw} {
			if !bytes.Equal(raw, []byte(r.Inception)) {
				t.Fatalf("%s: %s builds\n%s\nwant\n%s", r.Name, who, raw, r.Inception)
			}
		}
		if len(phoneRaw) != 346 {
			t.Fatalf("%s: the founding event is %d bytes, want 346", r.Name, len(phoneRaw))
		}
		if phone.AID != r.Identifier || founding.Identifier != r.Identifier {
			t.Fatalf("%s: identifier %s and %s, want %s", r.Name, phone.AID, founding.Identifier, r.Identifier)
		}
		built++
	}
	if built == 0 {
		t.Fatal("no founding event under the code E was checked")
	}
}

func TestTheSealingKeyOfAMachinesOwnerIsTheOneTheVectorsGive(t *testing.T) {
	f, root := readVectors(t)
	if len(f.SealKeys) == 0 {
		t.Fatal("no sealing keys")
	}
	for _, k := range f.SealKeys {
		private, public, err := MachineOwnerSealKey(root, unhex(t, k.ContextHex))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(private) != k.PrivateHex || hex.EncodeToString(public) != k.PublicHex {
			t.Fatalf("%s: got %x %x", k.Name, private, public)
		}
	}
}

// Every input the contract refuses is refused, with a named reason, and no
// key is made from it.
func TestEveryInputTheContractRefusesIsRefused(t *testing.T) {
	f, root := readVectors(t)
	if len(f.Refused) == 0 {
		t.Fatal("no refusals")
	}
	for _, r := range f.Refused {
		ctx := unhex(t, r.ContextHex)
		err := Check(Purpose(r.Purpose), r.Instance, ctx, Algorithm(r.Algorithm), r.Generation)
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Code == "" {
			t.Fatalf("%s: was not refused with a named reason: %v", r.Name, err)
		}
		if _, err := childSeed(root, Purpose(r.Purpose), r.Instance, ctx, Algorithm(r.Algorithm), r.Generation); err == nil {
			t.Fatalf("%s: a seed was made", r.Name)
		}
	}
}

func TestARootOfAnyLengthButSixtyFourBytesIsRefused(t *testing.T) {
	ctx := bytes.Repeat([]byte{7}, 32)
	for _, n := range []int{0, 32, 63, 65} {
		if _, err := Ed25519Key(make([]byte, n), Contact, 0, ctx, 0); err == nil {
			t.Fatalf("a root of %d bytes made a key", n)
		}
		if _, _, err := MachineOwnerSealKey(make([]byte, n), ctx); err == nil {
			t.Fatalf("a root of %d bytes made a sealing key", n)
		}
	}
}

func TestTheIndependentCheckerAgreesWithTheVectors(t *testing.T) {
	contractcheck.IndependentlyWith(t, "../contracts/check_key_derivation_vectors.py", vectorsPath)
}
