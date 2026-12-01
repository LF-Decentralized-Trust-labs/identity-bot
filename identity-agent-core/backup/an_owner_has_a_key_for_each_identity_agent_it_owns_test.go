package backup

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/store"
)

const ownerSealVectorsPath = "testdata/seal-owner-vectors.json"

type ownerSealVectorKey struct {
	Index      int    `json:"index"`
	PrivateHex string `json:"private_hex"`
	PublicHex  string `json:"public_hex"`
}

type ownerSealVectors struct {
	Note           string               `json:"note"`
	Salt           string               `json:"salt"`
	Info           string               `json:"info"`
	IndexBase      int                  `json:"index_base"`
	SearchBound    int                  `json:"search_bound"`
	Mnemonic       string               `json:"mnemonic"`
	BIP39SeedHex   string               `json:"bip39_seed_hex"`
	OwnPublicHex   string               `json:"own_public_hex"`
	OwnerKeys      []ownerSealVectorKey `json:"owner_keys"`
	RefusedIndexes []int                `json:"refused_indexes"`
}

func computeOwnerSealVectors(mnemonic string) (ownerSealVectors, error) {
	out := ownerSealVectors{
		Note: "The key an owner opens one owned Identity Agent's backups with. private = HKDF-SHA256(ikm=bip39 seed, " +
			"salt, info | the owner identity's derivation index in 4 bytes big endian), 32 bytes, as an X25519 private key; " +
			"public = X25519 of it. Indexes run from index_base, and a restore tries search_bound of them; an index outside " +
			"them is refused. own_public_hex is the seed's own key (salt, info identity-agent-backup-seal-v1, no index), which " +
			"no owner key equals. No client in this repository derives this key in another language: a phone runs this core.",
		Salt:        SealSaltV1,
		Info:        SealOwnerInfoV1,
		IndexBase:   OwnerIdentityIndexBase,
		SearchBound: OwnerIdentitySearchBound,
		Mnemonic:    mnemonic,
	}
	seed, err := MnemonicToBIP39Seed(mnemonic, "")
	if err != nil {
		return out, err
	}
	out.BIP39SeedHex = hex.EncodeToString(seed)
	_, own, err := DeriveSealKeypair(seed)
	if err != nil {
		return out, err
	}
	out.OwnPublicHex = hex.EncodeToString(own)
	for _, idx := range []int{OwnerIdentityIndexBase, OwnerIdentityIndexBase + 1, OwnerIdentityIndexBase + OwnerIdentitySearchBound - 1} {
		priv, pub, err := DeriveOwnerSealKeypair(seed, idx)
		if err != nil {
			return out, err
		}
		out.OwnerKeys = append(out.OwnerKeys, ownerSealVectorKey{idx, hex.EncodeToString(priv), hex.EncodeToString(pub)})
	}
	out.RefusedIndexes = []int{OwnerIdentityIndexBase - 1, OwnerIdentityIndexBase + OwnerIdentitySearchBound}
	return out, nil
}

// The committed vectors hold, and an independent implementation written from
// their note agrees.
func TestOwnerSealKeyVectorsHold(t *testing.T) {
	got, err := computeOwnerSealVectors(readIdentityKeyVectors(t).Phrases[0].Mnemonic)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if contractcheck.Writing(t) {
		if err := os.WriteFile(ownerSealVectorsPath, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(ownerSealVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatalf("%s is not what this core derives:\n%s", ownerSealVectorsPath, out)
	}
	contractcheck.IndependentlyWith(t, "../contracts/check_owner_seal_key_vectors.py", ownerSealVectorsPath)
}

// Each owner identity has a key of its own, never the owner's own key or a
// utility app's, and an index outside the searched ones gets no key at all.
func TestEachOwnerIdentityHasItsOwnKey(t *testing.T) {
	seed := seedFor(t, readIdentityKeyVectors(t).Phrases[0].Mnemonic)
	_, own, _ := DeriveSealKeypair(seed)
	_, app, _ := DeriveAppSealKeypair(seed, "EExampleAppAID0000000000000000000000000000", 1)
	_, a, err := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase+1)
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string][]byte{"the next owner identity's": b, "the owner's own": own, "a utility app's": app} {
		if bytes.Equal(a, k) {
			t.Fatalf("an owner identity's key is %s key", name)
		}
	}
	for _, idx := range []int{0, 1, OwnerIdentityIndexBase - 1, OwnerIdentityIndexBase + OwnerIdentitySearchBound} {
		if _, _, err := DeriveOwnerSealKeypair(seed, idx); !errors.Is(err, ErrOwnerIndexOutOfBound) {
			t.Fatalf("index %d, outside what a restore searches, gave a key (%v)", idx, err)
		}
	}
}

// sealedTo is an archive whose only way in is a slot sealed to pub.
func sealedTo(t *testing.T, pub []byte) []byte {
	t.Helper()
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("an owned machine's data")}}},
			SealToPublicKeys: [][]byte{pub},
		})
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// The phrase alone opens an archive sealed to any owner identity it can have
// minted, up to the last index searched; one key opens only its own machine's
// archive; and past the bound the answer says what was searched, not that the
// words are wrong.
func TestThePhraseAloneFindsTheOwnerKey(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	seed := seedFor(t, mnemonic)
	privA, pubA, _ := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase)
	privB, _, _ := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase+1)
	_, pubLast, _ := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase+OwnerIdentitySearchBound-1)

	archA := sealedTo(t, pubA)
	if _, _, err := OpenArchive(archA, OpenRequest{Mnemonic: mnemonic}); err != nil {
		t.Fatalf("the phrase did not open an archive sealed to its first owner identity: %v", err)
	}
	if _, _, err := OpenArchive(sealedTo(t, pubLast), OpenRequest{Mnemonic: mnemonic}); err != nil {
		t.Fatalf("the phrase did not open an archive sealed to the last owner identity searched: %v", err)
	}
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privA}); err != nil {
		t.Fatalf("machine A's key does not open machine A's archive: %v", err)
	}
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privB}); err == nil {
		t.Fatal("machine B's key opened machine A's archive")
	}

	// Past the bound: derived by hand, since DeriveOwnerSealKeypair refuses it.
	past, err := deriveOwnerSealPrivate(seed, OwnerIdentityIndexBase+OwnerIdentitySearchBound)
	if err != nil {
		t.Fatal(err)
	}
	pastPub, _ := PublicFromPrivate(past)
	_, _, err = OpenArchive(sealedTo(t, pastPub), OpenRequest{Mnemonic: mnemonic})
	if !errors.Is(err, ErrNoSealKeyFromTheseWords) {
		t.Fatalf("an archive past the bound was answered with %v", err)
	}
}

// The key is keyed on the index, so two owner identities must never share one.
// Both stores hand out the machines pool from the base a restore searches
// from, each index once, and an index stays used after its owner identity is
// given up.
func TestNoTwoOwnerIdentitiesShareAnIndex(t *testing.T) {
	if base, err := store.PoolBase("machines"); err != nil || base != OwnerIdentityIndexBase {
		t.Fatalf("the machines pool starts at %d (%v), and a restore searches from %d", base, err, OwnerIdentityIndexBase)
	}
	sq, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	fs, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	type allocates interface {
		AllocateNextRelationshipIndex(string) (int, error)
	}
	for name, st := range map[string]allocates{"sqlite": sq, "file": fs} {
		seen := map[int]bool{}
		for i := 0; i < 3; i++ {
			idx, err := st.AllocateNextRelationshipIndex("machines")
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 && idx != OwnerIdentityIndexBase {
				t.Fatalf("%s: the first owner identity is at %d, not the base %d", name, idx, OwnerIdentityIndexBase)
			}
			if seen[idx] {
				t.Fatalf("%s: index %d was handed out twice", name, idx)
			}
			seen[idx] = true
			if name != "sqlite" {
				continue
			}
			aid := fmt.Sprintf("Eowner%d", idx)
			if err := sq.RememberMachineOwnerIdentity(aid, idx, ""); err != nil {
				t.Fatal(err)
			}
			if err := sq.GiveUpMachineOwnerIdentity(aid, "Emachine"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// No owner identity is minted past the last index a restore searches, in
// either store, so no backup is sealed to a key the phrase cannot find. The
// refused index is not used up.
func TestNoOwnerIdentityIsMintedPastWhatARestoreSearches(t *testing.T) {
	if store.MachinesPoolLast != OwnerIdentityIndexBase+OwnerIdentitySearchBound-1 {
		t.Fatalf("the store stops minting at %d, and a restore searches to %d",
			store.MachinesPoolLast, OwnerIdentityIndexBase+OwnerIdentitySearchBound-1)
	}
	sq, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	if _, err := sq.AllocateNextRelationshipIndex("machines"); err != nil {
		t.Fatal(err)
	}
	if _, err := sq.DB().Exec(`UPDATE relationship_counters SET next_index = ? WHERE namespace = 'machines'`,
		store.MachinesPoolLast); err != nil {
		t.Fatal(err)
	}
	fileDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileDir, "counters.json"),
		[]byte(fmt.Sprintf(`{"machines":%d}`, store.MachinesPoolLast)), 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := store.NewFileStore(fileDir)
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]interface {
		AllocateNextRelationshipIndex(string) (int, error)
	}{"sqlite": sq, "file": fs} {
		if idx, err := st.AllocateNextRelationshipIndex("machines"); err != nil || idx != store.MachinesPoolLast {
			t.Fatalf("%s: the last searched index was not minted: %d %v", name, idx, err)
		}
		for i := 0; i < 2; i++ {
			if idx, err := st.AllocateNextRelationshipIndex("machines"); !errors.Is(err, store.ErrMachinesPoolFull) {
				t.Fatalf("%s: minted %d past what a restore searches (%v)", name, idx, err)
			}
		}
	}
}

// An archive with more sealed slots than a restore searches is refused before
// the search runs, rather than costing the whole range for every slot.
func TestAnArchiveWithTooManySealedSlotsIsRefused(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	var pubs [][]byte
	for i := 0; i <= MaxSealedSlots; i++ {
		priv := make([]byte, X25519KeyLen)
		priv[0], priv[1] = byte(i), 1
		pub, err := PublicFromPrivate(priv)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("data")}}},
			SealToPublicKeys: pubs,
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenArchive(res.Bytes, OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrTooManySealedSlots) {
		t.Fatalf("an archive with %d sealed slots was answered with %v", len(pubs), err)
	}
}
