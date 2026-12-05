package backup

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/keyderivation"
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
	IndexRange     int                  `json:"index_range"`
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
			"public = X25519 of it. This is the earlier scheme: indexes run from index_base, index_range of them; an index " +
			"outside them is refused. An owner identity made since is made from 32 random bytes and its key from them " +
			"(contracts/key-derivation, the machine owner's seal key). own_public_hex is the seed's own key (salt, info identity-agent-backup-seal-v1, no index), which " +
			"no owner key equals. No client in this repository derives this key in another language: a phone runs this core.",
		Salt:       SealSaltV1,
		Info:       SealOwnerInfoV1,
		IndexBase:  OwnerIdentityIndexBase,
		IndexRange: OwnerIdentityIndexRange,
		Mnemonic:   mnemonic,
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
	for _, idx := range []int{OwnerIdentityIndexBase, OwnerIdentityIndexBase + 1, OwnerIdentityIndexBase + OwnerIdentityIndexRange - 1} {
		priv, pub, err := DeriveOwnerSealKeypair(seed, idx)
		if err != nil {
			return out, err
		}
		out.OwnerKeys = append(out.OwnerKeys, ownerSealVectorKey{idx, hex.EncodeToString(priv), hex.EncodeToString(pub)})
	}
	out.RefusedIndexes = []int{OwnerIdentityIndexBase - 1, OwnerIdentityIndexBase + OwnerIdentityIndexRange}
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
	for _, idx := range []int{0, 1, OwnerIdentityIndexBase - 1, OwnerIdentityIndexBase + OwnerIdentityIndexRange} {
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

// sealedWithOwnerBytes is an archive sealed to the owner identity made from
// ownerBytes under the words' root, with the bytes in its header.
func sealedWithOwnerBytes(t *testing.T, root, ownerBytes []byte) []byte {
	t.Helper()
	_, pub, err := keyderivation.MachineOwnerSealKey(root, ownerBytes)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("an owned machine's data")}}},
			SealToPublicKeys: [][]byte{pub},
			SealToOwnerBytes: [][]byte{ownerBytes},
		})
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// The phrase alone opens an archive sealed to an owner identity made from
// drawn bytes, from the bytes in its header and nothing searched; the header
// says version 2; one owner identity's key opens only its own machine's
// archive; and an archive sealed to an owner identity of the earlier scheme
// is still opened by the words, through that scheme's range of indexes.
func TestThePhraseAloneFindsTheOwnerKey(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	seed := seedFor(t, mnemonic)
	bytesA, bytesB := bytes.Repeat([]byte{0xa1}, OwnerBytesLen), bytes.Repeat([]byte{0xb2}, OwnerBytesLen)
	archA := sealedWithOwnerBytes(t, seed, bytesA)
	if _, m, err := OpenArchive(archA, OpenRequest{Mnemonic: mnemonic}); err != nil {
		t.Fatalf("the phrase did not open an archive sealed to an owner identity with its bytes: %v", err)
	} else if m.FormatVersion != 2 {
		t.Fatalf("an archive whose slot carries owner bytes is format %d, not 2", m.FormatVersion)
	}
	privA, _, _ := keyderivation.MachineOwnerSealKey(seed, bytesA)
	privB, _, _ := keyderivation.MachineOwnerSealKey(seed, bytesB)
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privA}); err != nil {
		t.Fatalf("machine A's key does not open machine A's archive: %v", err)
	}
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privB}); err == nil {
		t.Fatal("machine B's key opened machine A's archive")
	}

	// Another person's words do not open it from the same bytes.
	other := seedFor(t, readIdentityKeyVectors(t).Phrases[1].Mnemonic)
	if _, _, err := OpenArchive(sealedWithOwnerBytes(t, other, bytesA), OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrNoSealKeyFromTheseWords) {
		t.Fatalf("another root's archive with the same bytes was answered with %v", err)
	}

	// The earlier scheme: no bytes in the header, so the words try that
	// scheme's range of indexes and still open it, as before owner bytes.
	_, pubOld, _ := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase+7)
	old := sealedTo(t, pubOld)
	if _, m, err := OpenArchive(old, OpenRequest{Mnemonic: mnemonic}); err != nil {
		t.Fatalf("the words alone do not open an archive of the earlier scheme: %v", err)
	} else if m.FormatVersion != 1 {
		t.Fatalf("an archive with no owner bytes is format %d, not 1", m.FormatVersion)
	}
	privPast, err := deriveOwnerSealPrivate(seed, OwnerIdentityIndexBase+OwnerIdentityIndexRange)
	if err != nil {
		t.Fatal(err)
	}
	pubPast, _ := PublicFromPrivate(privPast)
	if _, _, err := OpenArchive(sealedTo(t, pubPast), OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrNoSealKeyFromTheseWords) {
		t.Fatalf("an index past the earlier scheme's range was answered with %v", err)
	}
	privOld, _, _ := DeriveOwnerSealKeypair(seed, OwnerIdentityIndexBase+7)
	if _, _, err := OpenArchive(old, OpenRequest{SealPrivateKey: privOld}); err != nil {
		t.Fatalf("the device that holds the owner identity of the earlier scheme cannot open its archive: %v", err)
	}
}

// Owner bytes go one with each key, in one spelling, none repeated.
func TestOwnerBytesGoOneWithEachKey(t *testing.T) {
	k := EncodeB64(bytes.Repeat([]byte{1}, X25519KeyLen))
	b := EncodeB64(bytes.Repeat([]byte{2}, OwnerBytesLen))
	for name, c := range map[string]struct{ keys, owners []string }{
		"too few":    {[]string{k, k}, []string{b}},
		"too short":  {[]string{k}, []string{EncodeB64([]byte{1, 2, 3})}},
		"not base64": {[]string{k}, []string{"not base64!"}},
		"unpadded":   {[]string{k}, []string{strings.TrimRight(b, "=")}},
		"repeated":   {[]string{k, k}, []string{b, b}},
	} {
		if err := CheckSealOwnerBytes(c.keys, c.owners); err == nil {
			t.Errorf("%s: owner bytes were taken", name)
		}
	}
	if err := CheckSealOwnerBytes([]string{k, k}, []string{b, ""}); err != nil {
		t.Fatalf("an owner of the earlier scheme beside one with bytes was refused: %v", err)
	}
	if err := CheckSealOwnerBytes([]string{k}, nil); err != nil {
		t.Fatal(err)
	}
}

// An archive with more sealed slots than a restore tries is refused before
// any is tried.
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

// Where one root opens two slots of a header, an owner's device finds the slot
// that carries the bytes it holds, wherever it is, and otherwise answers with
// the first slot that opens, so a caller can say its bytes are not its own.
func TestAnOwnersSlotIsFoundAmongOthersTheSameRootOpens(t *testing.T) {
	root := seedFor(t, readIdentityKeyVectors(t).Phrases[0].Mnemonic)
	first, mine := bytes.Repeat([]byte{0x11}, OwnerBytesLen), bytes.Repeat([]byte{0x22}, OwnerBytesLen)
	var pubs [][]byte
	for _, b := range [][]byte{first, mine} {
		_, pub, err := keyderivation.MachineOwnerSealKey(root, b)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{Bundle: &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("data")}}},
			SealToPublicKeys: pubs, SealToOwnerBytes: [][]byte{first, mine}})
	if err != nil {
		t.Fatal(err)
	}
	if _, got, ok := OwnerSlotOpenedFromItsBytes(res.Manifest, root, mine); !ok || !bytes.Equal(got, mine) {
		t.Fatalf("the owner's own slot, second in the header, was not found: %x", got)
	}
	if _, got, ok := OwnerSlotOpenedFromItsBytes(res.Manifest, root, bytes.Repeat([]byte{0x33}, OwnerBytesLen)); !ok || !bytes.Equal(got, first) {
		t.Fatalf("with no slot of its own, the first slot that opens was not answered: %x", got)
	}
}

// A header that carries owner bytes but says version 1 is not opened: a
// reader of version 1 would not know to read them, so this software never
// writes one.
func TestAHeaderWithOwnerBytesThatSaysVersionOneIsNotOpened(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	raw := sealedWithOwnerBytes(t, seedFor(t, mnemonic), bytes.Repeat([]byte{0x5a}, OwnerBytesLen))
	arch, err := DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	arch.Manifest.FormatVersion = formatVersionOne
	changed, err := EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenArchive(changed, OpenRequest{Mnemonic: mnemonic}); err == nil || !strings.Contains(err.Error(), "never carries them") {
		t.Fatalf("a version 1 header with owner bytes was answered %v", err)
	}
}
