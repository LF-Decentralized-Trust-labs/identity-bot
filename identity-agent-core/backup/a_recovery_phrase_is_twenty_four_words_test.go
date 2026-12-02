package backup

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// A recovery phrase is 24 words, and no other count. These are BIP39's
// published test phrases (the Trezor vectors), so no implementation here wrote
// them. The twelve-word ones are phrases to BIP39 and are refused here.
const (
	twelveWordsZeros = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	twelveWordsFFs   = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
	twelveWords7Fs   = "legal winner thank year wave sausage worth useful legal winner thank yellow"

	twentyFourWordsFFs = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
	twentyFourWords7Fs = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
	// The published seed of testMnemonic (all zeros) under the passphrase TREZOR.
	twentyFourWordsZerosTrezorSeedHex = "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
)

func TestTwentyFourWordsGiveBIP39sPublishedSeed(t *testing.T) {
	seed, err := MnemonicToBIP39Seed(testMnemonic, "TREZOR")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(seed) != twentyFourWordsZerosTrezorSeedHex {
		t.Fatalf("seed is not the published one: %x", seed)
	}
}

// Only 24 words are a phrase. Every other count is refused, among them the
// counts BIP39 defines, and twelve words whose checksum matches: a valid
// BIP39 phrase of another length is not a recovery phrase here.
func TestOnlyTwentyFourWordsAreAPhrase(t *testing.T) {
	words := func(n int) string { return strings.TrimSpace(strings.Repeat("abandon ", n)) }
	for _, n := range []int{0, 1, 11, 12, 13, 15, 18, 21, 23, 25, 48} {
		if _, err := MnemonicToBIP39Seed(words(n), ""); err == nil {
			t.Errorf("%d words were accepted", n)
		}
		if _, err := SeedKEKFromMnemonic(words(n)); err == nil {
			t.Errorf("a backup key was derived from %d words", n)
		}
	}
	for _, valid := range []string{twelveWordsZeros, twelveWordsFFs, twelveWords7Fs} {
		_, err := MnemonicToBIP39Seed(valid, "")
		if !errors.Is(err, ErrNotARecoveryPhrase) || RefusalCode(err) != CodeNotARecoveryPhrase {
			t.Errorf("twelve words with a matching checksum: %v", err)
		}
		if err != nil && !strings.Contains(err.Error(), "a recovery phrase is 24 words, got 12") {
			t.Errorf("the refusal does not say a phrase is 24 words: %v", err)
		}
		if _, err := SeedKEKFromMnemonic(valid); err == nil {
			t.Error("a backup key was derived from twelve words")
		}
	}
	if _, err := MnemonicToBIP39Seed(testMnemonic, ""); err != nil {
		t.Errorf("24 words were refused: %v", err)
	}
	// Extra spacing is not extra words.
	if _, err := MnemonicToBIP39Seed("  "+strings.ReplaceAll(testMnemonic, " ", "   ")+"\n", ""); err != nil {
		t.Errorf("a phrase with loose spacing was refused: %v", err)
	}
}

// A backup is sealed under the phrase and opened again from the words alone,
// and neither another phrase nor twelve words open it.
func TestAnArchiveOpensFromItsTwentyFourWords(t *testing.T) {
	bundle := &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("hello")}}}
	plain, _ := SerializePayloadBundle(bundle)
	bek, _ := NewBEK()
	ct, nonce, err := EncryptPayload(bek, plain)
	if err != nil {
		t.Fatal(err)
	}
	kek, err := SeedKEKFromMnemonic(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, wrapNonce, _ := WrapBEK(kek, bek)
	manifest := NewManifest("", []string{TierCritical}, "full")
	manifest.PayloadNonceB64 = EncodeB64(nonce)
	manifest.KeySlots = []KeySlot{{Type: SlotSeedHD, WrappedBEKB64: EncodeB64(wrapped), NonceB64: EncodeB64(wrapNonce)}}
	manifest.Sections = []SectionMeta{{Name: "test", DigestBlake3QB64: DigestSectionMust([]byte("hello")), SizePlaintext: 5}}
	raw, err := EncodeArchive(&ArchiveFile{Manifest: manifest, Ciphertext: ct})
	if err != nil {
		t.Fatal(err)
	}
	opened, _, err := OpenArchive(raw, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatalf("the archive did not open from its own words: %v", err)
	}
	if len(opened.Ordered) != 1 || !bytes.Equal(opened.Ordered[0].Data, []byte("hello")) {
		t.Fatalf("the archive opened to something else: %+v", opened)
	}
	if _, _, err := OpenArchive(raw, OpenRequest{Mnemonic: twentyFourWordsFFs}); err == nil {
		t.Fatal("a different phrase opened the archive")
	}
	// A count that is not 24 is refused before any key is tried.
	for _, not := range []string{testMnemonic + " abandon", twelveWordsZeros} {
		if _, _, err := OpenArchive(raw, OpenRequest{Mnemonic: not}); !errors.Is(err, ErrNotARecoveryPhrase) {
			t.Fatalf("%d words: %v", len(strings.Fields(not)), err)
		}
	}
}

// Each phrase gives its own keys.
func TestEachPhraseDerivesItsOwnKeys(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range []string{testMnemonic, twentyFourWords7Fs, twentyFourWordsFFs} {
		seed, err := MnemonicToBIP39Seed(p, "")
		if err != nil {
			t.Fatal(err)
		}
		k, err := DerivePairwiseSeed(seed, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(k)] {
			t.Fatal("two phrases gave the same key")
		}
		seen[string(k)] = true
	}
}
