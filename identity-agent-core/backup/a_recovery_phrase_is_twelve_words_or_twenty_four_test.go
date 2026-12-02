package backup

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// A recovery phrase is 12 words for a new identity and 24 for one made earlier,
// and no other count. These are BIP39's published test phrases for 128 bits of
// entropy (the Trezor vectors), so no implementation here wrote them.
const (
	twelveWordsZeros = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	twelveWordsFFs   = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
	twelveWords7Fs   = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	// The published seed of twelveWordsZeros under the passphrase TREZOR.
	twelveWordsZerosTrezorSeedHex = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
)

func TestTwelveWordsGiveBIP39sPublishedSeed(t *testing.T) {
	seed, err := MnemonicToBIP39Seed(twelveWordsZeros, "TREZOR")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(seed) != twelveWordsZerosTrezorSeedHex {
		t.Fatalf("seed is not the published one: %x", seed)
	}
}

// The guard from the 24-word-only change stays: only a count BIP39 defines for
// a phrase this core issues or has issued is accepted.
func TestOnlyTwelveOrTwentyFourWordsAreAPhrase(t *testing.T) {
	words := func(n int) string { return strings.TrimSpace(strings.Repeat("abandon ", n)) }
	for _, n := range []int{0, 1, 11, 13, 15, 18, 21, 23, 25, 48} {
		if _, err := MnemonicToBIP39Seed(words(n), ""); err == nil {
			t.Errorf("%d words were accepted", n)
		}
		if _, err := SeedKEKFromMnemonic(words(n)); err == nil {
			t.Errorf("a backup key was derived from %d words", n)
		}
	}
	for n, phrase := range map[int]string{12: twelveWordsZeros, 24: testMnemonic} {
		if _, err := MnemonicToBIP39Seed(phrase, ""); err != nil {
			t.Errorf("%d words were refused: %v", n, err)
		}
	}
	// Extra spacing is not extra words.
	if _, err := MnemonicToBIP39Seed("  "+strings.ReplaceAll(twelveWordsZeros, " ", "   ")+"\n", ""); err != nil {
		t.Errorf("a phrase with loose spacing was refused: %v", err)
	}
}

// A backup is sealed under the phrase and opened again from the words alone,
// at either length, and the other length's phrase does not open it.
func TestAnArchiveOpensFromItsTwelveOrTwentyFourWords(t *testing.T) {
	for name, phrase := range map[string]string{"twelve": twelveWordsZeros, "twenty-four": testMnemonic} {
		t.Run(name, func(t *testing.T) {
			bundle := &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("hello")}}}
			plain, _ := SerializePayloadBundle(bundle)
			bek, _ := NewBEK()
			ct, nonce, err := EncryptPayload(bek, plain)
			if err != nil {
				t.Fatal(err)
			}
			kek, err := SeedKEKFromMnemonic(phrase)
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
			opened, _, err := OpenArchive(raw, OpenRequest{Mnemonic: phrase})
			if err != nil {
				t.Fatalf("the archive did not open from its own words: %v", err)
			}
			if len(opened.Ordered) != 1 || !bytes.Equal(opened.Ordered[0].Data, []byte("hello")) {
				t.Fatalf("the archive opened to something else: %+v", opened)
			}
			other := twelveWordsFFs
			if name == "twelve" {
				other = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
			}
			if _, _, err := OpenArchive(raw, OpenRequest{Mnemonic: other}); err == nil {
				t.Fatal("a different phrase opened the archive")
			}
			// A count that is not 12 or 24 is refused before any key is tried.
			if _, _, err := OpenArchive(raw, OpenRequest{Mnemonic: phrase + " abandon"}); err == nil {
				t.Fatal("a phrase with one word too many opened the archive")
			}
		})
	}
}

// Each 12-word phrase gives its own keys, none the key of a 24-word one.
func TestTwelveWordPhrasesDeriveTheirOwnKeys(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range []string{twelveWordsZeros, twelveWords7Fs, twelveWordsFFs, testMnemonic} {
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
