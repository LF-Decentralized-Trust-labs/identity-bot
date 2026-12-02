package backup

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// BIP39's published phrases pass, at both lengths.
func TestAPublishedRecoveryPhrasePassesTheCheck(t *testing.T) {
	for _, phrase := range []string{
		twelveWordsZeros, twelveWordsFFs, twelveWords7Fs, testMnemonic,
		"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
	} {
		if err := CheckRecoveryPhrase(phrase); err != nil {
			t.Errorf("a published phrase was refused (%d words): %v", len(strings.Fields(phrase)), err)
		}
	}
}

// Words that are not a recovery phrase are refused before anything is derived
// from them, each by the same error and code, and the answer repeats no word.
// Without the check PBKDF2 makes a seed from any of these, and each was a
// valid phrase that happened to be the wrong one.
func TestWordsThatAreNotARecoveryPhraseDeriveNothing(t *testing.T) {
	swapped := strings.Fields(twelveWordsFFs)
	swapped[0], swapped[11] = swapped[11], swapped[0]
	for name, phrase := range map[string]string{
		"a word the list does not hold":      strings.Replace(twelveWordsZeros, "about", "abuot", 1),
		"a capital letter":                   "Abandon" + strings.TrimPrefix(twelveWordsZeros, "abandon"),
		"twelve words whose checksum fails":  strings.TrimSpace(strings.Repeat("abandon ", 12)),
		"two words out of place":             strings.Join(swapped, " "),
		"a published phrase's wrong last":    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
		"fifteen words, which BIP39 defines": strings.TrimSpace(strings.Repeat("abandon ", 14)) + " address",
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckRecoveryPhrase(phrase)
			if !errors.Is(err, ErrNotARecoveryPhrase) || RefusalCode(err) != CodeNotARecoveryPhrase {
				t.Fatalf("not refused as words that are not a phrase: %v", err)
			}
			for _, w := range strings.Fields(phrase) {
				if len(w) > 3 && strings.Contains(err.Error(), w) && !strings.Contains("these words are not a recovery phrase checksum", w) {
					t.Fatalf("the refusal repeats a word of the phrase: %v", err)
				}
			}
			if seed, err := MnemonicToBIP39Seed(phrase, ""); err == nil || seed != nil {
				t.Fatal("a seed was derived from words that are not a recovery phrase")
			}
			if kek, err := SeedKEKFromMnemonic(phrase); err == nil || kek != nil {
				t.Fatal("a backup key was derived from words that are not a recovery phrase")
			}
		})
	}
}

// Opening an archive with words that are not a phrase says so, and does not
// answer as a phrase that does not open it.
func TestOpeningAnArchiveWithWordsThatAreNotAPhraseSaysSo(t *testing.T) {
	wordsOnly, _, _ := aSplitArchive(t, 3, 1)
	notAPhrase := strings.Replace(wordsForTest, " ", " x", 1)
	_, _, err := OpenBootstrap(wordsOnly, OpenRequest{Mnemonic: notAPhrase})
	if got := RefusalCode(err); got != CodeNotARecoveryPhrase {
		t.Fatalf("named %q, want %q (%v)", got, CodeNotARecoveryPhrase, err)
	}
}

// The word list here is the one the shared client holds: a word's place in
// it is its eleven bits, so one word different or out of order would make the
// two derive different seeds from the same phrase.
func TestTheWordListIsTheSharedClients(t *testing.T) {
	if len(recoveryPhraseWords) != 2048 {
		t.Fatalf("the list holds %d words, want 2048", len(recoveryPhraseWords))
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "packages", "agent_client", "lib", "crypto", "wordlist.dart"))
	if err != nil {
		t.Fatalf("the shared client's word list could not be read: %v", err)
	}
	var theirs []string
	for _, m := range regexp.MustCompile(`'([a-z]+)'`).FindAllStringSubmatch(string(raw), -1) {
		theirs = append(theirs, m[1])
	}
	if strings.Join(theirs, " ") != strings.Join(recoveryPhraseWords, " ") {
		t.Fatalf("the two word lists differ (%d words there)", len(theirs))
	}
}
