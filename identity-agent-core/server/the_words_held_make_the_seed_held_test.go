package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// otherPhrase is a recovery phrase that is not the one the tests' person
// holds (BIP39's published twenty-four words for all ones).
const otherPhrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"

func holdsThePhrase(t *testing.T, s *CoreServer, phrase string, replace bool) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"phrase":"` + phrase + `"}`
	if replace {
		body = `{"phrase":"` + phrase + `","replace":true}`
	}
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("PUT", "/api/keystore/recovery-phrase", body))
	return w
}

// A front end puts its person's recovery words in the core's hold and then
// hands the seed over. While the core holds the words, a seed they do not
// make is refused by its code and not stored, and the seed they make is taken.
//
// Without the check a front end that showed one phrase and handed over the
// seed of another founds an identity its person cannot recover.
func TestASeedTheHeldWordsDoNotMakeIsRefusedAtTheHandover(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, phone, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("the words were not held: %d %s", w.Code, w.Body)
	}

	another, err := backup.MnemonicToBIP39Seed(otherPhrase, "")
	if err != nil {
		t.Fatal(err)
	}
	w := handsOverTheSeed(t, phone, another)
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("a seed the held words do not make: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "abandon") || strings.Contains(w.Body.String(), "zoo") {
		t.Fatalf("the refusal repeats a word: %s", w.Body)
	}
	nothingWasMadeOn(t, phone)

	// A seed of another length, which no words make, is refused the same way.
	if w := handsOverTheSeed(t, phone, thePhrasesSeed(t)[:32]); codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("the first half of the words' seed: %d %s", w.Code, w.Body)
	}
	nothingWasMadeOn(t, phone)

	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed the held words make was not taken: %d %s", w.Code, w.Body)
	}
	holdsTheWordsSeed(t, phone)
}

// Where the core holds no words there is nothing to compare, and the handover
// goes on as before: a person who has confirmed their words are written down
// has had them deleted from the hold.
func TestWithNoWordsHeldTheHandoverIsNotCompared(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
	}
	holdsTheWordsSeed(t, phone)
}

// The other order: a person's device that holds a root seed is asked to hold
// recovery words. Only the words that make that seed are held, whether or not
// the caller says it is replacing a phrase, and the phrase held is unchanged
// by a refusal.
func TestWordsThatDoNotMakeTheSeedHeldAreNotHeld(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
	}
	for _, replace := range []bool{false, true} {
		w := holdsThePhrase(t, phone, otherPhrase, replace)
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
			t.Fatalf("words that do not make the seed held (replace %v): %d %s", replace, w.Code, w.Body)
		}
		if _, err := secureenclave.LoadRecoveryPhrase(phone.DataDir); err == nil {
			t.Fatal("words that do not make the seed held were held")
		}
	}
	if w := holdsThePhrase(t, phone, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("the words that make the seed were not held: %d %s", w.Code, w.Body)
	}
	if w := holdsThePhrase(t, phone, otherPhrase, true); codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("the words in force were replaced by words that do not make the seed: %d %s", w.Code, w.Body)
	}
	held, err := secureenclave.LoadRecoveryPhrase(phone.DataDir)
	if err != nil || string(held) != sealTestMnemonic {
		t.Fatalf("the words held are no longer the person's (%v)", err)
	}
}

// Words that are not a recovery phrase are not held, by their own code: a
// word the list does not hold, or a checksum that does not match.
func TestWordsThatAreNotARecoveryPhraseAreNotHeld(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	for name, phrase := range map[string]string{
		"a word the list does not hold":  strings.Replace(sealTestMnemonic, "art", "arf", 1),
		"a checksum that does not match": strings.TrimSpace(strings.Repeat("abandon ", 24)),
	} {
		w := holdsThePhrase(t, phone, phrase, false)
		if w.Code != http.StatusBadRequest || codeOfTheAnswer(w) != backup.CodeNotARecoveryPhrase {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if _, err := secureenclave.LoadRecoveryPhrase(phone.DataDir); err == nil {
			t.Fatalf("%s: the words were held", name)
		}
	}
}

// A recovery started with words that are not a recovery phrase is told so, by
// a code a front end tells apart from a phrase that does not open the archive.
func TestARecoveryStartedWithWordsThatAreNotAPhraseSaysSo(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	w := restoreThrough(t, fresh, archive, strings.Replace(sealTestMnemonic, "art", "arf", 1), nil)
	if w.Code == http.StatusOK || codeOfTheAnswer(w) != backup.CodeNotARecoveryPhrase {
		t.Fatalf("words that are not a phrase: %d %s", w.Code, w.Body)
	}
	nothingWasMadeOn(t, fresh)
	// A phrase that is one, and is not this identity's, is the other answer.
	w = restoreThrough(t, fresh, archive, otherWords, nil)
	if w.Code == http.StatusOK || codeOfTheAnswer(w) == backup.CodeNotARecoveryPhrase {
		t.Fatalf("another person's phrase: %d %s", w.Code, w.Body)
	}
	nothingWasMadeOn(t, fresh)
}
