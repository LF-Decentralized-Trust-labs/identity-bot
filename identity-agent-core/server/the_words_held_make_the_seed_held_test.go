package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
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

	// A seed of another length, which no words make, is refused before it is
	// compared.
	if w := handsOverTheSeed(t, phone, thePhrasesSeed(t)[:32]); w.Code != http.StatusBadRequest {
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

// On a person's device the handover takes the seed a recovery phrase makes,
// which is 64 bytes, and nothing else: with no words held there is nothing to
// compare a shorter seed with, and no words could ever make it.
func TestTheHandoverTakesOnlyTheSixtyFourBytesAPhraseMakes(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	for _, n := range []int{32, 48, 63} {
		if w := handsOverTheSeed(t, phone, thePhrasesSeed(t)[:n]); w.Code != http.StatusBadRequest {
			t.Fatalf("a seed of %d bytes: %d %s", n, w.Code, w.Body)
		}
		nothingWasMadeOn(t, phone)
	}
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("the 64-byte seed: %d %s", w.Code, w.Body)
	}
}

// A founding on a person's device that holds recovery words is refused unless
// those words make the stored seed, by the code of the two checks above:
// whichever order a seed and words arrived in, and whatever the two checks
// let through, nothing is founded on a seed the words do not make.
func TestAFoundingIsRefusedWhereTheWordsHeldDoNotMakeTheSeed(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	// Words that do not make the seed, held as two requests at once could
	// leave them before the checks were taken together.
	if err := secureenclave.StoreRecoveryPhrase(phone.DataDir, []byte(otherPhrase)); err != nil {
		t.Fatal(err)
	}
	code, out := commitsAFoundingSignedWith(t, phone, thePhrasesSeed(t))
	if code != http.StatusConflict || out["code"] != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("a founding where the words held do not make the seed: %d %v", code, out)
	}
	if own, _ := phone.DataStore.GetIdentity(); own != nil {
		t.Fatalf("it was recorded: %+v", own)
	}
}

// A seed and words that do not make it, sent at the same moment, are never
// both kept: the two checks and the two stores are taken one at a time.
// Each request is held between its check and its store while the other is
// sent, in both orders.
func TestASeedAndWordsSentAtOnceAreNotBothKeptUnmatched(t *testing.T) {
	another, err := backup.MnemonicToBIP39Seed(otherPhrase, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, first := range []string{"the seed", "the words"} {
		t.Run(first+" first", func(t *testing.T) {
			phone := aStartedDevice(t, aPhonesWorld(t))
			sendSeed := func() *httptest.ResponseRecorder { return handsOverTheSeed(t, phone, another) }
			sendWords := func() *httptest.ResponseRecorder { return holdsThePhrase(t, phone, sealTestMnemonic, false) }
			firstSend, secondSend := sendSeed, sendWords
			if first == "the words" {
				firstSend, secondSend = sendWords, sendSeed
			}
			var once sync.Once
			sent := false
			second := make(chan *httptest.ResponseRecorder, 1)
			betweenTheWordsCheckAndTheStore = func() {
				once.Do(func() {
					sent = true
					go func() { second <- secondSend() }()
					// The other request finishes here unless it waits for
					// this one.
					select {
					case w := <-second:
						second <- w
					case <-time.After(300 * time.Millisecond):
					}
				})
			}
			t.Cleanup(func() { betweenTheWordsCheckAndTheStore = nil })
			w1 := firstSend()
			if !sent {
				// Nothing held the first between its check and its store:
				// the second is sent after it.
				second <- secondSend()
			}
			w2 := <-second
			_, seedErr := secureenclave.LoadRootSeed(phone.DataDir)
			_, wordsErr := secureenclave.LoadRecoveryPhrase(phone.DataDir)
			if seedErr == nil && wordsErr == nil {
				t.Fatalf("both were kept, and the words do not make the seed: %d %s / %d %s",
					w1.Code, w1.Body, w2.Code, w2.Body)
			}
			if w2.Code != http.StatusConflict || codeOfTheAnswer(w2) != theWordsDoNotMakeTheSeedCode {
				t.Fatalf("the second was not refused by the code: %d %s", w2.Code, w2.Body)
			}
		})
	}
}

// A restore from the words that stores a person's seed takes the same lock:
// words that do not make the restored seed, sent while the restore is between
// its check and its store, are compared once the seed is stored, and refused.
func TestWordsSentWhileARestoreStoresItsSeedAreComparedWithIt(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	var once sync.Once
	words := make(chan *httptest.ResponseRecorder, 1)
	t.Cleanup(recovery.WhileARestoredSeedWaitsToBeStored(func() {
		once.Do(func() {
			go func() { words <- holdsThePhrase(t, fresh, otherPhrase, false) }()
			select {
			case w := <-words:
				words <- w
			case <-time.After(300 * time.Millisecond):
			}
		})
	}))
	restored := restoreThrough(t, fresh, archive, sealTestMnemonic, nil)
	var w *httptest.ResponseRecorder
	select {
	case w = <-words:
	case <-time.After(30 * time.Second):
		t.Fatal("the restore never reached the point between its check and its store")
	}
	seed, seedErr := secureenclave.LoadRootSeed(fresh.DataDir)
	held, wordsErr := secureenclave.LoadRecoveryPhrase(fresh.DataDir)
	if seedErr == nil && wordsErr == nil && !theseWordsMake(held, seed) {
		t.Fatalf("the restore (%d) and the words (%d %s) were both kept, unmatched", restored.Code, w.Code, w.Body)
	}
	if w.Code != http.StatusConflict || codeOfTheAnswer(w) != theWordsDoNotMakeTheSeedCode {
		t.Fatalf("the words sent during the restore: %d %s", w.Code, w.Body)
	}
}
