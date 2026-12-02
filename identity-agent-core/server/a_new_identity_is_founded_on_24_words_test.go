package server

import (
	"bytes"
	"net/http"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// twelveWords is BIP39's published twelve-word phrase for all zeros: the
// phrase of an identity founded before a new identity was founded on 24.
const twelveWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func theSeedOf(t *testing.T, phrase string) []byte {
	t.Helper()
	seed, err := backup.MnemonicToBIP39Seed(phrase, "")
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func twelveWordsKey(t *testing.T, g int) []byte {
	t.Helper()
	k, err := backup.DerivePairwiseSeed(theSeedOf(t, twelveWords), 0, g)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A new identity is founded on 24 words. On a person's device whose core
// holds its person's recovery phrase, a founding on a phrase of 12 words is
// refused by its own code and nothing is saved, and a founding on 24 is kept.
// It is the one place a phrase's length is held to 24: the 12 words are still
// held, and their seed still handed over, as they are for an identity that
// was founded on them.
func TestAFoundingOnAHeldPhraseThatIsNot24WordsIsRefused(t *testing.T) {
	rl := aPhonesWorld(t)

	phone := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, phone, twelveWords, false); w.Code != http.StatusCreated {
		t.Fatalf("twelve words were not held: %d %s", w.Code, w.Body)
	}
	if w := handsOverTheSeed(t, phone, theSeedOf(t, twelveWords)); w.Code != http.StatusCreated {
		t.Fatalf("the seed twelve words make was not taken: %d %s", w.Code, w.Body)
	}
	code, out := commitsAFoundingSignedWith(t, phone, theSeedOf(t, twelveWords))
	if code != http.StatusConflict || out["code"] != aFoundingNeedsTwentyFourWordsCode {
		t.Fatalf("a founding on twelve words: %d %v", code, out)
	}
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused founding recorded %+v", id)
	}
	// The route that has the core found and sign refuses the same way.
	if code, out := call(t, phone, phone.handleInception, "/api/inception", map[string]any{"name": "me",
		"public_key": verkeyOf(twelveWordsKey(t, 0)), "next_public_key": verkeyOf(twelveWordsKey(t, 1))}); code != http.StatusConflict ||
		out["code"] != aFoundingNeedsTwentyFourWordsCode {
		t.Fatalf("a founding the core signs, on twelve words: %d %v", code, out)
	}
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused founding recorded %+v", id)
	}

	other := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, other, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("twenty-four words were not held: %d %s", w.Code, w.Body)
	}
	if w := handsOver(t, other); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, other)
}

// An identity already founded on 12 words keeps working untouched. Its device
// holds the twelve words, hands their seed over again, writes a backup the
// words open, rotates to the next key the words derive, and is recovered on a
// fresh device from the twelve words and the backup.
func TestAnIdentityFoundedOnTwelveWordsStillBacksUpRotatesAndRecovers(t *testing.T) {
	rl := aPhonesWorld(t)
	seed := theSeedOf(t, twelveWords)
	key := func(g int) []byte {
		k, err := backup.DerivePairwiseSeed(seed, 0, g)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}

	// Founded before the rule: its core held no phrase when it was founded.
	phone := aStartedDevice(t, rl)
	if w := handsOverTheSeed(t, phone, seed); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	if code, out := commitsAFoundingSignedWith(t, phone, seed); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	aid := phone.thisIdentityAgentsIdentifier()

	// Its twelve words are held, and their seed handed over again.
	if w := holdsThePhrase(t, phone, twelveWords, false); w.Code != http.StatusCreated {
		t.Fatalf("the twelve words of an identity already founded were not held: %d %s", w.Code, w.Body)
	}
	if w := handsOverTheSeed(t, phone, seed); w.Code != http.StatusOK {
		t.Fatalf("the same seed again: %d %s", w.Code, w.Body)
	}
	// It rotates.
	if code, out, _ := commitsARotation(t, phone, aid, 0, aid, key(1), key(2)); code != http.StatusCreated {
		t.Fatalf("its rotation: %d %v", code, out)
	}
	// It backs up, and the twelve words open the backup.
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")
	if st := backupStatusAtTheDevice(t, phone); st.NotBackedUp != nil {
		t.Fatalf("status says it is not backed up: %+v", st.NotBackedUp)
	}
	if _, _, err := backup.OpenArchive(archive, backup.OpenRequest{Mnemonic: twelveWords}); err != nil {
		t.Fatalf("the twelve words do not open its backup: %v", err)
	}
	// It is recovered on a fresh device from the twelve words and the file.
	fresh := aStartedDevice(t, rl)
	if w := restoreThrough(t, fresh, archive, twelveWords, nil); w.Code != http.StatusOK {
		t.Fatalf("it was not recovered: %d %s", w.Code, w.Body)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the fresh device holds %+v, not %s", id, aid)
	}
	if held, _ := secureenclave.LoadRootSeed(fresh.DataDir); !bytes.Equal(held, seed) {
		t.Fatal("the fresh device does not hold the seed the twelve words make")
	}
	if err := fresh.keyCanSign(); err != nil {
		t.Fatalf("the recovered device cannot sign as the identity: %v", err)
	}
}
