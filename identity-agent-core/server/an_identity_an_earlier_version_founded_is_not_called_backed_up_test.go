package server

import (
	"crypto/sha512"
	"net/http"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// A person's device whose root seed an earlier version was handed, which made
// 12-word recovery phrases, is not called backed up or verified: this version
// opens a backup only with 24 words, and it cannot tell from the seed which
// its words were (ADR-029 Amendment 10). No backup is written, and status
// says why. Where the device is given its 24 words to hold, and they make the
// seed, it backs up again. Twelve words it does not hold.

// anEarlierVersionHandedOver founds a person's device on seed as an earlier
// version left it: the seed handed over, the identity founded with its key,
// and the record of where the seed came from saying only that a phrase made
// it, as that version wrote it.
func anEarlierVersionHandedOver(t *testing.T, seed []byte) *CoreServer {
	t.Helper()
	phone := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOverTheSeed(t, phone, seed); w.Code != http.StatusCreated {
		t.Fatalf("handover: %d %s", w.Code, w.Body)
	}
	if code, out := commitsAFoundingSignedWith(t, phone, seed); code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	if err := secureenclave.RecordSeedOrigin(phone.DataDir, secureenclave.SeedFromPhrase); err != nil {
		t.Fatal(err)
	}
	return phone
}

func notCalledBackedUp(t *testing.T, phone *CoreServer, what string) {
	t.Helper()
	if w := theCopyAskedFor(t, phone, "kept.iab"); w.Code != http.StatusConflict ||
		codeOfTheAnswer(w) != backup.CodeWordsFromAnEarlierVersion {
		t.Fatalf("%s: an export: %d %s", what, w.Code, w.Body)
	}
	st := backupStatusAtTheDevice(t, phone)
	if st.NotBackedUp == nil || st.NotBackedUp.Code != backup.CodeWordsFromAnEarlierVersion || st.NotBackedUp.Reason == "" {
		t.Fatalf("%s: status does not say it is not backed up: %+v", what, st.NotBackedUp)
	}
	if st.LastVerifiedAt != "" || st.VerifiedBy != "" {
		t.Fatalf("%s: status says verified %q by %q", what, st.LastVerifiedAt, st.VerifiedBy)
	}
}

func TestAnIdentityFoundedOnTwelveWordsByAnEarlierVersionIsNotCalledBackedUp(t *testing.T) {
	const twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	seed := pbkdf2.Key([]byte(twelve), []byte("mnemonic"), 2048, 64, sha512.New)
	phone := anEarlierVersionHandedOver(t, seed)
	notCalledBackedUp(t, phone, "twelve words")
	// Its twelve words are not held, so they cannot show it is 24.
	if w := holdsThePhrase(t, phone, twelve, false); w.Code != http.StatusBadRequest ||
		codeOfTheAnswer(w) != backup.CodeNotARecoveryPhrase {
		t.Fatalf("the twelve words were held: %d %s", w.Code, w.Body)
	}
	notCalledBackedUp(t, phone, "after the twelve words were offered")
	// And nothing it could have written opens with them.
	if _, err := backup.MnemonicToBIP39Seed(twelve, ""); err == nil {
		t.Fatal("twelve words make a seed this version reads")
	}
}

func TestAnIdentityFoundedOnTwentyFourWordsByAnEarlierVersionBacksUpOnceItsWordsAreHeld(t *testing.T) {
	phone := anEarlierVersionHandedOver(t, thePhrasesSeed(t))
	notCalledBackedUp(t, phone, "twenty-four words not yet shown")
	// Words that do not make the seed show nothing.
	if w := holdsThePhrase(t, phone, otherPhrase, false); w.Code != http.StatusConflict {
		t.Fatalf("other words: %d %s", w.Code, w.Body)
	}
	notCalledBackedUp(t, phone, "after other words were offered")
	if w := holdsThePhrase(t, phone, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("its words: %d %s", w.Code, w.Body)
	}
	if st := backupStatusAtTheDevice(t, phone); st.NotBackedUp != nil {
		t.Fatalf("with its 24 words held it is still not backed up: %+v", st.NotBackedUp)
	}
	raw, _ := theCopyKeptOnTheDevice(t, phone, "kept-after.iab")
	if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("its 24 words do not open the backup written: %v", err)
	}
}

// A seed this version is handed, or a restore from the words stores, is
// recorded as a 24-word phrase's, so a device this version founds backs up.
func TestASeedThisVersionIsHandedIsATwentyFourWordPhrases(t *testing.T) {
	phone, _ := aFoundedPhone(t)
	if !secureenclave.SeedIsKnownToComeFromTwentyFourWords(phone.DataDir) {
		t.Fatal("the seed handed over is not recorded as a 24-word phrase's")
	}
	theCopyKeptOnTheDevice(t, phone, "kept.iab")
}
