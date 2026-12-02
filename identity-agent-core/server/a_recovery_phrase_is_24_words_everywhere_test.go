package server

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"

	"golang.org/x/crypto/pbkdf2"
)

// twelveWords is BIP39's published twelve-word phrase for all zeros. Every
// word is in the list and its checksum matches, so BIP39 calls it a phrase.
// It is not a recovery phrase: a recovery phrase is 24 words.
const twelveWords = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// theSeedTwelveWordsMake is the seed BIP39 derives from them, worked out here
// because the core derives nothing from twelve words.
func theSeedTwelveWordsMake(t *testing.T) []byte {
	t.Helper()
	return pbkdf2.Key([]byte(twelveWords), []byte("mnemonic"), 2048, 64, sha512.New)
}

func asText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func refusedAsNotAPhrase(t *testing.T, what string, code int, wantStatus int, answered any, body string) {
	t.Helper()
	if code != wantStatus || answered != backup.CodeNotARecoveryPhrase {
		t.Fatalf("%s: %d %v %s", what, code, answered, body)
	}
	if !strings.Contains(body, "a recovery phrase is 24") {
		t.Fatalf("%s: the answer does not say a recovery phrase is 24 words: %s", what, body)
	}
	if strings.Contains(body, "abandon") {
		t.Fatalf("%s: the answer repeats the words: %s", what, body)
	}
}

// Twelve valid words are refused where a core is asked to hold its person's
// recovery phrase, by the code of words that are not a recovery phrase, and
// nothing is held.
func TestTwelveValidWordsAreNotHeldAsARecoveryPhrase(t *testing.T) {
	phone := aStartedDevice(t, aPhonesWorld(t))
	w := holdsThePhrase(t, phone, twelveWords, false)
	refusedAsNotAPhrase(t, "holding twelve words", w.Code, http.StatusBadRequest, codeOfTheAnswer(w), w.Body.String())
	if _, err := secureenclave.LoadRecoveryPhrase(phone.DataDir); err == nil {
		t.Fatal("the twelve words are held")
	}
	// Twenty-four are.
	if w := holdsThePhrase(t, phone, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("twenty-four words were not held: %d %s", w.Code, w.Body)
	}
}

// A founding on a person's device whose core holds twelve words is refused,
// by the same code, on the route a front end commits a founding by and on the
// route the core founds and signs by, and nothing is recorded. The route that
// holds a phrase takes no twelve words, so these are words a build that took
// them left on the device: nothing moves an identity from them, and a new one
// is founded on 24.
func TestAFoundingOnTwelveWordsHeldIsRefused(t *testing.T) {
	rl := aPhonesWorld(t)
	seed := theSeedTwelveWordsMake(t)

	phone := aStartedDevice(t, rl)
	if w := handsOverTheSeed(t, phone, seed); w.Code != http.StatusCreated {
		t.Fatalf("the seed was not taken: %d %s", w.Code, w.Body)
	}
	if err := secureenclave.StoreRecoveryPhrase(phone.DataDir, []byte(twelveWords)); err != nil {
		t.Fatal(err)
	}
	code, out := commitsAFoundingSignedWith(t, phone, seed)
	refusedAsNotAPhrase(t, "a founding committed on twelve words", code, http.StatusConflict, out["code"], asText(out))
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused founding recorded %+v", id)
	}
	k := func(g int) []byte {
		key, err := backup.DerivePairwiseSeed(seed, 0, g)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	code, out = call(t, phone, phone.handleInception, "/api/inception", map[string]any{"name": "me",
		"public_key": verkeyOf(k(0)), "next_public_key": verkeyOf(k(1))})
	refusedAsNotAPhrase(t, "a founding the core signs, on twelve words", code, http.StatusConflict, out["code"], asText(out))
	if id, _ := phone.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a refused founding recorded %+v", id)
	}

	// A device that holds twenty-four words founds.
	other := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, other, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("twenty-four words were not held: %d %s", w.Code, w.Body)
	}
	if w := handsOver(t, other); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, other)
}

// A recovery given twelve valid words is refused at its start, by the same
// code, before any key is tried, and the device is left with no seed and no
// identity.
func TestARecoveryFromTwelveValidWordsIsRefusedAtItsStart(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	for _, route := range []string{"/api/recovery/verify", "/api/recovery/start"} {
		body, _ := json.Marshal(map[string]any{
			"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": twelveWords})
		w := httptest.NewRecorder()
		fresh.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code == http.StatusOK || w.Code == http.StatusCreated {
			t.Fatalf("%s went ahead on twelve words: %d %s", route, w.Code, w.Body)
		}
		refusedAsNotAPhrase(t, route+" with twelve words", w.Code, w.Code, codeOfTheAnswer(w), w.Body.String())
	}
	if id, _ := fresh.DataStore.GetIdentity(); id != nil {
		t.Fatalf("the fresh device holds %+v", id)
	}
	if _, err := secureenclave.LoadRootSeed(fresh.DataDir); err == nil {
		t.Fatal("the fresh device holds a seed")
	}
	// The same archive and its own twenty-four words recover it.
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("it was not recovered from its own words: %d %s", w.Code, w.Body)
	}
}

// A backup never carries the recovery words a device holds. They are wrapped
// for that device alone, so a copy opens nowhere else. A device that holds
// its person's words backs up, and a fresh device recovers the identity from
// that backup and the words: it holds no words file it cannot open, and it
// holds the seed the words make.
func TestABackupNeverCarriesTheWordsADeviceHolds(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := holdsThePhrase(t, phone, sealTestMnemonic, false); w.Code != http.StatusCreated {
		t.Fatalf("the words were not held: %d %s", w.Code, w.Body)
	}
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aid := foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("it was not recovered: %d %s", w.Code, w.Body)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the fresh device holds %+v, not %s", id, aid)
	}
	if _, err := secureenclave.LoadRecoveryPhrase(fresh.DataDir); !errors.Is(err, secureenclave.ErrNoRecoveryPhrase) {
		t.Fatalf("the fresh device holds a words file the backup brought: %v", err)
	}
	if err := fresh.keyCanSign(); err != nil {
		t.Fatalf("the recovered device cannot sign as the identity: %v", err)
	}
}
