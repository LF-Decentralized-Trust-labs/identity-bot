package secureenclave

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// theEarlierSpellingOf is how the name of a profile's key was spelt before the
// second spelling.
func theEarlierSpellingOf(base, profile string) string {
	sum := sha256.Sum256([]byte("identity-agent wrapping key of profile|" + profile))
	return base + ".p-" + hex.EncodeToString(sum[:8])
}

// No id gives, in today's spelling, a name the earlier spelling gave: so the key
// the profiles of a device once shared is nobody's own.
func TestNoProfileIsNamedAsTheSharedKeyWas(t *testing.T) {
	for _, base := range []string{"identity-agent-seed-wrap", "IdentityAgentMachineKey.v1"} {
		shared := theEarlierSpellingOf(base, "data")
		for _, id := range []string{"data", "", "profile-a", "9f0c", shared, "data|c:\\x"} {
			if got := ProfileKeyName(base, id); got == shared || got == theEarlierSpellingOf(base, id) {
				t.Fatalf("id %q is named %q, a name of the earlier spelling", id, got)
			}
		}
	}
	if ProfileKeyName("b", "ann") == ProfileKeyName("b", "ben") {
		t.Fatal("two profiles have one key name")
	}
}

// Where the platform keeps named keys for the person's account, the same id in
// two installations is two keys; elsewhere the directory plays no part.
func TestWhereKeysOutliveTheInstallationTheDirectoryIsPartOfTheName(t *testing.T) {
	defer func(prev bool) { keysOutliveTheInstallation = prev }(keysOutliveTheInstallation)
	one, two := filepath.Join(t.TempDir(), "profiles", "data"), filepath.Join(t.TempDir(), "profiles", "data")

	keysOutliveTheInstallation = true
	if theKeyScope("data", one) == theKeyScope("data", two) {
		t.Fatal("two installations give one scope")
	}
	if theKeyScope("data", one) != theKeyScope("data", one+string(filepath.Separator)) ||
		theKeyScope("data", one) != theKeyScope("data", filepath.Join(filepath.Dir(one), "PROFILES", "..", "Data")) {
		t.Fatal("one directory spelt two ways gives two scopes")
	}
	if theKeyScope("", one) != "" {
		t.Fatal("no profile has a scope")
	}
	keysOutliveTheInstallation = false
	if theKeyScope("data", one) != "data" || theKeyScope("data", two) != "data" {
		t.Fatal("the directory reached the name where keys belong to the installation")
	}
}

// THE MOVE, ON A SEED OF 64 BYTES. Sealed under a gate key such a seed is longer
// than 64 bytes. It is moved without being opened or cut: what was wrapped is
// wrapped again byte for byte, and the envelope's version, gate layer and holder
// are as they were.
func TestTheMoveNeverCutsASealedSeed(t *testing.T) {
	hw := newPerProfileFake()
	withWrapper(t, hw)
	dir := t.TempDir()
	theGateIs(t, dir, aTestGate{"data", true})
	seed := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 8)
	if err := storeSeedAs(dir, seed, hw, true, holderIdentity); err != nil {
		t.Fatal(err)
	}
	before, err := readEnvelope(dir)
	if err != nil {
		t.Fatal(err)
	}
	wasUnder := before.Key
	blob, _ := base64.StdEncoding.DecodeString(before.Blob)
	sealed, err := theStoredSeedOutOfItsHardwareWrap(before, blob)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) <= 64 {
		t.Fatalf("the sealed seed is %d bytes: this test needs one longer than 64", len(sealed))
	}

	// The profile is locked, and is now called by another id.
	theGateIs(t, dir, aTestGate{"ann", false})
	moved, err := MoveWhatIsStoredToTheProfilesOwnKey(dir, "ann", nil)
	if err != nil || moved != 1 {
		t.Fatalf("moved %d: %v", moved, err)
	}
	after, err := readEnvelope(dir)
	if err != nil {
		t.Fatal(err)
	}
	if after.Key != ProfileKeyName("fake-seed-key", "ann") || after.Key == wasUnder {
		t.Fatalf("the seed is under %q", after.Key)
	}
	if after.V != before.V || after.Gate != before.Gate || after.Holder != before.Holder {
		t.Fatalf("the envelope changed beyond its wrap: %+v then %+v", before, after)
	}
	blob, _ = base64.StdEncoding.DecodeString(after.Blob)
	got, err := theStoredSeedOutOfItsHardwareWrap(after, blob)
	if err != nil || !bytes.Equal(got, sealed) {
		t.Fatalf("what the seed's wrap holds changed: %d bytes then %d (%v)", len(sealed), len(got), err)
	}
	// Open again, the seed is the 64 bytes that were stored.
	theGateIs(t, dir, aTestGate{"ann", true})
	if got, err := LoadRootSeed(dir); err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the seed after the move: %d bytes, %v", len(got), err)
	}
	// Twice is the same as once.
	if moved, err := MoveWhatIsStoredToTheProfilesOwnKey(dir, "ann", nil); err != nil || moved != 0 {
		t.Fatalf("a second move moved %d: %v", moved, err)
	}
}

// aKeyThatFails is a per-profile wrapper whose key of one name cannot be used.
type aKeyThatFails struct {
	*perProfileFake
	broken string
}

func (k aKeyThatFails) ForKey(name string) SeedWrapper {
	if name == k.broken {
		return &fakeWrapper{key: bytes.Repeat([]byte{1}, 32), available: false}
	}
	return k.perProfileFake.ForKey(name)
}

// keyHardwareIsProven stands key hardware that is proven usable, which a
// production build needs before it holds a recovery phrase.
func keyHardwareIsProven(t *testing.T) {
	t.Helper()
	t.Cleanup(UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} }))
}

// If the profile's own key does not pass its test, not one byte is written.
func TestNothingIsWrittenWhenTheProfilesOwnKeyFailsItsTest(t *testing.T) {
	hw := aKeyThatFails{newPerProfileFake(), ProfileKeyName("fake-seed-key", "ann")}
	withWrapper(t, hw)
	keyHardwareIsProven(t)
	dir := t.TempDir()
	theGateIs(t, dir, aTestGate{"data", true})
	if err := storeSeedAs(dir, bytes.Repeat([]byte{9}, 64), hw, true, holderIdentity); err != nil {
		t.Fatal(err)
	}
	if err := StoreRecoveryPhrase(dir, []byte("one two three")); err != nil {
		t.Fatal(err)
	}
	read := func() (seed, phrase []byte) {
		seed, _ = os.ReadFile(rootSeedPath(dir))
		phrase, _ = os.ReadFile(slotInForce.path(dir))
		return
	}
	seedBefore, phraseBefore := read()
	theGateIs(t, dir, aTestGate{"ann", false})
	moved, err := MoveWhatIsStoredToTheProfilesOwnKey(dir, "ann", nil)
	if err == nil || moved != 0 {
		t.Fatalf("moved %d: %v", moved, err)
	}
	seedAfter, phraseAfter := read()
	if !bytes.Equal(seedBefore, seedAfter) || !bytes.Equal(phraseBefore, phraseAfter) {
		t.Fatal("something was written though the profile's own key failed its test")
	}
}

// An envelope that is not wrapped is left alone, and so is a platform that names
// no key.
func TestTheMoveLeavesAloneWhatItMustNotMove(t *testing.T) {
	aDevelopmentBuild(t)
	hw := newPerProfileFake()
	withWrapper(t, hw)
	dir := t.TempDir()
	held, err := KeyToHoldUnderTheWrapper(dir, "something", []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	var env heldKeyEnvelope
	_ = json.Unmarshal(held, &env)
	env.Wrap, env.Key, env.WrapKey = seedWrapNone, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), ""
	plain, _ := json.Marshal(env)
	path := filepath.Join(dir, "plain.key")
	if err := os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	if moved, err := MoveAHeldKeyToTheProfilesOwnKey(dir, "ann", path); moved || err != nil {
		t.Fatalf("an unwrapped key moved: %v, %v", moved, err)
	}
	wrapped := filepath.Join(dir, "wrapped.key")
	if err := os.WriteFile(wrapped, held, 0o600); err != nil {
		t.Fatal(err)
	}
	withWrapper(t, &fakeWrapper{key: bytes.Repeat([]byte{9}, 32), available: true}) // names no key
	if moved, err := MoveAHeldKeyToTheProfilesOwnKey(dir, "ann", wrapped); moved || err != nil {
		t.Fatalf("a key moved on a platform that names none: %v, %v", moved, err)
	}
	if now, _ := os.ReadFile(wrapped); !bytes.Equal(now, held) {
		t.Fatal("the file changed")
	}
}

// THE CONTROLLER KEY'S NAME. A key is opened under the name recorded when it was
// made, whatever the name would be spelt as today, and a new one is made under
// today's. A record naming a key that is still there is never replaced; one
// naming a key that is gone is.
func TestAControllerKeyIsOpenedUnderTheNameItWasRecordedUnder(t *testing.T) {
	const base = "IdentityAgentMachineKey.v1"
	dir := t.TempDir()
	theGateIs(t, dir, aTestGate{"ann", true})
	recorded := theEarlierSpellingOf(base, "data")
	today := ProfileKeyName(base, theKeyScope("ann", dir))
	if err := recordTheControllerKey(dir, "tpm2", recorded, []byte("the public key")); err != nil {
		t.Fatal(err)
	}
	open, toMake := controllerKeyNamesFor(base, "tpm2", dir)
	if open != recorded || toMake != today {
		t.Fatalf("open %q, make %q", open, toMake)
	}
	// Another platform's record does not name this platform's key.
	if open, _ := controllerKeyNamesFor(base, "another", dir); open != today {
		t.Fatalf("another platform's record was used: %q", open)
	}

	defer func(prev func(string) bool) { aControllerKeyOfThisNameIsThere = prev }(aControllerKeyOfThisNameIsThere)
	there := true
	aControllerKeyOfThisNameIsThere = func(name string) bool { return name == recorded && there }
	if err := recordANewControllerKey(dir, "tpm2", today, []byte("a new key")); !errors.Is(err, ErrControllerKeyNotOurs) {
		t.Fatalf("a record of a key that is still there was replaced: %v", err)
	}
	there = false
	if err := recordANewControllerKey(dir, "tpm2", today, []byte("a new key")); err != nil {
		t.Fatalf("the record of a key that is gone was not replaced: %v", err)
	}
	if open, toMake := controllerKeyNamesFor(base, "tpm2", dir); open != today || toMake != today {
		t.Fatalf("after the replacement: open %q, make %q", open, toMake)
	}
	if err := theControllerKeyIsTheOneWeMade(dir, today, []byte("a new key")); err != nil {
		t.Fatal(err)
	}
}

// aWrapperOfAnotherLevel opens what was written under another scheme name, as
// the Keystore wrapper of an Identity Agent app on an Android phone does for a key of another hardware level.
type aWrapperOfAnotherLevel struct{ *perProfileFake }

func (aWrapperOfAnotherLevel) Scheme() string { return "fake-hw-level-2" }
func (aWrapperOfAnotherLevel) opensScheme(s string) bool {
	return s == "fake-hw" || s == "fake-hw-level-2"
}

// A recovery phrase is read by the rule every other reader uses: a wrapper
// opens the schemes it says it opens, not only the one it writes.
func TestARecoveryPhraseOpensUnderAWrapperThatOpensItsScheme(t *testing.T) {
	hw := newPerProfileFake()
	withWrapper(t, hw)
	keyHardwareIsProven(t)
	dir := t.TempDir()
	phrase := []byte("one two three four")
	if err := StoreRecoveryPhrase(dir, phrase); err != nil {
		t.Fatal(err)
	}
	withWrapper(t, aWrapperOfAnotherLevel{hw})
	if got, err := LoadRecoveryPhrase(dir); err != nil || !bytes.Equal(got, phrase) {
		t.Fatalf("the phrase under a wrapper that opens its scheme: %v", err)
	}
}

// A WRITE NEVER FAILS FOR WANT OF THE PROFILE'S OWN KEY when the thing written
// was under another key that works: it goes under that one, wrapped, with its
// name recorded. With no such key it is refused when it must be wrapped.
func TestAHeldKeyGoesUnderTheKeyItWasUnderWhenTheProfilesOwnCannotBeUsed(t *testing.T) {
	own := ProfileKeyName("fake-seed-key", "ann")
	hw := aKeyThatFails{newPerProfileFake(), own}
	withWrapper(t, hw)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{3}, 32)
	was := theEarlierSpellingOf("fake-seed-key", "data")
	held, err := KeyToHoldUnderTheProfilesKey(dir, "ann", &was, "device-held:data", key, true)
	if err != nil {
		t.Fatal(err)
	}
	if name, wrapped := HeldKeysWrapKey(held); !wrapped || name != was {
		t.Fatalf("held under %q, wrapped %v", name, wrapped)
	}
	if got, wrapped, err := OpenKeyHeldUnderTheWrapper("device-held:data", held); err != nil || !wrapped || !bytes.Equal(got, key) {
		t.Fatalf("it does not open: %v", err)
	}
	if _, err := KeyToHoldUnderTheProfilesKey(dir, "ann", nil, "device-held:data", key, true); !errors.Is(err, ErrWouldBeHeldUnwrapped) {
		t.Fatalf("with no other key: %v", err)
	}
	if _, err := KeyToHoldUnderTheProfilesKey(dir, "ann", &own, "device-held:data", key, true); !errors.Is(err, ErrWouldBeHeldUnwrapped) {
		t.Fatalf("with the same key twice: %v", err)
	}
}
