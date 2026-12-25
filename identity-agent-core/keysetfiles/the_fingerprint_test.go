package keysetfiles

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/messagingkeys"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

func (f Files) fileAsKept(t *testing.T, name string) (s sealedKeyset) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.folder(), fileOf(name)))
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f Files) write(t *testing.T, name string, s sealedKeyset) {
	t.Helper()
	raw, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(f.folder(), fileOf(name)), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A keyset's file says which public keys it is the private half of, to whoever
// knows those already, and nothing that is made from a private key.
func TestAKeysetsFileCarriesTheFingerprintOfItsPublicHalf(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for name, what := range map[string]string{"EOwn": "own", PreviousName("EOwn"): "previous", "EAgain": "own"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(what)}); err != nil {
			t.Fatal(err)
		}
	}
	_, k, err := messagingkeys.Unmarshal(keys("own"))
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := (&messagingkeys.Keys{EdPub: k.EdPub, DsaPub: k.DsaPub, XPub: k.XPub, KemPub: k.KemPub}).Anchor()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(anchor)
	want := iacrypto.Blake3QB64Must(append([]byte("identity-agent messaging keyset public half 1|"), body...))
	if got := f.fileAsKept(t, "EOwn").Public; got != want {
		t.Errorf("the file says %q; from the public keys alone it is %q", got, want)
	}
	// Files are compared with files written by other versions: it never changes.
	if fixed := "EKuNDhdoDnMuuRDyCh-Zp7-g8YDKYdZCf_WXeeHMlktd"; want != fixed {
		t.Errorf("the fingerprint of the test keyset is %s, and was %s", want, fixed)
	}
	if f.fileAsKept(t, "EAgain").Public != want {
		t.Error("the same keyset under another name has another fingerprint")
	}
	if f.fileAsKept(t, PreviousName("EOwn")).Public == want {
		t.Error("another keyset has the same fingerprint")
	}
}

// The seal is bound to the fingerprint: exchanged, taken away, or passed off as
// a file from before there was one, the file does not open.
func TestAFileWhoseFingerprintWasChangedDoesNotOpen(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "EOther"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name)}); err != nil {
			t.Fatal(err)
		}
	}
	good, other := f.fileAsKept(t, "EOwn"), f.fileAsKept(t, "EOther")
	for what, change := range map[string]func(*sealedKeyset){
		"exchanged":                func(s *sealedKeyset) { s.Public = other.Public },
		"taken away":               func(s *sealedKeyset) { s.Public = "" },
		"said to be version 1":     func(s *sealedKeyset) { s.V = 1 },
		"version 1 and taken away": func(s *sealedKeyset) { s.V, s.Public = 1, "" },
		"the other's seal":         func(s *sealedKeyset) { s.Sealed = other.Sealed },
	} {
		s := good
		change(&s)
		f.write(t, "EOwn", s)
		if _, found, err := f.Get("EOwn"); found || err == nil {
			t.Errorf("%s: it opens", what)
		}
	}
	f.write(t, "EOwn", good)
	holds(t, f, "EOwn", "EOwn")
}

// A file of version 1, which has no fingerprint, opens, and is sealed again with
// one when the profile opens. Whatever stands in that version's place for a
// fingerprint is not believed.
func TestAFileWithoutAFingerprintIsSealedAgainWithOne(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "ENew"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name)}); err != nil {
			t.Fatal(err)
		}
	}
	want := f.fileAsKept(t, "EOwn").Public
	key, _, _, err := f.openDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	aead, err := sealer(key)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(Keyset{Name: "EOwn", Keys: keys("EOwn")})
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	before := sealedKeyset{V: 1, Public: f.fileAsKept(t, "ENew").Public, Sealed: base64.StdEncoding.EncodeToString(
		aead.Seal(nonce, nonce, plain, []byte("identity-agent messaging keyset 1|"+fileOf("EOwn"))))}
	f.write(t, "EOwn", before)
	holds(t, f, "EOwn", "EOwn")
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if s := f.fileAsKept(t, "EOwn"); s.V != 2 || s.Public != want {
		t.Errorf("after a start it is version %d with %q, want 2 with %q", s.V, s.Public, want)
	}
	holds(t, f, "EOwn", "EOwn")
	raw, _ := os.ReadFile(filepath.Join(f.folder(), fileOf("EOwn")))
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(f.folder(), fileOf("EOwn"))); string(again) != string(raw) {
		t.Error("it is written again at every start")
	}
}

// Where an older archive put another keyset under the same name, a backup says
// for as long as a replaced one is needed that it lacks the one set aside. Where
// it is the same keyset, nothing is lacking.
func TestABackupTellsAKeysetSetAsideFromTheOneInItsPlace(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EReplaced", "ESame", "EDamaged"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.folder(), fileOf("EDamaged")), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevice{}))
	writeTogether(t, f, map[string]json.RawMessage{
		"EReplaced": keys("from an older archive"), "ESame": keys("ESame"), "EDamaged": keys("EDamaged")})
	holds(t, f, "EReplaced", "from an older archive")
	t.Cleanup(func() { now = time.Now })
	for _, days := range []int{0, 29, 31} {
		at := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		now = func() time.Time { return at }
		_, notCarried, err := f.Together()
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(notCarried, " ")
		if strings.Contains(all, fileOf("ESame")) {
			t.Errorf("day %d: it names a keyset it carries", days)
		}
		for _, name := range []string{"EReplaced", "EDamaged"} {
			if named := strings.Contains(all, fileOf(name)); named != (days < 30) {
				t.Errorf("day %d: %s named %v", days, name, named)
			}
		}
	}
}

// Another process that makes the key and seals keysets under it, between this
// one's two looks, is not taken for a key that was lost.
func TestAKeyMadeByAnotherProcessMeanwhileIsUsed(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := written(t, map[string]json.RawMessage{"EOwn": keys("own")})
	t.Cleanup(func() { beforeListing = nil })
	beforeListing = func() {
		beforeListing = nil
		key, _, err := f.makeDeviceKey()
		if err == nil {
			err = f.seal(key, Keyset{Name: "EOwn", Keys: keys("own")})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	holds(t, f, "EOwn", "own")
	if aside := setAside(t, f); len(aside) != 0 {
		t.Errorf("a good folder was set aside: %v", aside)
	}
}

// named is what a backup says it lacks.
func named(t *testing.T, f Files) string {
	t.Helper()
	_, notCarried, err := f.Together()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(notCarried, " ")
}

func laterBy(t *testing.T, d time.Duration) {
	at := time.Now().Add(d)
	now = func() time.Time { return at }
	t.Cleanup(func() { now = time.Now })
}

// withOneSetAside held EOwn and ENew under other hardware, and EOwn was restored.
func withOneSetAside(t *testing.T) Files {
	t.Helper()
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "ENew"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name)}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevice{}))
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("EOwn")})
	holds(t, f, "EOwn", "EOwn")
	if len(setAside(t, f)) != 1 {
		t.Fatal("setup: nothing was set aside")
	}
	return f
}

// What stands for a fingerprint in a file of version 1 is bound to nothing, and
// is not believed where the file does not open.
func TestAFingerprintInAFileOfVersion1IsNotBelieved(t *testing.T) {
	f := withOneSetAside(t)
	aside := Files{DataDir: f.DataDir, aside: setAside(t, f)[0]}
	s := aside.fileAsKept(t, "ENew")
	s.V, s.Public = 1, f.fileAsKept(t, "EOwn").Public
	aside.write(t, "ENew", s)
	if !strings.Contains(named(t, f), fileOf("ENew")) {
		t.Error("the backup does not name a keyset it lacks")
	}
}

// A folder set aside that cannot be read may hold any keyset: a backup names it,
// and no identifier is said to have none.
func TestAFolderSetAsideThatCannotBeReadIsNamed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a folder cannot be made unreadable here")
	}
	f := withOneSetAside(t)
	dir := setAside(t, f)[0]
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if !strings.Contains(named(t, f), filepath.Base(dir)) {
		t.Error("the backup does not name it")
	}
	if _, found, err := f.Get("ENew"); found || err == nil {
		t.Errorf("found %v, %v: new keys would be made", found, err)
	}
}

// A replaced keyset that is damaged is named no longer than one is needed.
func TestADamagedReplacedKeysetIsNamedForItsTimeOnly(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", PreviousName("EOwn")} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name), Since: time.Now().UTC().Truncate(time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.folder(), fileOf(PreviousName("EOwn"))), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if named(t, f) == "" {
		t.Error("it is not named while it is needed")
	}
	laterBy(t, 31*24*time.Hour)
	if n := named(t, f); n != "" {
		t.Errorf("after 31 days it is still named: %s", n)
	}
}

// A keyset set aside opens again after the one in its place was itself replaced.
// There is one place for a replaced keyset, so it stays in the folder, named,
// until its 30 days end.
func TestAKeysetSetAsideStaysWhileThereIsNoPlaceForIt(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("aside")}); err != nil {
		t.Fatal(err)
	}
	if err := f.setAsideWhatDoesNotOpen(); err != nil {
		t.Fatal(err)
	}
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("restored")})
	holds(t, f, "EOwn", "restored")
	laterBy(t, time.Hour)
	for _, k := range []Keyset{{Name: PreviousName("EOwn"), Keys: keys("restored"), Since: now().UTC().Truncate(time.Second)},
		{Name: "EOwn", Keys: keys("newest")}} {
		if err := f.Put(k); err != nil {
			t.Fatal(err)
		}
	}
	for _, days := range []int{1, 31} {
		laterBy(t, time.Duration(days)*24*time.Hour)
		if err := f.Tidy(aReplacedKeysetIsKept); err != nil {
			t.Fatal(err)
		}
		needed := days < 30
		if left := len(setAside(t, f)) == 1; left != needed || (named(t, f) != "") != needed {
			t.Errorf("day %d: kept %v, named %q", days, left, named(t, f))
		}
	}
	holds(t, f, "EOwn", "newest")
}
