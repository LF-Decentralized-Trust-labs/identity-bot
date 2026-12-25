package keysetfiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/messagingkeys"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// keys is a keyset, the same one for the same word. The word is in it, readable.
func keys(what string) json.RawMessage {
	raw, _ := madeKeys.LoadOrStore(what, sync.OnceValue(func() json.RawMessage {
		seed := sha256.Sum256([]byte(what))
		k, err := messagingkeys.Derive(seed[:])
		if err != nil {
			panic(err)
		}
		out, err := k.Marshal("private-" + what)
		if err != nil {
			panic(err)
		}
		return out
	}))
	return bytes.Clone(raw.(func() json.RawMessage)())
}

var madeKeys sync.Map

// written puts a file from before in a new data directory.
func written(t *testing.T, sets map[string]json.RawMessage) Files {
	t.Helper()
	f := Files{DataDir: t.TempDir()}
	writeTogether(t, f, sets)
	return f
}

func writeTogether(t *testing.T, f Files, sets map[string]json.RawMessage) {
	t.Helper()
	raw, err := json.MarshalIndent(sets, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.together(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func holds(t *testing.T, f Files, name, what string) {
	t.Helper()
	k, found, err := f.Get(name)
	if err != nil || !found || !bytes.Equal(compact(k.Keys), compact(keys(what))) {
		t.Fatalf("%s: found %v, %s, %v; want %s", name, found, k.Keys, err, what)
	}
}

func isSealed(t *testing.T, f Files) {
	t.Helper()
	raw, err := os.ReadFile(f.together())
	if err != nil || !IsTheNote(raw) {
		t.Fatalf("the file from before is still there: %q %v", raw, err)
	}
	files, _ := filepath.Glob(filepath.Join(f.DataDir, "*"))
	inside, _ := filepath.Glob(filepath.Join(f.folder(), "*"))
	for _, p := range append(files, inside...) {
		if raw, err := os.ReadFile(p); err == nil && bytes.Contains(raw, []byte("private-")) {
			t.Fatalf("%s holds a private key", p)
		}
	}
}

// Every keyset of the file from before is sealed, with when it was replaced,
// and the file holds none any more.
func TestTheFileFromBeforeIsTakenOver(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	since, _ := json.Marshal(when.Format(time.RFC3339))
	sets := map[string]json.RawMessage{"EOwn": keys("own"), "pending-messaging:X": keys("pending"),
		PreviousName("EOwn"): keys("previous"), PreviousSinceName("EOwn"): since}
	f := written(t, sets)
	holds(t, f, "EOwn", "own")
	holds(t, f, "pending-messaging:X", "pending")
	holds(t, f, PreviousName("EOwn"), "previous")
	if k, _, _ := f.Get(PreviousName("EOwn")); !k.Since.Equal(when) {
		t.Errorf("replaced at %v, want %v", k.Since, when)
	}
	isSealed(t, f)

	// A backup carries them as the file from before did.
	raw, notCarried, err := f.Together()
	if err != nil || len(notCarried) != 0 {
		t.Fatal(notCarried, err)
	}
	if want, _ := json.MarshalIndent(sets, "", "  "); !bytes.Equal(raw, want) {
		t.Fatalf("a backup carries\n%s\nwant\n%s", raw, want)
	}
}

// Stopped at any write, the keys are all still there, and the next try ends it.
func TestATakingOverThatStopsAnywhereLosesNothing(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	sets := map[string]json.RawMessage{"EA": keys("a"), "EB": keys("b"), "EC": keys("c")}
	for sealedBefore := 0; sealedBefore <= 3; sealedBefore++ {
		f := written(t, sets)
		// What a stop leaves: the device key, some keysets sealed, a half
		// written temporary, and the file from before.
		if _, err := f.deviceKey(true); err != nil {
			t.Fatal(err)
		}
		key, _ := f.deviceKey(false)
		for _, name := range []string{"EA", "EB", "EC"}[:sealedBefore] {
			if err := f.seal(key, Keyset{Name: name, Keys: sets[name]}); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(f.folder(), fileOf("EC")+".tmp-1"), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
		holds(t, f, "EA", "a")
		holds(t, f, "EB", "b")
		holds(t, f, "EC", "c")
		isSealed(t, f)
	}
}

// Where the keysets cannot be sealed now, they are used as they were and the
// file is not touched.
func TestKeysThatCannotBeSealedNowStillWork(t *testing.T) {
	f := written(t, map[string]json.RawMessage{"EOwn": keys("own")})
	if err := os.WriteFile(f.folder(), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(f.together())
	holds(t, f, "EOwn", "own")
	if raw, _, err := f.Together(); err != nil || !bytes.Equal(raw, before) {
		t.Errorf("a backup carries %s, %v", raw, err)
	}
	if err := f.Put(Keyset{Name: "ENew", Keys: keys("new")}); !errors.Is(err, coretypes.ErrKeysUnavailable) {
		t.Errorf("a keyset was filed beside a file that is still the record: %v", err)
	}
	if after, _ := os.ReadFile(f.together()); !bytes.Equal(before, after) {
		t.Fatal("the file was written over")
	}
	if err := os.Remove(f.folder()); err != nil {
		t.Fatal(err)
	}
	holds(t, f, "EOwn", "own")
	if raw, _ := os.ReadFile(f.together()); !IsTheNote(raw) {
		t.Fatal("not sealed once it could be")
	}
}

// A copy restored on the device it came from is in force, and what it takes the
// place of still opens what was sent to it.
func TestARestoredKeysetKeepsTheOneItTakesThePlaceOf(t *testing.T) {
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "EAfterTheCopy"} {
		if err := f.Put(Keyset{Name: name, Keys: keys("newer")}); err != nil {
			t.Fatal(err)
		}
	}
	since, _ := json.Marshal(time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339))
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("copy"),
		PreviousName("EOwn"): keys("oldest"), PreviousSinceName("EOwn"): since})
	for range 2 {
		holds(t, f, "EOwn", "copy")
		holds(t, f, PreviousName("EOwn"), "newer")
		holds(t, f, "EAfterTheCopy", "newer")
	}
}

// Something that is no keyset does not take a keyset's place.
func TestWhatIsNoKeysetReplacesNone(t *testing.T) {
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": json.RawMessage(`"damaged"`)})
	before, _ := os.ReadFile(f.together())
	_, _, _ = f.Get("EOwn")
	if after, _ := os.ReadFile(f.together()); !bytes.Equal(before, after) {
		t.Fatal("it was taken over")
	}
	if err := os.Remove(f.together()); err != nil {
		t.Fatal(err)
	}
	holds(t, f, "EOwn", "own")
}

// A data directory copied to another device opens nothing there and makes no
// key; a backup restored over it does.
func TestAnotherDeviceOpensOnlyWhatABackupBrings(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	archive, _, err := f.Together()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevice{}))
	if _, found, err := f.Get("EOwn"); found || !errors.Is(err, coretypes.ErrKeysUnavailable) {
		t.Fatalf("found %v, %v; want the keys unavailable", found, err)
	}
	if err := f.Put(Keyset{Name: "ENew", Keys: keys("new")}); !errors.Is(err, coretypes.ErrKeysUnavailable) {
		t.Fatalf("%v, want the keys unavailable", err)
	}
	if err := os.WriteFile(f.together(), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	holds(t, f, "EOwn", "own")
	isSealed(t, f)
	if aside, _ := filepath.Glob(filepath.Join(f.DataDir, SetAsidePrefix+"*")); len(aside) != 1 {
		t.Errorf("what did not open was not set aside: %v", aside)
	}
}

type anotherDevice struct{ seedwraptest.Wrapper }

func (anotherDevice) Available() bool { return true }
func (anotherDevice) Scheme() string  { return "test-wrap-per-profile" }
func (anotherDevice) Wrap(p []byte) ([]byte, error) {
	out, _ := seedwraptest.Wrapper{}.Wrap(p)
	return append([]byte("another"), out...), nil
}
func (anotherDevice) Unwrap(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte("another")) {
		return nil, errors.New("this was wrapped on another device")
	}
	return seedwraptest.Wrapper{}.Unwrap(b[len("another"):])
}

// The key the keysets are sealed under is never made again beside them.
func TestNoKeyIsMadeBesideKeysetsItDidNotSeal(t *testing.T) {
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.keyPath()); err != nil {
		t.Fatal(err)
	}
	if err := f.Put(Keyset{Name: "ENew", Keys: keys("new")}); !errors.Is(err, coretypes.ErrKeysUnavailable) {
		t.Fatalf("%v, want the keys unavailable", err)
	}
	if _, err := os.Stat(f.keyPath()); !os.IsNotExist(err) {
		t.Fatal("another key was made")
	}
}

// A sealed keyset that is damaged, or put in another's place, does not open and
// is not replaced; the others open.
func TestADamagedOrMovedKeysetDoesNotOpen(t *testing.T) {
	f := Files{DataDir: t.TempDir()}
	for _, n := range []string{"EA", "EB"} {
		if err := f.Put(Keyset{Name: n, Keys: keys(n)}); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(f.folder(), fileOf("EB")))
	if err := os.WriteFile(filepath.Join(f.folder(), fileOf("EA")), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Get("EA"); !errors.Is(err, coretypes.ErrKeysUnavailable) || strings.Contains(err.Error(), f.DataDir) {
		t.Fatalf("%v, want the keys unavailable and no path", err)
	}
	holds(t, f, "EB", "EB")
	raw, notCarried, err := f.Together()
	if err != nil || len(notCarried) != 1 || !bytes.Contains(raw, []byte("private-EB")) {
		t.Fatalf("a backup with one damaged keyset: %v %v", notCarried, err)
	}
}

// A device key held before the hardware could be used is put under it at the
// next opening, and opens the same keysets.
func TestADeviceKeyIsPutUnderTheHardwareOnceItWorks(t *testing.T) {
	seedwraptest.ThisMachineCannot(t, secureenclave.Capability{}, false)
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	held, _ := os.ReadFile(f.keyPath())
	if secureenclave.HeldKeyIsWrapped(held) {
		t.Fatal("setup: it is wrapped already")
	}
	seedwraptest.ThisMachineCanProtectASeed(t)
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if held, _ = os.ReadFile(f.keyPath()); !secureenclave.HeldKeyIsWrapped(held) {
		t.Fatal("it is still not under the hardware")
	}
	holds(t, f, "EOwn", "own")
}

// An earlier version reads the note as a damaged key file, which it does not
// replace.
func TestAnEarlierVersionReadsTheNoteAsDamaged(t *testing.T) {
	var sets map[string]json.RawMessage
	if err := json.Unmarshal([]byte(theNote), &sets); err == nil {
		t.Fatalf("it reads as %v", sets)
	}
	var note string
	if err := json.Unmarshal([]byte(theNote), &note); err != nil {
		t.Fatal(err)
	}
}

// The hardware is asked once while a profile is open, not for each message.
func TestTheHardwareIsAskedOnceWhileOpen(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	asked := 0
	t.Cleanup(secureenclave.UseSeedWrapper(countsUnwraps{seedwraptest.Wrapper{Works: true}, &asked}))
	f := Files{DataDir: t.TempDir(), Opened: &Opened{}}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	asked = 0
	for range 5 {
		holds(t, f, "EOwn", "own")
	}
	if asked != 0 {
		t.Errorf("asked %d times", asked)
	}
	f.Opened.Forget()
	holds(t, f, "EOwn", "own")
	holds(t, f, "EOwn", "own")
	if asked != 1 {
		t.Errorf("after it was forgotten, asked %d times, want once", asked)
	}
}

type countsUnwraps struct {
	seedwraptest.Wrapper
	n *int
}

func (c countsUnwraps) Unwrap(b []byte) ([]byte, error) { *c.n++; return c.Wrapper.Unwrap(b) }

type busyFor struct {
	seedwraptest.Wrapper
	unwraps *int
}

func (w busyFor) Unwrap(b []byte) ([]byte, error) {
	if *w.unwraps > 0 {
		*w.unwraps--
		return nil, errors.New("the hardware is busy")
	}
	return w.Wrapper.Unwrap(b)
}

func setAside(t *testing.T, f Files) []string {
	t.Helper()
	aside, err := filepath.Glob(filepath.Join(f.DataDir, SetAsidePrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return aside
}

// Hardware that is busy while a restored file is taken over costs no keyset,
// however long it is busy.
func TestBusyHardwareDuringARestoreLosesNoKeyset(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	for busy := range 8 {
		n := 0
		t.Cleanup(secureenclave.UseSeedWrapper(busyFor{seedwraptest.Wrapper{Works: true}, &n}))
		f := Files{DataDir: t.TempDir()}
		if err := f.Put(Keyset{Name: "EAfterTheCopy", Keys: keys("after")}); err != nil {
			t.Fatal(err)
		}
		writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("own")})
		n = busy
		_, _, _ = f.Get("EOwn")
		// Whatever happened, no caller is told there is no such keyset.
		if _, found, err := f.Get("EAfterTheCopy"); !found && err == nil {
			t.Errorf("busy %d times: it reads as never made", busy)
		}
		n = 0
		if err := f.Tidy(time.Hour); err != nil {
			t.Fatal(err)
		}
		holds(t, f, "EOwn", "own")
		holds(t, f, "EAfterTheCopy", "after")
		isSealed(t, f)
	}
}

// A folder that was set aside and opens after all is taken in: what is held
// stays in force, what differs is kept as the one replaced, and the folder goes.
func TestWhatWasSetAsideComesBackOnceItOpens(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "EOnlyThere"} {
		if err := f.Put(Keyset{Name: name, Keys: keys("aside")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.setAsideWhatDoesNotOpen(); err != nil {
		t.Fatal(err)
	}
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("restored")})
	holds(t, f, "EOwn", "restored")
	if has, err := f.Has("ENever"); has || err != nil {
		t.Fatalf("a name never filed: %v, %v", has, err)
	}
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	holds(t, f, "EOwn", "restored")
	holds(t, f, PreviousName("EOwn"), "aside")
	holds(t, f, "EOnlyThere", "aside")
	if left := setAside(t, f); len(left) != 0 {
		t.Errorf("the folder is still there: %v", left)
	}
}

// What never opens holds up new keys for a week and no longer.
func TestWhatNeverOpensDoesNotStopNewKeysForGood(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOnlyThere", Keys: keys("aside")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevice{}))
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("own")})
	holds(t, f, "EOwn", "own")
	if _, err := f.Has("EOnlyThere"); err == nil {
		t.Fatal("new keys would be made at once")
	}
	t.Cleanup(func() { now = time.Now })
	now = func() time.Time { return time.Now().Add(setAsideIsTried + time.Hour) }
	if has, err := f.Has("EOnlyThere"); has || err != nil {
		t.Fatalf("has %v, %v", has, err)
	}
}

// Where the device key is gone or damaged, on a machine with hardware or
// without, everything else is backed up and a restore puts it right.
func TestADeviceKeyThatIsGoneIsPutRightByARestore(t *testing.T) {
	for _, hardware := range []bool{true, false} {
		for _, damaged := range []bool{true, false} {
			if hardware {
				seedwraptest.ThisMachineCanProtectASeed(t)
			} else {
				seedwraptest.ThisMachineCannot(t, secureenclave.Capability{}, false)
			}
			f := Files{DataDir: t.TempDir()}
			if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
				t.Fatal(err)
			}
			archive, _, err := f.Together()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.keyPath()); err != nil {
				t.Fatal(err)
			}
			if damaged {
				if err := os.WriteFile(f.keyPath(), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if raw, notCarried, err := f.Together(); err != nil || raw != nil || len(notCarried) != 1 {
				t.Errorf("a backup: %s, %v, %v; want the one keyset named as not carried", raw, notCarried, err)
			}
			if err := os.WriteFile(f.together(), archive, 0o600); err != nil {
				t.Fatal(err)
			}
			holds(t, f, "EOwn", "own")
			isSealed(t, f)
			if err := f.Put(Keyset{Name: "ENew", Keys: keys("new")}); err != nil {
				t.Errorf("no new keyset can be kept: %v", err)
			}
		}
	}
}

// A backup is not made without the messaging keys because the hardware was busy.
func TestABackupWaitsForBusyHardware(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	n := 0
	t.Cleanup(secureenclave.UseSeedWrapper(busyFor{seedwraptest.Wrapper{Works: true}, &n}))
	f := Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	for busy := 1; busy < 6; busy++ {
		n = busy
		if raw, _, err := f.Together(); err == nil && !bytes.Contains(raw, []byte("private-own")) {
			t.Errorf("busy %d times: a backup without them", busy)
		}
	}
}

// No error names a path: it may travel to anybody.
func TestNoErrorNamesAPath(t *testing.T) {
	f := Files{DataDir: t.TempDir()}
	if err := os.WriteFile(f.folder(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err == nil || strings.Contains(err.Error(), f.DataDir) {
		t.Errorf("%v", err)
	}
	f = Files{DataDir: t.TempDir()}
	if err := f.Put(Keyset{Name: "EOwn", Keys: keys("own")}); err != nil {
		t.Fatal(err)
	}
	inTheWay := filepath.Join(f.folder(), fileOf("EStuck"), "x")
	if err := os.MkdirAll(inTheWay, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove("EStuck"); err == nil || strings.Contains(err.Error(), f.DataDir) {
		t.Errorf("%v", err)
	}
}

// Every way a backup can lack messaging keys is said: it names them, or it is
// not made.
func TestABackupNamesTheMessagingKeysItLacks(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	n := 0
	t.Cleanup(secureenclave.UseSeedWrapper(busyFor{seedwraptest.Wrapper{Works: true}, &n}))
	with := func() Files {
		f := Files{DataDir: t.TempDir()}
		if err := f.Put(Keyset{Name: "EAfterTheCopy", Keys: keys("after")}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	gone := with()
	if err := os.RemoveAll(gone.folder()); err != nil {
		t.Fatal(err)
	}
	if raw, notCarried, err := gone.Together(); err != nil || raw != nil || len(notCarried) != 1 {
		t.Errorf("their folder is gone: %s, %v, %v", raw, notCarried, err)
	}
	busy := with()
	writeTogether(t, busy, map[string]json.RawMessage{"EOwn": keys("own")})
	n = 1000
	if raw, _, err := busy.Together(); err == nil {
		t.Errorf("the hardware is busy and a restored file waits: %s", raw)
	}
	n = 0
	aside := with()
	if err := aside.setAsideWhatDoesNotOpen(); err != nil {
		t.Fatal(err)
	}
	writeTogether(t, aside, map[string]json.RawMessage{"EOwn": keys("own")})
	holds(t, aside, "EOwn", "own")
	n = 1 // the folder set aside does not open yet
	raw, notCarried, err := aside.Together()
	if err != nil || !bytes.Contains(raw, []byte("private-own")) || len(notCarried) != 1 {
		t.Errorf("one is set aside: %s, %v, %v", raw, notCarried, err)
	}
	if raw, notCarried, err = aside.Together(); err != nil || len(notCarried) != 0 || !bytes.Contains(raw, []byte("private-after")) {
		t.Errorf("it opens again: %s, %v, %v", raw, notCarried, err)
	}
}

// One damaged keyset does not keep the others in a folder set aside from coming
// back, and whoever needs one does not wait for the next day.
func TestAKeysetSetAsideComesBackWhenItIsNeeded(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	f := Files{DataDir: t.TempDir()}
	for _, name := range []string{"EOwn", "E1", "E2", "E3"} {
		if err := f.Put(Keyset{Name: name, Keys: keys(name)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.setAsideWhatDoesNotOpen(); err != nil {
		t.Fatal(err)
	}
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("EOwn")})
	n := 0
	t.Cleanup(secureenclave.UseSeedWrapper(busyFor{seedwraptest.Wrapper{Works: true}, &n}))
	holds(t, f, "EOwn", "EOwn")
	if err := os.WriteFile(filepath.Join(f.folder(), fileOf("EOwn")), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"E1", "E2", "E3", "EOwn"} {
		holds(t, f, name, name)
	}
	if left := setAside(t, f); len(left) != 0 {
		t.Errorf("the folder is still there: %v", left)
	}
}

// A backup goes on naming what is only in a folder set aside, however old that
// is, but not a replaced keyset whose time has passed.
func TestABackupGoesOnNamingWhatIsOnlySetAside(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	f := Files{DataDir: t.TempDir()}
	for _, k := range []Keyset{{Name: "EOwn", Keys: keys("own")}, {Name: "EOnlyThere", Keys: keys("aside")},
		{Name: PreviousName("EOwn"), Keys: keys("previous"), Since: time.Now()}} {
		if err := f.Put(k); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(secureenclave.UseSeedWrapper(anotherDevice{}))
	writeTogether(t, f, map[string]json.RawMessage{"EOwn": keys("own")})
	t.Cleanup(func() { now = time.Now })
	for _, at := range []struct {
		days, named int
	}{{0, 2}, {8, 2}, {31, 1}, {400, 1}} {
		now = func() time.Time { return time.Now().Add(time.Duration(at.days) * 24 * time.Hour) }
		if at.days == 0 {
			now = time.Now
			holds(t, f, "EOwn", "own")
		}
		if _, notCarried, err := f.Together(); err != nil || len(notCarried) != at.named {
			t.Errorf("day %d: %v, %v; want %d named", at.days, notCarried, err, at.named)
		}
	}
}
