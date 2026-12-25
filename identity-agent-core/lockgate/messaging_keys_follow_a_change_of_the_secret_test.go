package lockgate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

const aLongSecret = "a long enough secret"

func anOpenIdentity(t *testing.T) (*rig, keysetfiles.Files) {
	r := newRig(t, ModePhone)
	if err := r.s.Found(); err != nil {
		t.Fatal(err)
	}
	r.storeSeed()
	return r, keysetfiles.Files{DataDir: r.dir}
}

func (r *rig) startedAgain() {
	r.t.Helper()
	drop(r.dir)
	r.s = NewSession(OpenProfile(r.dir, "profile-a"), &Gate{Mode: ModePhone})
	if err := r.s.Reopen(); err != nil || r.s.State() != StateOpen {
		r.t.Fatalf("started again: %s, %v", r.s.State(), err)
	}
	if _, err := secureenclave.LoadRootSeed(r.dir); err != nil {
		r.t.Fatalf("the root seed does not open: %v", err)
	}
}

// Messaging keys that are sealed for the first time, or needed, while the
// identity secret changes open afterwards and after a start.
func TestMessagingKeysSealedWhileTheSecretChangesOpenAfterwards(t *testing.T) {
	for _, sealedAlready := range []bool{false, true} {
		r, f := anOpenIdentity(t)
		if sealedAlready {
			if err := f.Put(keysetfiles.Keyset{Name: "EEarlier", Keys: []byte(`{"x_priv":"earlier"}`)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.TogetherFile), []byte(`{"EOwn":{"x_priv":"own"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		used := make(chan error, 1)
		afterStep = func(s string) error {
			if s == "seed" {
				go func() { _, _, err := f.Get("EOwn"); used <- err }()
				time.Sleep(100 * time.Millisecond) // long enough to have sealed them, if it may
			}
			return nil
		}
		t.Cleanup(func() { afterStep = nil })
		if err := r.s.ChangeSecret("", aLongSecret); err != nil {
			t.Fatal(err)
		}
		if err := <-used; err != nil {
			t.Error(err)
		}
		afterStep = nil
		names := []string{"EOwn"}
		if sealedAlready {
			names = append(names, "EEarlier")
		}
		for range 2 {
			for _, name := range names {
				if _, found, err := f.Get(name); err != nil || !found {
					t.Errorf("%s: found %v, %v", name, found, err)
				}
			}
			r.startedAgain()
		}
		if err := r.s.ChangeSecret(aLongSecret, "another long secret"); err != nil {
			t.Fatal(err)
		}
		r.startedAgain()
	}
}

// A damaged key file does not keep the identity from opening after its secret
// was changed.
func TestADamagedKeyFileDoesNotStopAChangeOfTheSecret(t *testing.T) {
	r, f := anOpenIdentity(t)
	if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	path, secret := filepath.Join(r.dir, keysetfiles.DeviceKeyFile), ""
	whole, _ := os.ReadFile(path)
	blob := base64.StdEncoding.EncodeToString(wrappedOf(t, r.dir))
	for _, damaged := range [][]byte{nil, bytes.Replace(whole, []byte(blob), []byte("!!"), 1)} {
		if err := os.WriteFile(path, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := r.s.ChangeSecret(secret, secret+aLongSecret); err != nil {
			t.Fatalf("%q: %v", damaged, err)
		}
		secret += aLongSecret
		r.startedAgain()
		if _, found, err := f.Get("EOwn"); err == nil || found {
			t.Errorf("a key whose file is damaged reads as found %v, %v", found, err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(after, damaged) {
			t.Errorf("%q was written over", damaged)
		}
	}
}

type busyHardware struct {
	seedwraptest.Wrapper
	left *int // answers before it stops; negative never stops
}

func (b busyHardware) Unwrap(w []byte) ([]byte, error) {
	if *b.left == 0 {
		return nil, errors.New("the hardware is busy")
	}
	*b.left--
	return b.Wrapper.Unwrap(w)
}

// Wherever in a change of the secret the hardware stops answering, the identity
// and its messaging keys open afterwards. Where it is at what is held under the
// gate, the change is refused before it begins.
func TestHardwareThatStopsDuringAChangeOfTheSecretLosesNothing(t *testing.T) {
	refusedFirst := false
	for answers := 0; ; answers++ {
		r, f := anOpenIdentity(t)
		if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
			t.Fatal(err)
		}
		left := answers
		t.Cleanup(secureenclave.UseSeedWrapper(busyHardware{seedwraptest.Wrapper{Works: true}, &left}))
		err := r.s.ChangeSecret("", aLongSecret)
		left = -1
		_, jerr := os.Stat(r.s.P.path(changeJournalFile))
		if err != nil && strings.Contains(err.Error(), "the identity secret was not changed") {
			refusedFirst = true
			if !os.IsNotExist(jerr) {
				t.Errorf("after %d answers: refused, and begun", answers)
			}
		}
		r.startedAgain()
		if _, found, gerr := f.Get("EOwn"); gerr != nil || !found {
			t.Errorf("after %d answers: found %v, %v", answers, found, gerr)
		}
		if err == nil {
			break
		}
		if answers > 100 {
			t.Fatal("it is never changed")
		}
	}
	if !refusedFirst {
		t.Error("no change was refused before it began")
	}
}

type refusesOneKey struct {
	seedwraptest.Wrapper
	refused []byte // what was wrapped by a chip that is gone
}

func (w refusesOneKey) Unwrap(b []byte) ([]byte, error) {
	if bytes.Equal(b, w.refused) {
		return nil, errors.New("another chip wrapped this")
	}
	return w.Wrapper.Unwrap(b)
}

// wrappedOf is the hardware's part of the device key at dir.
func wrappedOf(t *testing.T, dir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, keysetfiles.DeviceKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct{ Key string }
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	blob, err := base64.StdEncoding.DecodeString(envelope.Key)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// While the hardware does not open the messaging keys' key, a change of the
// identity secret is refused before it begins, however long that goes on: left
// behind, the key would never open again. A restore puts it right.
func TestASecretIsNotChangedWhileTheMessagingKeysDoNotOpen(t *testing.T) {
	r, f := anOpenIdentity(t)
	if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	works := secureenclave.UseSeedWrapper(refusesOneKey{seedwraptest.Wrapper{Works: true}, wrappedOf(t, r.dir)})
	err := r.s.ChangeSecret("", aLongSecret)
	if !errors.Is(err, ErrSecretNotChanged) || !errors.Is(err, secureenclave.ErrAKeyThatMustMoveDoesNotOpen) {
		t.Errorf("%v; want it refused, saying that a key does not open", err)
	}
	if _, jerr := os.Stat(r.s.P.path(changeJournalFile)); !os.IsNotExist(jerr) {
		t.Error("refused, and begun")
	}
	works()
	r.startedAgain()
	if _, found, err := f.Get("EOwn"); err != nil || !found {
		t.Fatalf("once the hardware opens it again: found %v, %v", found, err)
	}

	t.Cleanup(secureenclave.UseSeedWrapper(refusesOneKey{seedwraptest.Wrapper{Works: true}, wrappedOf(t, r.dir)}))
	if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.TogetherFile), []byte(`{"EOwn":{"x_priv":"own"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := r.s.ChangeSecret("", aLongSecret); err != nil {
		t.Errorf("after a restore: %v", err)
	}
	r.startedAgain()
	if _, found, err := f.Get("EOwn"); err != nil || !found {
		t.Errorf("after a restore and a change: found %v, %v", found, err)
	}
}

// A change that has begun is finished though that key stops opening: the
// identity must open again.
func TestAChangeThatHasBegunIsFinishedThoughAKeyDoesNotOpen(t *testing.T) {
	r, f := anOpenIdentity(t)
	if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterStep = nil })
	afterStep = func(step string) error {
		if step == "journalled" {
			return errors.New("stopped")
		}
		return nil
	}
	if err := r.s.ChangeSecret("", aLongSecret); err == nil {
		t.Fatal("setup: it did not stop")
	}
	afterStep = nil
	t.Cleanup(secureenclave.UseSeedWrapper(refusesOneKey{seedwraptest.Wrapper{Works: true}, wrappedOf(t, r.dir)}))
	r.startedAgain()
	if !r.s.P.HasSecret() {
		t.Error("the change was not finished")
	}
}

// Messaging keys that a restore set aside, because the hardware was failing, come
// back though the identity secret was changed in between.
func TestWhatWasSetAsideOpensAfterAChangeOfTheSecret(t *testing.T) {
	r, f := anOpenIdentity(t)
	for _, name := range []string{"EOwn", "ENewer"} {
		if err := f.Put(keysetfiles.Keyset{Name: name, Keys: []byte(`{"x_priv":"` + name + `"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	works := secureenclave.UseSeedWrapper(refusesOneKey{seedwraptest.Wrapper{Works: true}, wrappedOf(t, r.dir)})
	if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.TogetherFile), []byte(`{"EOwn":{"x_priv":"EOwn"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := f.Get("EOwn"); !found {
		t.Fatalf("setup: %v", err)
	}
	if aside, _ := filepath.Glob(filepath.Join(r.dir, keysetfiles.SetAsidePrefix+"*")); len(aside) != 1 {
		t.Fatalf("setup: set aside: %v", aside)
	}
	works() // it opens again, and the daily check has not run yet
	if err := r.s.ChangeSecret("", aLongSecret); err != nil {
		t.Fatal(err)
	}
	r.startedAgain()
	if err := f.Tidy(30 * 24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, found, err := f.Get("ENewer"); !found {
		t.Errorf("the keyset that was only in the folder set aside never comes back: %v", err)
	}
}

// A damaged key file that a restore set aside is no way in, and must not lower
// what the lock says it is for good.
func TestADamagedKeySetAsideDoesNotLowerTheLock(t *testing.T) {
	r, f := anOpenIdentity(t)
	if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	if err := r.s.ChangeSecret("", aLongSecret); err != nil {
		t.Fatal(err)
	}
	if c := r.s.P.Class(); c != ClassSecretBound {
		t.Fatalf("setup: %s", c)
	}
	if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.DeviceKeyFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.TogetherFile), []byte(`{"EOwn":{"x_priv":"own"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Tidy(time.Hour); err != nil {
		t.Fatal(err)
	}
	if aside, _ := filepath.Glob(filepath.Join(r.dir, keysetfiles.SetAsidePrefix+"*")); len(aside) != 1 {
		t.Fatalf("setup: %v", aside)
	}
	if _, found, err := f.Get("EOwn"); err != nil || !found {
		t.Fatal(err)
	}
	if c := r.s.P.Class(); c != ClassSecretBound {
		t.Errorf("after a restore put everything right the lock is reported as %s", c)
	}
}
