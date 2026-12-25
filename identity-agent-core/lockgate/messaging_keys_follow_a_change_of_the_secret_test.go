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
	if err := os.WriteFile(filepath.Join(r.dir, keysetfiles.DeviceKeyFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.s.ChangeSecret("", aLongSecret); err != nil {
		t.Fatal(err)
	}
	r.startedAgain()
	if _, found, err := f.Get("EOwn"); err == nil || found {
		t.Errorf("a key whose file is damaged reads as found %v, %v", found, err)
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

// A held key that never opens again, by damage or because its chip is gone, does
// not keep the owner from changing the identity secret.
func TestAKeyThatNeverOpensDoesNotStopAChangeOfTheSecret(t *testing.T) {
	for _, damaged := range []bool{true, false} {
		r, f := anOpenIdentity(t)
		if err := f.Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(r.dir, keysetfiles.DeviceKeyFile)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var envelope map[string]any
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		if damaged {
			envelope["key"] = "!!"
			raw, _ = json.Marshal(envelope)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			blob, err := base64.StdEncoding.DecodeString(envelope["key"].(string))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(secureenclave.UseSeedWrapper(refusesOneKey{seedwraptest.Wrapper{Works: true}, blob}))
		}
		if err := r.s.ChangeSecret("", aLongSecret); err != nil {
			t.Fatalf("damaged %v: %v", damaged, err)
		}
		r.startedAgain()
		if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
			t.Errorf("damaged %v: the file was written over", damaged)
		}
	}
}
