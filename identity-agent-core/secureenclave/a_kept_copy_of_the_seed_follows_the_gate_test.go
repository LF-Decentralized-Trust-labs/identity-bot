package secureenclave

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// xorGate seals by a byte and says which, so what one key sealed another does
// not open.
func xorGate(key byte) (open, seal func([]byte) ([]byte, error)) {
	flip := func(b []byte) []byte {
		out := bytes.Clone(b)
		for i := range out {
			out[i] ^= key
		}
		return out
	}
	return func(b []byte) ([]byte, error) {
			if len(b) == 0 || b[0] != key {
				return nil, errors.New("not under this key")
			}
			return flip(b[1:]), nil
		}, func(b []byte) ([]byte, error) {
			return append([]byte{key}, flip(b)...), nil
		}
}

// aCopyIsKeptAt registers pattern for this test.
func aCopyIsKeptAt(t *testing.T, pattern string) {
	RegisterACopyOfTheRootSeed(pattern)
	t.Cleanup(func() {
		gateKeyFilesMu.Lock()
		defer gateKeyFilesMu.Unlock()
		delete(gateKeyFiles, pattern)
	})
}

// A change of the gate key seals each kept copy of a root seed again in its own
// place. The seed in use stays what it is, and a copy that does not open stays
// as it is and does not stop the change. Done twice it is the same as once.
func TestAKeptCopyOfTheSeedFollowsTheGate(t *testing.T) {
	t.Cleanup(UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} }))
	t.Cleanup(UseSeedWrapper(fakeWrap{works: true}))
	aCopyIsKeptAt(t, "kept/*.before/seed")

	dir := filepath.Join(t.TempDir(), "a [profile] * of one")
	oldOpen, oldSeal := xorGate(3)
	newOpen, newSeal := xorGate(9)
	_, lostSeal := xorGate(7)
	either := func(b []byte) ([]byte, error) {
		if plain, err := oldOpen(b); err == nil {
			return plain, nil
		}
		return newOpen(b)
	}
	inUse, own := bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 64)
	keeps := func(name string, seed []byte, seal func([]byte) ([]byte, error)) (at string, raw []byte) {
		if err := storeSeedSealedBy(dir, seed, platformSeedWrapper(), false, holderDevice, seal); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(rootSeedPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		at = filepath.Join(dir, "kept", name+".before", "seed")
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return at, raw
	}
	lost, asItWas := keeps("lost", own, lostSeal)
	kept, _ := keeps("own", own, oldSeal)
	if err := storeSeedSealedBy(dir, inUse, platformSeedWrapper(), false, holderDevice, oldSeal); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := ReSealRootSeed(dir, either, newSeal); err != nil {
			t.Fatal(err)
		}
		if err := ReSealGateHeldSecrets(dir, either, newSeal); err != nil {
			t.Fatal(err)
		}
		for at, want := range map[string][]byte{rootSeedPath(dir): inUse, kept: own} {
			into := t.TempDir()
			raw, err := os.ReadFile(at)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(rootSeedPath(into)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(rootSeedPath(into), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			env, err := readEnvelope(into)
			if err != nil {
				t.Fatal(err)
			}
			if seed, err := theSeedIn(env, newOpen); err != nil || !bytes.Equal(seed, want) || env.Holder != holderDevice {
				t.Errorf("%s does not hold its seed under the new key: %v", at, err)
			}
		}
		if raw, err := os.ReadFile(lost); err != nil || !bytes.Equal(raw, asItWas) {
			t.Errorf("a copy that does not open was changed: %v", err)
		}
	}
}

// hardwareThatFails is a wrapper that opens nothing while down is set.
type hardwareThatFails struct {
	fakeWrap
	down *bool
}

func (w hardwareThatFails) Unwrap(b []byte) ([]byte, error) {
	if *w.down {
		return nil, errors.New("the hardware does not answer now")
	}
	return w.fakeWrap.Unwrap(b)
}

// Hardware that does not open a kept seed just now refuses the change before it
// begins, so the copy is not left under the key that goes.
func TestAKeptCopyOfTheSeedIsNotLeftBehindByHardwareThatFailsNow(t *testing.T) {
	down := false
	t.Cleanup(UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} }))
	t.Cleanup(UseSeedWrapper(hardwareThatFails{fakeWrap{works: true}, &down}))
	aCopyIsKeptAt(t, "kept/seed")
	dir := t.TempDir()
	open, seal := xorGate(3)
	if err := storeSeedSealedBy(dir, bytes.Repeat([]byte{1}, 64), platformSeedWrapper(), false, holderDevice, seal); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "kept"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(rootSeedPath(dir), filepath.Join(dir, "kept", "seed")); err != nil {
		t.Fatal(err)
	}
	down = true
	if err := GateHeldSecretsCanMove(dir, open, seal); err == nil {
		t.Error("the change may begin, and leaves the copy behind")
	}
	down = false
	if err := GateHeldSecretsCanMove(dir, open, seal); err != nil {
		t.Errorf("the change may not begin once the hardware answers: %v", err)
	}
}

// A root seed is stored before or after a change of the gate key, never during
// one: that change would not move it.
func TestARootSeedIsNotStoredDuringAChangeOfTheGateKey(t *testing.T) {
	t.Cleanup(UseCapabilityDetector(func() Capability { return Capability{Status: Usable, Kind: KindTPM2} }))
	t.Cleanup(UseSeedWrapper(fakeWrap{works: true}))
	t.Cleanup(UseFoundingVerdict(func() FoundingVerdict { return FoundingVerdict{Permitted: true, Platform: "test"} }))
	own, other := bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 64)
	for name, act := range map[string]func(dir string) error{
		"a person's":      func(dir string) error { _, err := StoreIdentityRootSeed(dir, own); return err },
		"a machine's own": func(dir string) error { _, err := MakeThisMachinesOwnSeed(dir); return err },
		"a restored one": func(dir string) error {
			_, err := ReplaceThisMachinesSeedWithARestoredOne(dir, other, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if name == "a restored one" {
				if _, err := MakeThisMachinesOwnSeed(dir); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.ReadFile(rootSeedPath(dir))
			changed := KeepTheGateKey(dir)
			stored := make(chan error, 1)
			go func() { stored <- act(dir) }()
			select {
			case err := <-stored:
				t.Errorf("it was stored during the change (%v)", err)
				stored <- err
			case <-time.After(100 * time.Millisecond):
			}
			if now, _ := os.ReadFile(rootSeedPath(dir)); !bytes.Equal(now, before) {
				t.Error("the seed's file was written during the change")
			}
			changed()
			if err := <-stored; err != nil {
				t.Error(err)
			}
		})
	}
}
