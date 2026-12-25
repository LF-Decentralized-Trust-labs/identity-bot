// Package seedwraptest lets a test stand a machine that CAN protect a root seed
// (key hardware proven usable, and a seed wrapper that works) on any host, and
// the opposite. It is for tests only: its wrapper does not protect anything.
package seedwraptest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"identity-agent-core/secureenclave"
)

// Wrapper is a SeedWrapper that XORs the bytes. It is not security; it makes a
// wrapped envelope visibly different from a plain one, even for a seed of one
// repeated byte (a reversal would leave that unchanged, and the core refuses a
// wrapper whose output contains the seed).
type Wrapper struct{ Works bool }

func (w Wrapper) Available() bool { return w.Works }
func (Wrapper) Scheme() string    { return "test-wrap" }
func (Wrapper) Wrap(p []byte) ([]byte, error) {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0xA5
	}
	return out, nil
}
func (w Wrapper) Unwrap(b []byte) ([]byte, error) { return w.Wrap(b) }

// ThatRefuses is Wrapper on hardware that works and does not open what Refuses names.
type ThatRefuses struct {
	Wrapper
	Refuses func(wrapped []byte) bool
}

func (w ThatRefuses) Unwrap(b []byte) ([]byte, error) {
	if w.Refuses(b) {
		return nil, errors.New("this hardware did not wrap it")
	}
	return w.Wrapper.Unwrap(b)
}

// ThisMachineCanProtectASeed installs usable key hardware and a working wrapper.
func ThisMachineCanProtectASeed(t testing.TB) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2}
	})
	r2 := secureenclave.UseSeedWrapper(Wrapper{Works: true})
	r3 := thisPlatformMayFound()
	t.Cleanup(func() { r3(); r2(); r1() })
}

// thisPlatformMayFound stands a platform that can prove its software (a phone or
// a sealed machine), so a test about something else gets past the founding rule.
func thisPlatformMayFound() func() {
	return secureenclave.UseFoundingVerdict(func() secureenclave.FoundingVerdict {
		return secureenclave.FoundingVerdict{Permitted: true, Platform: "test"}
	})
}

// ThisMachineIsAProductionMac stands a production Apple-silicon Mac: the Secure
// Enclave is usable and the seed wrapper works, and it still cannot prove its
// software, so it may not hold a person's root seed.
func ThisMachineIsAProductionMac(t testing.TB) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAppleEnclave}
	})
	r2 := secureenclave.UseSeedWrapper(Wrapper{Works: true})
	r3 := secureenclave.UseFoundingVerdict(func() secureenclave.FoundingVerdict {
		return secureenclave.FoundingVerdict{Permitted: false, Platform: "macos",
			Why: secureenclave.CannotProveItsSoftware, Instead: secureenclave.ActForOneInstead}
	})
	t.Cleanup(func() { r3(); r2(); r1() })
}

// ThisMachineIsAnIPhone stands an iPhone: usable Secure Enclave, a working
// wrapper, and a platform that attests its application.
func ThisMachineIsAnIPhone(t testing.TB) {
	t.Helper()
	ThisMachineCanProtectASeed(t)
}

// ThisMachineCannot installs a machine whose key protection is cap and whose
// wrapper works if wrapperWorks.
func ThisMachineCannot(t testing.TB, cap secureenclave.Capability, wrapperWorks bool) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability { return cap })
	r2 := secureenclave.UseSeedWrapper(Wrapper{Works: wrapperWorks})
	t.Cleanup(func() { r2(); r1() })
}

// ThisMachineIsASealedHost stands the black box: a confidential guest (SEV-SNP)
// whose protection is the sealed volume, with no per-key hardware wrapper.
func ThisMachineIsASealedHost(t testing.TB) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindSEVSNP, Reason: "attested_execution"}
	})
	r2 := secureenclave.UseSeedWrapper(secureenclave.SealedVolumeSeedWrapperOn(func() error { return nil }))
	r4 := thisPlatformMayFound()
	t.Cleanup(func() { r4(); r2(); r1() })
}

// ThisMachineIsAPhoneWithNoWrapper stands an Android phone: its Keystore is
// usable and reported, and its app has registered no seed wrapper. A production
// build refuses to hold a root identity on it.
func ThisMachineIsAPhoneWithNoWrapper(t testing.TB) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAndroidTEE}
	})
	r2 := secureenclave.UseSeedWrapper(nil)
	r3 := secureenclave.UseThisIsAPhone()
	r4 := thisPlatformMayFound()
	t.Cleanup(func() { r4(); r3(); r2(); r1() })
}

// PerProfileWrapper is a wrapper that holds a key per name, as each platform's
// does (ADR-074): what ForKey(name) wrote opens only under ForKey(name). It is
// not security either; it makes "wrapped under another profile's key" a failure a
// test can see.
type PerProfileWrapper struct{ name string }

// ThisMachineHoldsAKeyPerProfile installs a machine that can protect a seed and
// holds a hardware key per profile.
func ThisMachineHoldsAKeyPerProfile(t testing.TB) {
	t.Helper()
	r1 := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2}
	})
	r2 := secureenclave.UseSeedWrapper(PerProfileWrapper{})
	r3 := thisPlatformMayFound()
	// Key names in tests are made from the id alone on every system.
	r4 := secureenclave.UseKeysThatBelongToTheInstallation()
	t.Cleanup(func() { r4(); r3(); r2(); r1() })
}

func (PerProfileWrapper) Available() bool { return true }
func (PerProfileWrapper) Scheme() string  { return "test-wrap-per-profile" }
func (w PerProfileWrapper) tag() []byte {
	sum := sha256.Sum256([]byte("test key|" + w.name))
	return sum[:4]
}
func (w PerProfileWrapper) Wrap(p []byte) ([]byte, error) {
	out := Wrapper{}.xor(p)
	return append(out, w.tag()...), nil
}
func (w PerProfileWrapper) Unwrap(b []byte) ([]byte, error) {
	if len(b) < 4 || !bytes.Equal(b[len(b)-4:], w.tag()) {
		return nil, errors.New("this was wrapped under another key")
	}
	return Wrapper{}.xor(b[:len(b)-4]), nil
}

// KeyNameFor and ForKey make it a per-profile wrapper.
func (PerProfileWrapper) KeyNameFor(profile string) string {
	return secureenclave.ProfileKeyName("test-seed-key", profile)
}
func (PerProfileWrapper) ForKey(name string) secureenclave.SeedWrapper {
	return PerProfileWrapper{name: name}
}

func (Wrapper) xor(p []byte) []byte {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0xA5
	}
	return out
}

// machineSeedMu orders the tests that stand a machine with a seed they know.
var machineSeedMu sync.Mutex

// ThisMachinesOwnSeedIs has the machine at dataDir hold seed as the seed it
// made for itself: made at its first start where it holds none (act 2), or
// taking the place of the one it made, as a restore replaces it (act 3).
func ThisMachinesOwnSeedIs(dataDir string, seed []byte) error {
	machineSeedMu.Lock()
	defer machineSeedMu.Unlock()
	if secureenclave.ARootSeedIsStored(dataDir) {
		_, err := secureenclave.ReplaceThisMachinesSeedWithARestoredOne(dataDir, seed, nil)
		return err
	}
	restore := secureenclave.UseTheSeedAMachineMakes(seed)
	defer restore()
	_, err := secureenclave.MakeThisMachinesOwnSeed(dataDir)
	return err
}

// AStartedMachinesSeed is the root seed of the machine at dataDir, made as a
// machine that waits to be owned makes it at its first start where it holds
// none.
func AStartedMachinesSeed(dataDir string) ([]byte, error) {
	if _, err := secureenclave.MakeThisMachinesOwnSeed(dataDir); err != nil {
		return nil, err
	}
	return secureenclave.LoadRootSeed(dataDir)
}
