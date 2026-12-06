package server

import (
	"os"
	"testing"

	"identity-agent-core/nopublicnet"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"
)

// The tests here install root seeds, which a machine only
// accepts if it can protect one. The suite runs on machines of every kind, so it
// stands one that can; tests of the refusal stand one that cannot.
func TestMain(m *testing.M) {
	restoreCap := secureenclave.UseCapabilityDetector(func() secureenclave.Capability {
		return secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2}
	})
	restoreWrap := secureenclave.UseSeedWrapper(seedwraptest.Wrapper{Works: true})
	restoreFounding := secureenclave.UseFoundingVerdict(func() secureenclave.FoundingVerdict {
		return secureenclave.FoundingVerdict{Permitted: true, Platform: "test"}
	})
	// Starting a core must not install the registry's public witnesses, and no
	// test may reach an address that is not on this machine: a test that needs a
	// witness stands its own on a loopback address. See nopublicnet.
	installRegistryWitnesses = false
	witness.BootstrapWitnesses = nil
	watcher.DefaultL2DigestURL = "http://127.0.0.1:1/public/kel-digest"
	code := nopublicnet.Guard(m.Run)
	restoreFounding()
	restoreWrap()
	restoreCap()
	os.Exit(code)
}
