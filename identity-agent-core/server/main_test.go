package server

import (
	"fmt"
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
	// The pool starts empty. Every test changes it only through
	// usesTheBootstrapPool, which swaps what this one function returns.
	witness.BootstrapWitnesses = theTestsBootstrapPool
	// Beside it, the witnesses that may only be found: usesTheLookupWitnesses.
	witness.LookupWitnesses = theTestsLookupWitnesses
	watcher.DefaultL2DigestURL = "http://127.0.0.1:1/public/kel-digest"
	// Nor may one start a tunnel because whoever runs the tests has one set up
	// in their shell.
	os.Setenv("TUNNEL_PROVIDER", "none")
	code := nopublicnet.Guard(m.Run)
	if code == 0 && (!theTestsPoolIsInPlace() || theTestsPool.get() != nil || theTestsLookup.get() != nil) {
		fmt.Fprintln(os.Stderr, "a test left the bootstrap witness pool changed when the run ended")
		code = 1
	}
	if code == 0 {
		if why := tooManyLeftOpen(); why != "" {
			fmt.Fprintln(os.Stderr, why)
			code = 1
		}
	}
	restoreFounding()
	restoreWrap()
	restoreCap()
	os.Exit(code)
}
