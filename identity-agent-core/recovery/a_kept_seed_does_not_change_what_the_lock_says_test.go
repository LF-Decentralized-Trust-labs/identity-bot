package recovery

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/lockgate"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// The lock says the same of itself while a restore keeps the device's own root
// seed, sealed under the gate, as it did before.
func TestAKeptSeedUnderTheGateDoesNotChangeWhatTheLockIsWorth(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	t.Cleanup(lockgate.Install())
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	gate := lockgate.NewSession(lockgate.OpenProfile(dir, "profile-a"), &lockgate.Gate{Mode: lockgate.ModePhone})
	must(gate.Found())
	_, err := secureenclave.StoreIdentityRootSeed(dir, bytes.Repeat([]byte{7}, 64))
	must(err)
	must(gate.ChangeSecret("", "one"))
	is := func(when string) {
		t.Helper()
		if c := gate.P.Class(); c != lockgate.ClassSecretBound {
			t.Errorf("%s: %s", when, c)
		}
	}
	is("before a restore")
	s := &Service{DataDir: dir}
	must(s.keepWhatTheImportReplaces("one", &checkedPayload{}))
	if _, err := os.Stat(filepath.Join(s.beforeDir("one"), "files", "secureenclave", "root_seed.key")); err != nil {
		t.Fatal(err)
	}
	is("while a restore waits")
	must(gate.ChangeSecret("one", "two"))
	is("while a restore waits, the secret changed")
	must(os.RemoveAll(s.beforeDir("one")))
	is("once it ended")
}
