package run

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/server"
)

// The core's own binary reads the kind of device from its environment. Over
// data that holds a root seed, started with no kind, it does not serve: the
// start answers an error that says the kind is missing and how to declare it,
// and the process exits with it. Told its kind, the same data serves.
func TestACoreStartedOverAHeldSeedWithNoKindExitsSayingSo(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	if _, err := seedwraptest.AStartedMachinesSeed(dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_DATA_DIR", dir)
	t.Setenv("PORT", fmt.Sprint(freePort(t)))
	t.Setenv(server.LocalOwnerSecretEnv, ownerSecret)
	t.Setenv("RELAY_BASE_URL", "")
	t.Setenv("PUBLIC_RELAY_BASE_URL", "")

	t.Setenv(devicekind.EnvVar, "")
	served := false
	err := start(Options{}, nil, func() { served = true })
	var refused *server.ErrDeviceKind
	if !errors.As(err, &refused) || served {
		t.Fatalf("a core that holds a seed and was told no kind: served %v, %v", served, err)
	}
	if !strings.Contains(err.Error(), devicekind.EnvVar) || !strings.Contains(err.Error(), "device_kind_not_declared") {
		t.Fatalf("the refusal does not say what to set: %v", err)
	}

	t.Setenv(devicekind.EnvVar, string(devicekind.Machine))
	if err := start(Options{}, nil, func() { served = true }); err != nil || !served {
		t.Fatalf("told its kind, the core did not serve: served %v, %v", served, err)
	}
}
