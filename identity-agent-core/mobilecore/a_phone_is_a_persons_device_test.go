package mobilecore

import (
	"net"
	"strings"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
)

// The phone entry point declares a person's device itself, so no front end on
// a phone can leave the kind out or get it wrong: whatever the environment
// says, the core it starts is a person's device, and starting it makes no
// root seed.
func TestThePhoneEntryPointDeclaresAPersonsDevice(t *testing.T) {
	for _, env := range []string{"", string(devicekind.Machine), string(devicekind.FrontEndOnly), "not-a-kind"} {
		t.Run("environment says "+env, func(t *testing.T) {
			t.Setenv(devicekind.EnvVar, env)
			// A relay named, as a phone names its own before it starts the
			// core: on main this is what made a seed at the first start.
			t.Setenv("RELAY_BASE_URL", "https://relay.invalid")
			t.Setenv("PUBLIC_RELAY_BASE_URL", "")
			if err := DeclareLocalOwnerSecret(strings.Repeat("s", 40)); err != nil {
				t.Fatal(err)
			}
			defer func() { declaredLocalOwnerSecret = "" }()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := l.Addr().(*net.TCPAddr).Port
			l.Close()
			dir := t.TempDir()
			if err := StartServer(dir, port); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			kind := instance.DeviceKind()
			mu.Unlock()
			if err := StopServer(); err != nil {
				t.Fatal(err)
			}
			if kind != devicekind.PersonsDevice {
				t.Fatalf("the phone's core serves as %q", kind)
			}
			if secureenclave.ARootSeedIsStored(dir) {
				t.Fatal("starting the phone's core made a root seed")
			}
		})
	}
}
