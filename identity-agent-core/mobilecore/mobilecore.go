package mobilecore

import (
	"encoding/json"
	"fmt"
	"identity-agent-core/keymath"
	"identity-agent-core/testbinary"
	"log"
	"sync"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
	"identity-agent-core/server"
)

var (
	instance *server.CoreServer
	mu       sync.Mutex
)

// StartServer starts the core of a person's own phone.
//
// A phone that holds its person's identity is a person's device, and says so
// here, so that no app on it can leave it out: its core takes the root seed its
// person's recovery words produce, never makes one of its own, and is never
// offered to be owned (ADR-029 Amendment 10). An app that is only a front end
// for an Identity Agent kept elsewhere calls StartServerAs.
func StartServer(dataDir string, port int) error {
	return startServer(devicekind.PersonsDevice, dataDir, port)
}

// StartServerAs starts the core as the kind of device the app says it runs on,
// by devicekind's own words: "persons-device", which is what StartServer
// starts, or "front-end", for an app that only reaches an Identity Agent kept
// elsewhere. A front end's core takes no root seed, holds no recovery words and
// founds nothing.
//
// Any other kind is refused and nothing is started. A phone is never a machine
// that waits to be owned, and an app that names no kind has not said which of
// the two it is.
func StartServerAs(kind, dataDir string, port int) error {
	switch k := devicekind.Kind(kind); k {
	case devicekind.PersonsDevice, devicekind.FrontEndOnly:
		return startServer(k, dataDir, port)
	}
	return fmt.Errorf("a phone's core is started as %q or %q, not as %q",
		devicekind.PersonsDevice, devicekind.FrontEndOnly, kind)
}

func startServer(kind devicekind.Kind, dataDir string, port int) error {
	mu.Lock()
	defer mu.Unlock()

	if instance != nil {
		return fmt.Errorf("server already running")
	}
	if err := testbinary.RefuseAProgramLinkedAsATest(); err != nil {
		return err
	}

	// Where the core keeps its copy of Google's attestation revocation list.
	secureenclave.DeclareAttestationStatusDir(dataDir)

	cfg := server.Config{
		DataDir:          dataDir,
		Port:             port,
		LocalOwnerSecret: declaredLocalOwnerSecret,
		DeviceKind:       kind,
	}

	srv, err := server.New(cfg)
	if err != nil {
		return fmt.Errorf("failed to create server: %w", err)
	}

	if err := srv.Start(); err != nil {
		return fmt.Errorf("failed to start server: %w", err)
	}

	instance = srv
	log.Printf("[mobilecore] Go Core started on port %d (data: %s)", port, dataDir)
	return nil
}

func StopServer() error {
	mu.Lock()
	defer mu.Unlock()

	if instance == nil {
		return nil
	}

	instance.Stop()
	instance = nil
	log.Println("[mobilecore] Go Core stopped")
	return nil
}

func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return instance != nil && instance.IsRunning()
}

func GetHealth() (string, error) {
	mu.Lock()
	srv := instance
	mu.Unlock()

	if srv == nil {
		return "", fmt.Errorf("server not running")
	}

	health := map[string]interface{}{
		"status":  "active",
		"agent":   "keri-go",
		"version": "0.1.0",
		"mode":    "mobile_standalone",
	}

	data, err := json.Marshal(health)
	if err != nil {
		return "", fmt.Errorf("failed to marshal health: %w", err)
	}
	return string(data), nil
}

func GetPort() int {
	mu.Lock()
	srv := instance
	mu.Unlock()

	if srv == nil {
		return 0
	}
	return srv.Port
}

// RunKeriSelfTest runs the KERI conformance suite on this device and returns
// the result as JSON.
//
// It exists because `go test` does not run on a phone, and a desktop result
// does not transfer. The architecture is the same, but the runtime is not: a
// different libc surface through cgo, a sandboxed filesystem, tighter memory.
// An implementation can be byte-perfect on a developer machine and wrong on the
// device it ships to, and nothing in a desktop run would say so.
//
// The vectors are embedded in the library, so this reads no files and writes
// none, and is safe to call at any point in the app's life.
//
// The result reports what it did NOT check as well as what passed: a number of
// the cases produce no bytes to compare and are verified by assertions in the
// library's own test suite instead. Counting those as passes would let a run
// claim more coverage than it has.
func RunKeriSelfTest() (string, error) {
	return keri.SelfTestJSON()
}

// KeyMath runs one keymath operation for the app, in the app's own process: a
// request as JSON in, the answer as JSON out (keymath.Do). It is how a phone
// that holds the identity's keys computes with the core's own code.
func KeyMath(op, request string) (string, error) {
	out, err := keymath.Do(op, []byte(request))
	if err != nil {
		return "", err
	}
	return string(out), nil
}
