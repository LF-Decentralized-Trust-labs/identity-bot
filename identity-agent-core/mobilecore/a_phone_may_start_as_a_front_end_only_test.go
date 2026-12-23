package mobilecore

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
	"identity-agent-core/server"
)

// theTestWords are BIP39's published twenty-four words for all zeros.
var theTestWords = strings.Repeat("abandon ", 23) + "art"

// startedAs starts the phone's core with start, asks it what each of asks
// says, and returns the kind it served as, whether it held a root seed and
// what it answered.
func startedAs(t *testing.T, start func(dataDir string, port int) error, asks ...[3]string) (kind devicekind.Kind, holdsASeed bool, answers []string) {
	t.Helper()
	secret := strings.Repeat("s", 40)
	if err := DeclareLocalOwnerSecret(secret); err != nil {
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
	if err := start(dir, port); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := StopServer(); err != nil {
			t.Error(err)
		}
	}()
	mu.Lock()
	kind = instance.DeviceKind()
	mu.Unlock()
	for _, ask := range asks {
		var resp *http.Response
		for i := 0; i < 50; i++ {
			req, err := http.NewRequest(ask[0], "http://127.0.0.1:"+strconv.Itoa(GetPort())+ask[1], strings.NewReader(ask[2]))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(server.LocalOwnerSecretHeader, secret)
			if resp, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if resp == nil {
			t.Fatal("the core did not answer")
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		answers = append(answers, strconv.Itoa(resp.StatusCode)+" "+string(body))
	}
	return kind, secureenclave.ARootSeedIsStored(dir), answers
}

// An app that is only a front end says so, and its core takes no
// person's root seed and holds no recovery words, whatever the environment says.
func TestAPhoneStartedAsAFrontEndTakesNoRootSeedAndNoRecoveryWords(t *testing.T) {
	for _, env := range []string{"", string(devicekind.PersonsDevice), string(devicekind.Machine)} {
		t.Run("environment says "+env, func(t *testing.T) {
			t.Setenv(devicekind.EnvVar, env)
			// A relay named, as a phone names its own before it starts the
			// core: nothing makes a seed for it.
			t.Setenv("RELAY_BASE_URL", "https://relay.invalid")
			t.Setenv("PUBLIC_RELAY_BASE_URL", "")
			seed := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 64)))
			kind, holdsASeed, answers := startedAs(t,
				func(dir string, port int) error { return StartServerAs("front-end", dir, port) },
				[3]string{"POST", "/api/keystore/root-seed", `{"seed_b64":"` + seed + `"}`},
				[3]string{"PUT", "/api/keystore/recovery-phrase", `{"phrase":"` + theTestWords + `"}`})
			if kind != devicekind.FrontEndOnly {
				t.Fatalf("started as a front end, the phone's core serves as %q", kind)
			}
			for _, a := range answers {
				if !strings.HasPrefix(a, "409 ") || !strings.Contains(a, "not_on_this_kind_of_device") {
					t.Errorf("a front end answered: %s", a)
				}
			}
			if holdsASeed {
				t.Fatal("a front end holds a root seed")
			}
		})
	}
}

// Said by name, a person's device is what StartServer starts.
func TestAPhoneStartedAsAPersonsDeviceIsOne(t *testing.T) {
	kind, holdsASeed, _ := startedAs(t, func(dir string, port int) error {
		return StartServerAs("persons-device", dir, port)
	})
	if kind != devicekind.PersonsDevice || holdsASeed {
		t.Fatalf("it serves as %q and holds a root seed: %v", kind, holdsASeed)
	}
}

// Any other kind is refused, and nothing is started: a machine that waits to
// be owned, no kind at all, and a kind that is only nearly one of the two.
func TestAPhoneStartsAsNoOtherKind(t *testing.T) {
	for _, kind := range []string{string(devicekind.Machine), "", "front_end", "Front-End", " front-end", "persons-device\n", "not-a-kind"} {
		t.Run(strconv.Quote(kind), func(t *testing.T) {
			err := StartServerAs(kind, t.TempDir(), 0)
			if err == nil {
				StopServer()
				t.Fatal("it started")
			}
			if !strings.Contains(err.Error(), strconv.Quote(kind)) {
				t.Errorf("the refusal does not say what was asked for: %v", err)
			}
			if IsRunning() {
				t.Fatal("a core is running after the refusal")
			}
		})
	}
}
