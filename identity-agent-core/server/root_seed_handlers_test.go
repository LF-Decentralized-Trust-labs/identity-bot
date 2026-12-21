package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// rootSeedServer is a server on a machine that can protect a root key. The
// machine is MADE to answer so, rather than the test relying on the host it
// runs on: a build machine or a session with no access to the key hardware
// answers otherwise, and the install is then refused before anything these
// tests check is reached. Tests of the refusal set their own answer.
func rootSeedServer(t *testing.T) *CoreServer {
	t.Helper()
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})
	return &CoreServer{kind: devicekind.PersonsDevice, localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
}

// keyProtectionAnswers makes this machine's key-protection check answer c
// for the rest of the test.
func keyProtectionAnswers(t *testing.T, c secureenclave.Capability) {
	t.Helper()
	prev := detectKeyProtection
	detectKeyProtection = func() secureenclave.Capability { return c }
	t.Cleanup(func() { detectKeyProtection = prev })
}

func postSeed(s *CoreServer, seedB64 string, remote bool) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"seed_b64": seedB64})
	req := httptest.NewRequest(http.MethodPost, "/api/keystore/root-seed", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	if remote {
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
	}
	w := httptest.NewRecorder()
	s.handleSetRootSeed(w, req)
	return w
}

// The onboarding handoff installs the mnemonic-derived seed exactly once:
// stored, then idempotent for the same seed, refused for a different one.
func TestSetRootSeedLifecycle(t *testing.T) {
	s := rootSeedServer(t)
	seed, err := backup.MnemonicToBIP39Seed(
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art", "")
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(seed)

	if w := postSeed(s, b64, false); w.Code != http.StatusCreated {
		t.Fatalf("first handoff: %d %s", w.Code, w.Body)
	}
	stored, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil || !bytes.Equal(stored, seed) {
		t.Fatalf("stored seed must equal the BIP39 seed: %v", err)
	}

	// 200 exactly, not "200 or 201". The handler answers 201 {"status":"stored"}
	// for a fresh store and 200 {"status":"unchanged"} for the idempotent one,
	// so accepting either lets this pass in the case it exists to catch: the
	// first store having silently failed and this being the first real one.
	if w := postSeed(s, b64, false); w.Code != http.StatusOK {
		t.Fatalf("same-seed handoff must be idempotent: %d %s", w.Code, w.Body)
	}

	other := make([]byte, 64)
	other[0] = 0xFF
	if w := postSeed(s, base64.StdEncoding.EncodeToString(other), false); w.Code != http.StatusConflict {
		t.Fatalf("different seed must be refused: %d %s", w.Code, w.Body)
	}
	after, _ := secureenclave.LoadRootSeed(s.DataDir)
	if !bytes.Equal(after, seed) {
		t.Fatal("refused handoff must not change the established seed")
	}
}

// Keystore management is local-owner only; a tunneled request never reaches it.
func TestSetRootSeedRemoteDenied(t *testing.T) {
	s := rootSeedServer(t)
	seed := base64.StdEncoding.EncodeToString(make([]byte, 64))
	if w := postSeed(s, seed, true); w.Code != http.StatusForbidden {
		t.Fatalf("forwarded request must be denied: %d", w.Code)
	}
}

func TestSetRootSeedRejectsBadInput(t *testing.T) {
	s := rootSeedServer(t)
	if w := postSeed(s, "not-base64!!", false); w.Code != http.StatusBadRequest {
		t.Fatalf("bad base64: %d", w.Code)
	}
	if w := postSeed(s, base64.StdEncoding.EncodeToString([]byte("short")), false); w.Code != http.StatusBadRequest {
		t.Fatalf("short seed: %d", w.Code)
	}
	if w := postSeed(s, base64.StdEncoding.EncodeToString(make([]byte, 96)), false); w.Code != http.StatusBadRequest {
		t.Fatalf("oversized seed: %d", w.Code)
	}
}

// Status reports establishment without ever returning the seed.
func TestRootSeedStatus(t *testing.T) {
	s := rootSeedServer(t)
	get := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/keystore/root-seed", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
		w := httptest.NewRecorder()
		s.handleRootSeedStatus(w, req)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if got := get(); got["established"] != false {
		t.Fatalf("expected not established, got %v", got)
	}
	if w := postSeed(s, base64.StdEncoding.EncodeToString(make([]byte, 64)), false); w.Code != http.StatusCreated {
		t.Fatalf("installing the seed: %d %s", w.Code, w.Body)
	}
	got := get()
	if got["established"] != true {
		t.Fatalf("expected established, got %v", got)
	}
	if _, leaked := got["seed"]; leaked || len(got) != 1 {
		t.Fatalf("status must reveal nothing but establishment: %v", got)
	}
}

// The recovery acceptance: phrase -> BIP39 seed -> handoff on a fresh device
// re-derives the identical HD pairwise key.
func TestPhraseAloneRederivesHDKeys(t *testing.T) {
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	seed, _ := backup.MnemonicToBIP39Seed(mnemonic, "")
	b64 := base64.StdEncoding.EncodeToString(seed)

	deviceA := rootSeedServer(t)
	if w := postSeed(deviceA, b64, false); w.Code != http.StatusCreated {
		t.Fatalf("installing the seed: %d %s", w.Code, w.Body)
	}
	seedA, _ := secureenclave.LoadRootSeed(deviceA.DataDir)
	keyA, err := backup.DerivePairwiseSeed(seedA, 7, 0)
	if err != nil {
		t.Fatal(err)
	}

	// "Wiped device": a brand-new data dir, only the phrase survives.
	deviceB := rootSeedServer(t)
	if w := postSeed(deviceB, b64, false); w.Code != http.StatusCreated {
		t.Fatalf("installing the seed: %d %s", w.Code, w.Body)
	}
	seedB, _ := secureenclave.LoadRootSeed(deviceB.DataDir)
	keyB, err := backup.DerivePairwiseSeed(seedB, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyA, keyB) {
		t.Fatal("the seed phrase alone must re-derive identical HD keys on a fresh device")
	}
}

// A machine that answers to somebody else takes no root seed.
//
// This is the hole the pairing work left open. A paired computer holds its own
// key and names its owner in the event that founded it; the owner's root
// belongs on the device its owner carries. Installing it here would put the
// identifier that identifies a person in every relationship they have onto a
// machine they do not hold, silently, because everything would keep working.
func TestAPairedComputerRefusesARootSeed(t *testing.T) {
	s := agentWithNoIdentity(t)
	s.kind = devicekind.PersonsDevice

	// What being paired looks like: an identity of its own, and an owner it was
	// sealed to that is somebody else.
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{
		AID: "EThisComputersOwnIdentity", PublicKey: "DItsOwnKey",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SealOwnerAuthority(OwnerAuthority{
		AID:       "EThePersonWhoOwnsIt",
		PublicKey: "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw",
	}); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"seed_b64":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 64)) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/keystore/root-seed", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	s.handleSetRootSeed(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("a computer that answers to somebody else accepted their root seed (%d) — "+
			"that key can be copied off it and could never be taken back", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "EThePersonWhoOwnsIt") {
		t.Errorf("refused, but without saying who it answers to: %s", rec.Body.String())
	}
}

// And the case the endpoint exists for is untouched.
//
// A computer that IS the identity — no phone, keys on this machine — answers to
// nobody else, so it must still be able to be given the seed its owner's phrase
// produced. Without this, refusing above would have broken every setup that has
// no second device.
func TestAComputerThatIsTheIdentityStillTakesItsOwnSeed(t *testing.T) {
	s := agentWithNoIdentity(t)
	s.kind = devicekind.PersonsDevice
	keyProtectionAnswers(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2})

	body := []byte(`{"seed_b64":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 64)) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/keystore/root-seed", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	rec := httptest.NewRecorder()
	s.handleSetRootSeed(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("a computer that answers to nobody was refused its own seed, so a setup "+
			"with no second device cannot be completed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestNotKnowingIsNotAReasonToProceed(t *testing.T) {
	// Unknown used to pass with a warning. The reasoning was that refusing over
	// a non-measurement turns "we did not look" into "you may not use this
	// software" — and that is wrong here, because of WHY unknown is usually
	// returned: not that the machine could not answer, but that the detector
	// for this platform has never been written.
	//
	// A seed on a machine that cannot protect it is a file. Whoever copies that
	// file becomes the identity, undetectably, with no rotation possible. There
	// is no partial version of that to trade against the inconvenience of
	// refusing.
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	seed, _ := backup.MnemonicToBIP39Seed(mnemonic, "")
	b64 := base64.StdEncoding.EncodeToString(seed)

	// The machine is MADE to answer unknown, rather than the test relying on
	// this host being unable to answer.
	//
	// That reliance is what this line used to be, and it expired: every
	// supported platform has a detector now, so on any of them the install
	// simply succeeded and the assertions below never ran. A test whose
	// precondition is our own missing code stops testing the day that code is
	// written, and stops silently.
	s := rootSeedServer(t)
	keyProtectionAnswers(t, secureenclave.NotImplemented("a platform nobody has taught this software to inspect"))

	w := postSeed(s, b64, false)
	if w.Code == http.StatusOK {
		t.Fatal("a root seed was installed on a machine this build cannot inspect")
	}
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("refused with %d, which is not the refusal a caller can act on", w.Code)
	}

	// And it says whose gap this is. Telling somebody their laptop is
	// unsuitable, when the truth is that we never wrote the check, would be a
	// false statement about their computer.
	if !strings.Contains(w.Body.String(), "has not been written") {
		t.Fatalf("the refusal blames the machine rather than this software: %s", w.Body)
	}

	// And it is not a dead end. Somebody refused because we never wrote the
	// check is the one person who can get it written, so they are told how and
	// given the environment detail to include — asking them to go and find
	// their architecture is how a report never gets sent.
	body := w.Body.String()
	if !strings.Contains(body, "report it") {
		t.Fatalf("a refusal with no way out: %s", body)
	}
	if !strings.Contains(body, runtime.GOOS) || !strings.Contains(body, runtime.GOARCH) {
		t.Fatalf("the report has nothing in it we could act on: %s", body)
	}

	// A deployment can say where to send it, and one that says nothing does
	// not invent an address.
	t.Setenv(envUnsupportedPlatformURL, "https://example.invalid/unsupported")
	if b := postSeed(s, b64, false).Body.String(); !strings.Contains(b, "example.invalid") {
		t.Fatalf("the configured report address was ignored: %s", b)
	}

	// Nothing was written.
	if _, err := secureenclave.LoadRootSeed(s.DataDir); err == nil {
		t.Fatal("the seed landed on disk despite being refused")
	}

	// AND THERE IS NO WAY THROUGH. This asserted the opposite until the last
	// detector landed: IA_ALLOW_UNPROTECTED_ROOT_KEY existed so work could
	// continue on a platform nobody had taught this software to inspect, and
	// there is no such platform now. Repeating the request with the old
	// variable set must change nothing, which is what makes its removal a
	// property of the software rather than a line somebody deleted.
	t.Setenv("IA_ALLOW_UNPROTECTED_ROOT_KEY", "1")
	if w := postSeed(s, b64, false); w.Code != http.StatusPreconditionFailed {
		t.Fatalf("a machine that cannot protect a key accepted a seed: %d %s", w.Code, w.Body)
	}
	if _, err := secureenclave.LoadRootSeed(s.DataDir); err == nil {
		t.Fatal("the seed landed on disk after the override was set")
	}
}

// Recovery onto a machine the root-seed route refuses is refused the same way:
// the answer a client sees is the same 412 the route gives.
func TestARefusedRecoveryAnswersWithPreconditionFailed(t *testing.T) {
	err := fmt.Errorf("those words do not open this archive: %w", &secureenclave.ErrRootSeedCannotLiveHere{Reason: "x"})
	if got := statusForActivateError(err); got != http.StatusPreconditionFailed {
		t.Fatalf("got %d, want 412", got)
	}
}

// A seed the route accepted is wrapped, never the plain envelope.
func TestTheRouteStoresTheSeedWrapped(t *testing.T) {
	s := rootSeedServer(t)
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	if w := postSeed(s, base64.StdEncoding.EncodeToString(seed), false); w.Code != http.StatusCreated {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	raw, _ := os.ReadFile(filepath.Join(s.DataDir, "secureenclave", "root_seed.key"))
	if !bytes.Contains(raw, []byte(`"wrap":"test-wrap"`)) {
		t.Fatalf("not wrapped: %s", raw)
	}
}

// Founding works where a root identity is meant to live — the sealed black box
// and an Android phone — and the envelope records what protects the seed; and
// a production desktop (a TPM, no wrapper) is refused.
func TestFoundingByRootSeedOnASealedHostAndAPhoneAndNotADesktop(t *testing.T) {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	b64 := base64.StdEncoding.EncodeToString(seed)
	for name, c := range map[string]struct {
		stand      func(testing.TB)
		cap        secureenclave.Capability
		wantCode   int
		protection string
	}{
		"sealed host": {seedwraptest.ThisMachineIsASealedHost,
			secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindSEVSNP},
			http.StatusCreated, secureenclave.ProtectionSealedVolume},
		"android phone with its key": {func(t testing.TB) {
			seedwraptest.ThisMachineCannot(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAndroidTEE}, true)
		}, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAndroidTEE},
			http.StatusCreated, secureenclave.ProtectionHardwareWrapped},
		// No old-app exemption: an app that supplies no seed wrapper is refused.
		"android phone, app supplies no key": {seedwraptest.ThisMachineIsAPhoneWithNoWrapper,
			secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAndroidTEE},
			http.StatusPreconditionFailed, ""},
		// A Secure Enclave and a working wrapper, and still not a place a root
		// identity may live: the rule is the one founding uses.
		"production Mac": {seedwraptest.ThisMachineIsAProductionMac,
			secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindAppleEnclave},
			http.StatusPreconditionFailed, ""},
		"iPhone": {seedwraptest.ThisMachineIsAnIPhone,
			secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2},
			http.StatusCreated, secureenclave.ProtectionHardwareWrapped},
		"production desktop": {func(t testing.TB) {
			seedwraptest.ThisMachineCannot(t, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2}, false)
		}, secureenclave.Capability{Status: secureenclave.Usable, Kind: secureenclave.KindTPM2},
			http.StatusPreconditionFailed, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c.stand(t)
			keyProtectionAnswers(t, c.cap)
			s := &CoreServer{kind: devicekind.PersonsDevice, localOwnerSecret: testOwnerSecret, DataDir: t.TempDir()}
			if w := postSeed(s, b64, false); w.Code != c.wantCode {
				t.Fatalf("got %d: %s", w.Code, w.Body.String())
			}
			p, _, _, err := secureenclave.RootSeedProtection(s.DataDir)
			if c.protection == "" {
				if err == nil {
					t.Fatal("a refused founding left a seed file")
				}
				return
			}
			if err != nil || p != c.protection {
				t.Fatalf("envelope records %q (%v), want %q", p, err, c.protection)
			}
		})
	}
}

// A root seed stored unwrapped that this build refuses to use is answered with
// the root-seed refusal (412, the shared code), not as "could not be read".
func TestSetRootSeedAnswersAnUnusableStoredSeedWithTheRefusal(t *testing.T) {
	s := rootSeedServer(t)
	restore := secureenclave.UseSeedWrapper(nil)
	defer restore()
	p := filepath.Join(s.DataDir, "secureenclave", "root_seed.key")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte{7}, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	w := postSeed(s, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 64)), false)
	if w.Code != http.StatusPreconditionFailed || !strings.Contains(w.Body.String(), rootSeedRefusedCode) {
		t.Fatalf("got %d %s, want 412 with %q", w.Code, w.Body, rootSeedRefusedCode)
	}
}

// plantARefusedSeed stores a root seed as a plain legacy file on a machine with
// no seed wrapper, which a production build refuses to use.
func plantARefusedSeed(t *testing.T, dataDir string) {
	t.Helper()
	t.Cleanup(secureenclave.UseSeedWrapper(nil))
	p := filepath.Join(dataDir, "secureenclave", "root_seed.key")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte{7}, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.LoadRootSeed(dataDir); !secureenclave.IsRootSeedRefusal(err) {
		t.Skipf("this build serves the planted seed (a development build): %v", err)
	}
}

// A stored seed this build refuses is reported as there and refused, never as
// "no seed here", which would invite a handoff over the only copy.
func TestRootSeedStatusSaysARefusedSeedIsThereAndRefused(t *testing.T) {
	s := rootSeedServer(t)
	plantARefusedSeed(t, s.DataDir)
	req := httptest.NewRequest(http.MethodGet, "/api/keystore/root-seed", nil)
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	w := httptest.NewRecorder()
	s.handleRootSeedStatus(w, req)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v %s", err, w.Body)
	}
	if got["established"] != true || got["refused"] != true || got["code"] != rootSeedRefusedCode {
		t.Fatalf("a refused stored seed must read as established and refused with %q, got %v",
			rootSeedRefusedCode, got)
	}
	if _, leaked := got["seed"]; leaked {
		t.Fatalf("status leaked the seed: %v", got)
	}
}
