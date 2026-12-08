package lockgate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// THE DEVICE THESE TESTS STAND.
//
// A phone's hardware that keeps a key per name, as each platform's wrapper does.
// A test can make it spell names the way a core spelt them before a profile was
// called by its id, take away its per-profile names (an Identity Agent app on
// an Android phone that has registered no per-profile host), and break the key of one name.

type aPhonesHardware struct {
	mu sync.Mutex
	// asBefore: names are spelt as an earlier core spelt them.
	asBefore bool
	// noNames: the platform names no key per profile.
	noNames bool
	// broken: keys that cannot be made or used.
	broken map[string]bool
	// wraps counts the wraps made under each name.
	wraps map[string]int
}

const thePhonesBaseKeyName = "test-phone-seed-key"

// theEarlierSpelling is how the name of a profile's key was spelt before.
func theEarlierSpelling(profile string) string {
	sum := sha256.Sum256([]byte("identity-agent wrapping key of profile|" + profile))
	return thePhonesBaseKeyName + ".p-" + hex.EncodeToString(sum[:8])
}

func theNameNow(profile string) string {
	return secureenclave.ProfileKeyName(thePhonesBaseKeyName, profile)
}

func (h *aPhonesHardware) Available() bool                 { return true }
func (h *aPhonesHardware) Scheme() string                  { return "test-phone-hw" }
func (h *aPhonesHardware) Wrap(b []byte) ([]byte, error)   { return aPhonesKey{h, ""}.Wrap(b) }
func (h *aPhonesHardware) Unwrap(b []byte) ([]byte, error) { return aPhonesKey{h, ""}.Unwrap(b) }
func (h *aPhonesHardware) KeyNameFor(profile string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.noNames:
		return ""
	case h.asBefore:
		return theEarlierSpelling(profile)
	}
	return theNameNow(profile)
}
func (h *aPhonesHardware) ForKey(name string) secureenclave.SeedWrapper { return aPhonesKey{h, name} }

func (h *aPhonesHardware) breakTheKey(name string) {
	h.mu.Lock()
	h.broken[name] = true
	h.mu.Unlock()
}

type aPhonesKey struct {
	hw   *aPhonesHardware
	name string
}

func (k aPhonesKey) isBroken() bool {
	k.hw.mu.Lock()
	defer k.hw.mu.Unlock()
	return k.hw.broken[k.name]
}
func (k aPhonesKey) Available() bool { return !k.isBroken() }
func (k aPhonesKey) Scheme() string  { return "test-phone-hw" }
func (k aPhonesKey) tag() []byte {
	sum := sha256.Sum256([]byte("the phone's key|" + k.name))
	return sum[:8]
}
func (k aPhonesKey) Wrap(p []byte) ([]byte, error) {
	if k.isBroken() {
		return nil, errors.New("this hardware key cannot be made")
	}
	k.hw.mu.Lock()
	k.hw.wraps[k.name]++
	k.hw.mu.Unlock()
	out := make([]byte, len(p), len(p)+8)
	for i, b := range p {
		out[i] = b ^ 0x5c
	}
	return append(out, k.tag()...), nil
}
func (k aPhonesKey) Unwrap(b []byte) ([]byte, error) {
	if k.isBroken() {
		return nil, errors.New("this hardware key cannot be used")
	}
	if len(b) < 8 || !bytes.Equal(b[len(b)-8:], k.tag()) {
		return nil, errors.New("this was wrapped under another key")
	}
	out := make([]byte, len(b)-8)
	for i := range out {
		out[i] = b[i] ^ 0x5c
	}
	return out, nil
}

func aPhone(t *testing.T) *aPhonesHardware {
	t.Helper()
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	hw := &aPhonesHardware{broken: map[string]bool{}, wraps: map[string]int{}}
	t.Cleanup(secureenclave.UseSeedWrapper(hw))
	t.Cleanup(Install())
	return hw
}

// What the profiles of these tests hold.
const theCredentialKeyFile = "backup/test_credentials_master.key"

var (
	theSeedOf64Bytes = bytes.Repeat([]byte{0x17, 0x2b, 0x3c, 0x4d}, 16)
	thePhraseInForce = []byte("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima")
	thePhraseMovedTo = []byte("mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray")
	theCredentialKey = bytes.Repeat([]byte{0x42}, 32)
)

func init() { secureenclave.RegisterGateSealedKeyFile(theCredentialKeyFile, "test-credentials") }

var aNonce int

func aLogInFor(profile string) ProviderResult {
	aNonce++
	return ProviderResult{Profile: profile, Level: authprovider.LevelVerified, Score: 80, At: time.Now(),
		Nonce: strings.Repeat("n", 16) + hex.EncodeToString([]byte{byte(aNonce >> 8), byte(aNonce)}), Provider: authprovider.PlaceholderProvider}
}

// aProfileAsAnEarlierCoreLeftIt makes, at <root>/profiles/<id>/data, a profile in
// the state a core left it before profiles were called by their ids: called
// "data" like every other, its record with no id, its holders and seals under
// "data", what it holds wrapped under the one key name every profile of the
// device shared, and its credential key under the device-wide key. It holds a
// 64-byte seed, both recovery phrases and a credential key. secret is its
// identity secret, "" for none. It is left logged in or logged out.
func aProfileAsAnEarlierCoreLeftIt(t *testing.T, hw *aPhonesHardware, root, id, secret string, loggedIn bool) string {
	t.Helper()
	dir := filepath.Join(root, "profiles", id, "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hw.mu.Lock()
	hw.asBefore = true
	hw.mu.Unlock()
	defer func() {
		hw.mu.Lock()
		hw.asBefore = false
		hw.mu.Unlock()
	}()
	s := NewSession(OpenProfile(dir, "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Found())
	_, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes)
	must(err)
	must(secureenclave.StoreRecoveryPhrase(dir, thePhraseInForce))
	must(secureenclave.StorePhraseMovingTo(dir, thePhraseMovedTo))
	// The credential key was held under the device-wide key.
	hw.mu.Lock()
	hadNoNames := hw.noNames
	hw.noNames = true
	hw.mu.Unlock()
	held, err := secureenclave.HoldKeyUnderTheGate(dir, "test-credentials", theCredentialKey)
	hw.mu.Lock()
	hw.noNames = hadNoNames
	hw.mu.Unlock()
	must(err)
	must(os.MkdirAll(filepath.Join(dir, "backup"), 0o700))
	must(os.WriteFile(filepath.Join(dir, theCredentialKeyFile), held, 0o600))
	if secret != "" {
		must(s.ChangeSecret("", secret))
	}
	if !loggedIn {
		must(s.Lock())
	}
	drop(dir)
	// The record as it was written then: version 1, and no id.
	raw, err := os.ReadFile(filepath.Join(dir, gateDirName, recordFile))
	must(err)
	var rec map[string]any
	must(json.Unmarshal(raw, &rec))
	delete(rec, "id")
	rec["v"] = 1
	if rec["profile"] != "data" {
		t.Fatalf("the earlier record names %v", rec["profile"])
	}
	raw, err = json.Marshal(rec)
	must(err)
	must(os.WriteFile(filepath.Join(dir, gateDirName, recordFile), raw, 0o600))
	return dir
}

// startedAs is a core starting on the profile at dir: named by its id, and once
// called "data".
func startedAs(t *testing.T, dir, id string) *Session {
	t.Helper()
	s := NewSession(OpenProfileOnceCalled(dir, id, "data"), &Gate{Mode: ModePhone})
	if err := s.Reopen(); err != nil {
		t.Fatalf("the start of %s: %v", id, err)
	}
	return s
}

// theKeyNamed reads which hardware key each thing the profile holds says it is
// under.
func theKeysNamed(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for what, f := range map[string]struct{ path, field string }{
		"gate copy":       {filepath.Join(gateDirName, gateCopyFile), "wrap_key"},
		"device-held":     {filepath.Join(gateDirName, deviceHeldFile), "wrap_key"},
		"seed":            {filepath.Join("secureenclave", "root_seed.key"), "key"},
		"phrase in force": {filepath.Join("secureenclave", "recovery_phrase.key"), "wrap_key"},
		"phrase moved to": {filepath.Join("secureenclave", "recovery_phrase_moving_to.key"), "wrap_key"},
		"credential key":  {theCredentialKeyFile, "wrap_key"},
	} {
		raw, err := os.ReadFile(filepath.Join(dir, f.path))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var env map[string]any
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if env["wrap"] == "none" || env["wrap"] == nil {
			t.Fatalf("%s is not wrapped: %s", what, raw)
		}
		name, _ := env[f.field].(string)
		out[what] = name
	}
	return out
}

// everythingOpens fails unless the open profile at dir gives back, byte for
// byte, what it was given to hold.
func everythingOpens(t *testing.T, dir string) {
	t.Helper()
	if got, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(got, theSeedOf64Bytes) {
		t.Fatalf("the seed: %d bytes, %v", len(got), err)
	}
	if got, err := secureenclave.LoadRecoveryPhrase(dir); err != nil || !bytes.Equal(got, thePhraseInForce) {
		t.Fatalf("the phrase in force: %v", err)
	}
	if got, err := secureenclave.LoadPhraseMovingTo(dir); err != nil || !bytes.Equal(got, thePhraseMovedTo) {
		t.Fatalf("the phrase moved to: %v", err)
	}
	held, err := os.ReadFile(filepath.Join(dir, theCredentialKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _, err := secureenclave.OpenKeyHeldUnderTheGate(dir, "test-credentials", held); err != nil || !bytes.Equal(got, theCredentialKey) {
		t.Fatalf("the credential key: %v", err)
	}
}

func theRecordOnDisk(t *testing.T, dir string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, gateDirName, recordFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func theHolderOf(t *testing.T, dir, file string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, gateDirName, file))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Holder string `json:"holder"`
	}
	_ = json.Unmarshal(raw, &env)
	return env.Holder
}

// THE ORDER A PHONE GOES THROUGH. A phone holds a profile an earlier core made.
// The Identity Agent app on the phone is updated and the core starts on it. The profile is called by its
// id, its record gets the id, what it holds moves under a hardware key of its
// own and still opens to the same bytes, and its gate copy moves at the next
// log-in and not before.
func TestAProfileMadeBeforeItHadItsOwnNameIsCalledByItsIDAndMovesToItsOwnKey(t *testing.T) {
	hw := aPhone(t)
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
	shared, own := theEarlierSpelling("data"), theNameNow("ann")
	before := theKeysNamed(t, dir)
	for what, name := range before {
		want := shared
		if what == "credential key" {
			want = ""
		}
		if name != want {
			t.Fatalf("the profile is not as an earlier core left it: %s is under %q", what, name)
		}
	}

	s := startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatalf("a logged-in profile did not reopen: %s", s.State())
	}
	if s.P.ID() != "ann" {
		t.Fatalf("the profile is called %q", s.P.ID())
	}
	rec := theRecordOnDisk(t, dir)
	if rec["id"] != "ann" || rec["profile"] != "data" || rec["v"] != float64(2) {
		t.Fatalf("the record after the start: %v", rec)
	}
	after := theKeysNamed(t, dir)
	for what, name := range after {
		want := own
		if what == "gate copy" {
			want = shared // read only after a log-in, so not moved at a start
		}
		if name != want {
			t.Fatalf("after the start %s is under %q, want %q", what, name, want)
		}
	}
	everythingOpens(t, dir)

	// Log out and in. The result must name the id; the old name is refused.
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("data"), ""); !errors.Is(err, ErrWrongProfile) {
		t.Fatalf("a log-in result naming %q: %v", "data", err)
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
		t.Fatal(err)
	}
	for what, name := range theKeysNamed(t, dir) {
		if name != own {
			t.Fatalf("after a log-in %s is under %q, want %q", what, name, own)
		}
	}
	// The label did not move: holders and seals are still under the name the
	// profile was sealed under.
	for _, f := range []string{gateCopyFile, deviceHeldFile} {
		if got := theHolderOf(t, dir, f); !strings.HasSuffix(got, ":data") {
			t.Fatalf("%s is held as %q", f, got)
		}
	}
	everythingOpens(t, dir)

	// And a kill and restart after all of it.
	s = startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatal("did not reopen")
	}
	everythingOpens(t, dir)
}

// A stop after any one envelope has moved leaves a profile that opens, and the
// next start moves the rest.
func TestAMoveStoppedAfterAnyEnvelopeLeavesAProfileThatOpens(t *testing.T) {
	for stopAfter := 1; stopAfter <= 5; stopAfter++ {
		hw := aPhone(t)
		dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
		n := 0
		restore := secureenclave.UseAStopInTheMove(func(string) error {
			if n++; n == stopAfter {
				return errors.New("stopped here")
			}
			return nil
		})
		s := startedAs(t, dir, "ann")
		restore()
		moved := 0
		for what, name := range theKeysNamed(t, dir) {
			if what != "gate copy" && name == theNameNow("ann") {
				moved++
			}
		}
		if moved != stopAfter {
			t.Fatalf("stopped after %d: %d envelopes are under the profile's key", stopAfter, moved)
		}
		if s.State() != StateOpen {
			t.Fatalf("stopped after %d: not open", stopAfter)
		}
		everythingOpens(t, dir)
		s = startedAs(t, dir, "ann")
		for what, name := range theKeysNamed(t, dir) {
			if what != "gate copy" && name != theNameNow("ann") {
				t.Fatalf("stopped after %d, then started: %s is under %q", stopAfter, what, name)
			}
		}
		if s.State() != StateOpen {
			t.Fatal("not open after the second start")
		}
		everythingOpens(t, dir)
		drop(dir)
	}
}

// A logged-out profile moves with nobody present and stays locked. Its gate
// copy is not touched until its person logs in.
func TestALoggedOutProfileMovesAndStaysLocked(t *testing.T) {
	hw := aPhone(t)
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", false)
	gateCopyBefore, _ := os.ReadFile(filepath.Join(dir, gateDirName, gateCopyFile))
	s := startedAs(t, dir, "ann")
	if s.State() != StateLocked {
		t.Fatalf("a logged-out profile is %s after a start", s.State())
	}
	if _, err := secureenclave.LoadRootSeed(dir); !errors.Is(err, secureenclave.ErrIdentityLocked) {
		t.Fatalf("a locked profile gave its seed: %v", err)
	}
	gateCopyAfter, _ := os.ReadFile(filepath.Join(dir, gateDirName, gateCopyFile))
	if !bytes.Equal(gateCopyBefore, gateCopyAfter) {
		t.Fatal("the gate copy was changed with nobody logged in")
	}
	for what, name := range theKeysNamed(t, dir) {
		if what != "gate copy" && name != theNameNow("ann") {
			t.Fatalf("%s of a logged-out profile is under %q", what, name)
		}
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
		t.Fatal(err)
	}
	everythingOpens(t, dir)
	if got := theKeysNamed(t, dir)["gate copy"]; got != theNameNow("ann") {
		t.Fatalf("the gate copy after a log-in is under %q", got)
	}
}

// With an identity secret the gate copy holds one key and the device-held copy
// another. After the move, logging out and in twice, a change of the secret and
// a restart, the profile still opens with the secret.
func TestAProfileWithASecretStillOpensWithItAfterTheMove(t *testing.T) {
	hw := aPhone(t)
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "first secret", true)
	s := startedAs(t, dir, "ann")
	everythingOpens(t, dir)
	inAndOut := func(secret string) {
		t.Helper()
		if err := s.Lock(); err != nil {
			t.Fatal(err)
		}
		if err := s.Unlock(aLogInFor("ann"), "not the secret"); !errors.Is(err, ErrWrongSecret) {
			t.Fatalf("a wrong secret: %v", err)
		}
		if err := s.Unlock(aLogInFor("ann"), secret); err != nil {
			t.Fatalf("the log-in with the secret: %v", err)
		}
		everythingOpens(t, dir)
	}
	inAndOut("first secret")
	inAndOut("first secret") // the gate copy, moved at the first log-in, still holds the key it held
	if err := s.ChangeSecret("first secret", "second secret"); err != nil {
		t.Fatal(err)
	}
	everythingOpens(t, dir)
	s = startedAs(t, dir, "ann")
	everythingOpens(t, dir)
	inAndOut("second secret")
	if rec := theRecordOnDisk(t, dir); rec["id"] != "ann" || rec["profile"] != "data" || rec["secret"] == nil {
		t.Fatalf("the record after a change of the secret: %v", rec)
	}
}

// Two profiles of one device, both made by an earlier core and so under one
// shared key, each end under a key of its own, whichever starts first.
func TestTwoProfilesThatSharedAKeyEachGetTheirOwnInEitherOrder(t *testing.T) {
	for _, order := range [][]string{{"ann", "ben"}, {"ben", "ann"}} {
		hw := aPhone(t)
		root := t.TempDir()
		dirs := map[string]string{
			"ann": aProfileAsAnEarlierCoreLeftIt(t, hw, root, "ann", "", true),
			"ben": aProfileAsAnEarlierCoreLeftIt(t, hw, root, "ben", "", true),
		}
		for _, id := range order {
			s := startedAs(t, dirs[id], id)
			if err := s.Lock(); err != nil {
				t.Fatal(err)
			}
			if err := s.Unlock(aLogInFor(id), ""); err != nil {
				t.Fatal(err)
			}
			everythingOpens(t, dirs[id])
		}
		for _, id := range order {
			for what, name := range theKeysNamed(t, dirs[id]) {
				if name != theNameNow(id) {
					t.Fatalf("%s of %s is under %q", what, id, name)
				}
			}
			startedAs(t, dirs[id], id)
			everythingOpens(t, dirs[id])
		}
		if theNameNow("ann") == theNameNow("ben") {
			t.Fatal("two profiles have one key name")
		}
		drop(dirs["ann"])
		drop(dirs["ben"])
	}
}

// A profile whose own hardware key cannot be made is not moved and is not
// locked out: it logs out and in, changes its secret, finishes a change a crash
// cut short, and everything it writes is wrapped, under the key it was under.
func TestAProfileWhoseOwnKeyCannotBeMadeStillLogsInAndIsNeverUnwrapped(t *testing.T) {
	hw := aPhone(t)
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
	hw.breakTheKey(theNameNow("ann"))
	before := theKeysNamed(t, dir)
	s := startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatal("not open")
	}
	same := func(when string) {
		t.Helper()
		after := theKeysNamed(t, dir) // fails on anything unwrapped
		for what, name := range before {
			if after[what] != name {
				t.Fatalf("%s: %s went from %q to %q", when, what, name, after[what])
			}
		}
		everythingOpens(t, dir)
	}
	same("after the start")
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
		t.Fatalf("the log-in: %v", err)
	}
	same("after a log-in")
	if err := s.ChangeSecret("", "a secret"); err != nil {
		t.Fatalf("the change of the secret: %v", err)
	}
	same("after a change of the secret")

	// A change cut short by a crash, finished at the next start with nothing open.
	afterStep = func(step string) error {
		if step == "journalled" {
			return errors.New("crash")
		}
		return nil
	}
	if err := s.ChangeSecret("a secret", "another secret"); err == nil {
		t.Fatal("the crash did not happen")
	}
	afterStep = nil
	s = startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatal("not open after the change was finished")
	}
	same("after a change finished at a start")
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("ann"), "another secret"); err != nil {
		t.Fatalf("the log-in with the new secret: %v", err)
	}
	same("at the end")
}

// A new profile has no key it was under before. Where its own cannot be made its
// gate key is not written at all.
func TestANewProfileWhoseOwnKeyCannotBeMadeIsNotFounded(t *testing.T) {
	hw := aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "new", "data")
	hw.breakTheKey(theNameNow("new"))
	s := NewSession(OpenProfileOnceCalled(dir, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); !errors.Is(err, ErrHardwareLayerMissing) {
		t.Fatalf("founding: %v", err)
	}
	for _, f := range []string{gateCopyFile, deviceHeldFile, recordFile} {
		if _, err := os.Stat(filepath.Join(dir, gateDirName, f)); !os.IsNotExist(err) {
			t.Fatalf("%s was written: %v", f, err)
		}
	}
}

// Where the platform names no key per profile, a profile's own key is the
// platform's as it comes: a new profile is founded under it, nothing a profile
// holds is moved to it, and the move happens at the first start after the
// platform names keys.
func TestWhereThePlatformNamesNoKeyNothingMovesUntilItDoes(t *testing.T) {
	hw := aPhone(t)
	hw.noNames = true
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
	for what, name := range theKeysNamed(t, dir) {
		if name != "" {
			t.Fatalf("%s names the key %q on a platform that names none", what, name)
		}
	}
	s := startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatal("not open")
	}
	for what, name := range theKeysNamed(t, dir) {
		if name != "" {
			t.Fatalf("%s moved to %q", what, name)
		}
	}
	everythingOpens(t, dir)

	// A new profile there is founded, wrapped, under the platform's key.
	fresh := filepath.Join(t.TempDir(), "profiles", "new", "data")
	n := NewSession(OpenProfileOnceCalled(fresh, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(fresh) })
	if err := n.Found(); err != nil {
		t.Fatalf("founding where no key is named: %v", err)
	}
	if got := theKeysNamed(t, fresh)["gate copy"]; got != "" {
		t.Fatalf("the new profile's gate copy names %q", got)
	}

	// The platform names keys from now on.
	hw.mu.Lock()
	hw.noNames = false
	hw.mu.Unlock()
	s = startedAs(t, dir, "ann")
	for what, name := range theKeysNamed(t, dir) {
		if what != "gate copy" && name != theNameNow("ann") {
			t.Fatalf("after the platform names keys %s is under %q", what, name)
		}
	}
	everythingOpens(t, dir)
}

// Nothing is made or written when nothing needs to move, and nothing is written
// when the profile's own key does not pass its test.
func TestNoKeyIsMadeWhenNothingNeedsToMove(t *testing.T) {
	hw := aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "new", "data")
	s := NewSession(OpenProfileOnceCalled(dir, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes); err != nil {
		t.Fatal(err)
	}
	hw.mu.Lock()
	made := hw.wraps[theNameNow("new")]
	hw.mu.Unlock()
	s = startedAs(t, dir, "new")
	hw.mu.Lock()
	defer hw.mu.Unlock()
	if hw.wraps[theNameNow("new")] != made {
		t.Fatalf("a start with nothing to move wrapped %d times under the profile's key", hw.wraps[theNameNow("new")]-made)
	}
}

// THE RECORD. One rule for every record: the name it is bound to is the
// profile's id or a name the profile was once called.
func TestWhichGateRecordsAreThisProfiles(t *testing.T) {
	created := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, c := range []struct {
		name    string
		onDisk  record
		id      string
		earlier []string
		ok      bool
		label   string
	}{
		{"made before, called data", record{V: 1, Profile: "data"}, "ann", []string{"data"}, true, "data"},
		{"made before, the id was passed", record{V: 1, Profile: "data"}, "ann", []string{"ann", "data", "data"}, true, "data"},
		{"made before, under the directory's name", record{V: 1, Profile: "my-agent"}, "my-agent", nil, true, "my-agent"},
		{"made before, under a name as it was then given", record{V: 1, Profile: "."}, "home", []string{"."}, true, "."},
		{"bound already", record{V: 2, Profile: "data", ID: "ann"}, "ann", []string{"data"}, true, "data"},
		{"made now", record{V: 2, Profile: "ann", ID: "ann"}, "ann", []string{"data"}, true, "ann"},
		{"a single directory later moved under profiles", record{V: 2, Profile: "data", ID: "data"}, "ann", []string{"data"}, true, "data"},
		{"somebody else's, made before", record{V: 1, Profile: "ben"}, "ann", []string{"data"}, false, ""},
		{"somebody else's, bound", record{V: 2, Profile: "data", ID: "ben"}, "ann", []string{"data"}, false, ""},
		{"no label", record{V: 2, ID: "ann"}, "ann", []string{"data"}, false, ""},
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, gateDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		c.onDisk.Created = created
		c.onDisk.Secret = &secretRecord{Salt: "c2FsdA==", Check: "check", Time: 1, MemKB: 8, Par: 1}
		raw, _ := json.Marshal(c.onDisk)
		path := filepath.Join(dir, gateDirName, recordFile)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		p := OpenProfileOnceCalled(dir, c.id, c.earlier...)
		r, err := p.readRecord()
		if (err == nil) != c.ok {
			t.Fatalf("%s: accepted %v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
		if err := p.bindTheRecord(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		after, _ := os.ReadFile(path)
		if !c.ok {
			if !bytes.Equal(after, raw) {
				t.Fatalf("%s: a record that is not this profile's was rewritten", c.name)
			}
			continue
		}
		if r.Profile != c.label {
			t.Fatalf("%s: the label is %q, want %q", c.name, r.Profile, c.label)
		}
		var now record
		if err := json.Unmarshal(after, &now); err != nil {
			t.Fatal(err)
		}
		if now.V != 2 || now.ID != c.id || now.Profile != c.label || !now.Created.Equal(created) ||
			now.Secret == nil || *now.Secret != *c.onDisk.Secret {
			t.Fatalf("%s: the record after binding: %s", c.name, after)
		}
	}
}

// THE RECORD IS GONE. A logged-in profile whose gate record was deleted still
// opens, as it always did, and what it then seals is sealed under the name the
// rest of it is sealed under. The record is not made again from that, and a
// log-in or a change of the secret, which need the record, are refused and
// write nothing.
func TestALoggedInProfileWithNoRecordOpensUnderTheNameItWasSealedUnder(t *testing.T) {
	for _, secret := range []string{"", "a secret"} {
		hw := aPhone(t)
		dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", secret, true)
		recordPath := filepath.Join(dir, gateDirName, recordFile)
		if err := os.Remove(recordPath); err != nil {
			t.Fatal(err)
		}
		s := startedAs(t, dir, "ann")
		if s.State() != StateOpen {
			t.Fatalf("secret %q: a logged-in profile with no record is %s", secret, s.State())
		}
		everythingOpens(t, dir)
		// A seal made now is under the same name as the rest.
		if err := secureenclave.ReplaceRecoveryPhrase(dir, thePhraseMovedTo); err != nil {
			t.Fatal(err)
		}
		gk, err := s.Key()
		if err != nil {
			t.Fatal(err)
		}
		if found, opened := secureenclave.SomethingSealedUnderTheGateOpensWith(dir,
			func(b []byte) ([]byte, error) { return Open(gk, "ann", b) }); !found || opened {
			t.Fatalf("secret %q: something this profile holds is sealed under its id", secret)
		}
		if got, err := secureenclave.LoadRecoveryPhrase(dir); err != nil || !bytes.Equal(got, thePhraseMovedTo) {
			t.Fatalf("the phrase written with no record: %v", err)
		}
		if err := s.ChangeSecret(secret, "another"); err == nil {
			t.Fatalf("secret %q: the secret was changed with no record", secret)
		}
		s = startedAs(t, dir, "ann")
		if s.State() != StateOpen {
			t.Fatal("not open after a second start")
		}
		if err := s.Lock(); err != nil {
			t.Fatal(err)
		}
		if err := s.Unlock(aLogInFor("ann"), secret); err == nil {
			t.Fatalf("secret %q: a log-in passed with no record", secret)
		}
		if _, err := os.Stat(recordPath); !os.IsNotExist(err) {
			t.Fatalf("secret %q: a record was written from what was found: %v", secret, err)
		}
		if _, err := os.Stat(filepath.Join(dir, gateDirName, changeJournalFile)); !os.IsNotExist(err) {
			t.Fatalf("secret %q: a change was begun with no record", secret)
		}
		drop(dir)
	}
}

// The same for a profile made now, whose label is its id.
func TestAProfileMadeNowWithNoRecordOpensUnderItsID(t *testing.T) {
	aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "new", "data")
	s := NewSession(OpenProfileOnceCalled(dir, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, gateDirName, recordFile)); err != nil {
		t.Fatal(err)
	}
	s = startedAs(t, dir, "new")
	if got, err := secureenclave.LoadRootSeed(dir); s.State() != StateOpen || err != nil || !bytes.Equal(got, theSeedOf64Bytes) {
		t.Fatalf("state %s, seed: %v", s.State(), err)
	}
}

// What an earlier run of the same process left in memory is not trusted: a
// profile that is logged out on disk is locked after a start.
func TestAStartNeverTrustsWhatAnEarlierRunLeftInMemory(t *testing.T) {
	aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "new", "data")
	s := NewSession(OpenProfileOnceCalled(dir, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); err != nil {
		t.Fatal(err)
	}
	// The core is stopped while open (its key is still in memory), and the
	// profile is logged out on disk before the next start in this process.
	if err := os.Remove(filepath.Join(dir, gateDirName, deviceHeldFile)); err != nil {
		t.Fatal(err)
	}
	s = startedAs(t, dir, "new")
	if s.State() != StateLocked {
		t.Fatalf("a logged-out profile is %s after a start in the same process", s.State())
	}
}

// A core told one profile in another's directory serves neither and writes
// nothing there; started again with names that agree, the profile opens.
func TestADirectoryThisCoreMustNotServeIsLockedAndUntouched(t *testing.T) {
	hw := aPhone(t)
	dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
	snapshot := func() map[string]string {
		out := map[string]string{}
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				b, _ := os.ReadFile(path)
				out[path] = string(b)
			}
			return nil
		})
		return out
	}
	before := snapshot()
	s := NewRefusingSession(dir, errors.New("started for one profile in another's directory"))
	if s.State() != StateLocked {
		t.Fatalf("state %s", s.State())
	}
	if err := s.Reopen(); err == nil {
		t.Fatal("reopened")
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err == nil {
		t.Fatal("unlocked")
	}
	if err := s.Found(); err == nil {
		t.Fatal("founded")
	}
	if err := s.Lock(); err == nil {
		t.Fatal("a log-out ran")
	}
	if err := s.ChangeSecret("", "x"); err == nil {
		t.Fatal("the secret was changed")
	}
	if _, err := secureenclave.LoadRootSeed(dir); !errors.Is(err, secureenclave.ErrIdentityLocked) {
		t.Fatalf("the seed layer answered: %v", err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes); err == nil {
		t.Fatal("a seed was stored")
	}
	after := snapshot()
	if len(after) != len(before) {
		t.Fatalf("files changed: %d then %d", len(before), len(after))
	}
	for path, was := range before {
		if after[path] != was {
			t.Fatalf("%s was written", path)
		}
	}
	// An empty directory is refused the same way, and nothing is founded in it.
	empty := filepath.Join(t.TempDir(), "profiles", "new", "data")
	e := NewRefusingSession(empty, errors.New("the same"))
	if e.State() != StateLocked {
		t.Fatalf("an empty refused directory is %s", e.State())
	}
	if _, err := secureenclave.StoreIdentityRootSeed(empty, theSeedOf64Bytes); err == nil {
		t.Fatal("a seed was stored with no gate")
	}
	// Started again as itself.
	s = startedAs(t, dir, "ann")
	if s.State() != StateOpen {
		t.Fatalf("after the names agree: %s", s.State())
	}
	everythingOpens(t, dir)
}

// GOING BACK TO AN EARLIER BUILD. An earlier core calls every profile "data":
// it accepts a record whose profile is "data" and opens a copy held for "data".
// A profile it made, moved by this build, it still opens and logs in. A profile
// this build made it refuses, and writes nothing.
func TestAnEarlierBuildStillReadsAProfileItMade(t *testing.T) {
	anEarlierBuildAccepts := func(dir string) (record, copies bool) {
		var rec struct {
			Profile string `json:"profile"`
		}
		raw, _ := os.ReadFile(filepath.Join(dir, gateDirName, recordFile))
		record = json.Unmarshal(raw, &rec) == nil && rec.Profile == "data"
		copies = true
		for file, use := range map[string]string{gateCopyFile: useGateCopy, deviceHeldFile: useDeviceHeld} {
			held, _ := os.ReadFile(filepath.Join(dir, gateDirName, file))
			if k, _, err := secureenclave.OpenKeyHeldUnderTheWrapper(use+":data", held); err != nil || len(k) != KeyLen {
				copies = false
			}
		}
		return record, copies
	}
	hw := aPhone(t)
	moved := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
	s := startedAs(t, moved, "ann")
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
		t.Fatal(err)
	}
	if rec, copies := anEarlierBuildAccepts(moved); !rec || !copies {
		t.Fatalf("an earlier build over a moved profile: record %v, copies %v", rec, copies)
	}
	fresh := filepath.Join(t.TempDir(), "profiles", "new", "data")
	n := NewSession(OpenProfileOnceCalled(fresh, "new", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(fresh) })
	if err := n.Found(); err != nil {
		t.Fatal(err)
	}
	if rec, copies := anEarlierBuildAccepts(fresh); rec || copies {
		t.Fatalf("an earlier build over a profile made now: record %v, copies %v", rec, copies)
	}
}

// A DIRECTORY WHOSE RECORD IS ANOTHER PROFILE'S. For a profile made before it
// was called by its id, the record's id is the one thing that says whose the
// gate is. A core started as another profile on such a directory opens nothing,
// moves nothing and writes nothing there, logged in or logged out; started as
// the profile the record names, it opens.
func TestADirectoryWhoseRecordIsAnotherProfilesIsNotOpenedOrMoved(t *testing.T) {
	for _, loggedIn := range []bool{true, false} {
		hw := aPhone(t)
		dir := aProfileAsAnEarlierCoreLeftIt(t, hw, t.TempDir(), "ann", "", true)
		s := startedAs(t, dir, "ann") // the record now names ann
		if !loggedIn {
			if err := s.Lock(); err != nil {
				t.Fatal(err)
			}
		}
		drop(dir)
		snapshot := func() map[string]string {
			out := map[string]string{}
			_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
				if err == nil && !info.IsDir() {
					b, _ := os.ReadFile(path)
					out[path] = string(b)
				}
				return nil
			})
			return out
		}
		before := snapshot()

		ben := NewSession(OpenProfileOnceCalled(dir, "ben", "data"), &Gate{Mode: ModePhone})
		if err := ben.Reopen(); !errors.Is(err, ErrRecordIsAnothers) {
			t.Fatalf("logged in %v: a start as another profile: %v", loggedIn, err)
		}
		if ben.State() != StateLocked {
			t.Fatalf("logged in %v: another profile's directory is %s", loggedIn, ben.State())
		}
		if _, err := secureenclave.LoadRootSeed(dir); !errors.Is(err, secureenclave.ErrIdentityLocked) {
			t.Fatalf("logged in %v: the seed of another profile's directory: %v", loggedIn, err)
		}
		if err := ben.Unlock(aLogInFor("ben"), ""); err == nil {
			t.Fatalf("logged in %v: logged in as another profile", loggedIn)
		}
		if err := ben.ChangeSecret("", "x"); err == nil {
			t.Fatalf("logged in %v: the secret was changed as another profile", loggedIn)
		}
		if err := ben.Lock(); err == nil {
			t.Fatalf("logged in %v: another profile was logged out", loggedIn)
		}
		// The profile's own moves refuse too, asked without a session.
		if _, err := ben.P.ReadDeviceHeld(); err == nil {
			t.Fatalf("the device-held copy of another profile was read: %v", err)
		}
		if _, err := ben.G.Release(aLogInFor("ben"), ""); !errors.Is(err, ErrRecordIsAnothers) {
			t.Fatalf("a release in another profile's directory: %v", err)
		}
		after := snapshot()
		if len(after) != len(before) {
			for path := range after {
				if _, was := before[path]; !was {
					t.Errorf("new file %s", path)
				}
			}
			t.Fatalf("logged in %v: files went from %d to %d", loggedIn, len(before), len(after))
		}
		for path, was := range before {
			if after[path] != was {
				t.Fatalf("logged in %v: %s was written", loggedIn, path)
			}
		}
		drop(dir)

		s = startedAs(t, dir, "ann")
		if loggedIn {
			if s.State() != StateOpen {
				t.Fatalf("started again as itself: %s", s.State())
			}
		} else if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
			t.Fatal(err)
		}
		everythingOpens(t, dir)
		drop(dir)
	}
}

// THE SAME ORDER, OVER FILES AN EARLIER CORE WROTE. The profiles in testdata
// were written by the core as it was before a profile was called by its id, not
// by this one told to write as that one did. Started here, each is called by
// its id, moves to a hardware key of its own and opens to the same bytes.
func TestProfilesAnEarlierCoreWroteOpenAndMove(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	t.Cleanup(Install())
	root := t.TempDir()
	written := filepath.Join("testdata", "profiles-written-before-a-profile-was-called-by-its-id")
	place := func(id string) string {
		t.Helper()
		dir := filepath.Join(root, "profiles", id, "data")
		err := filepath.Walk(filepath.Join(written, id), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(filepath.Join(written, id), path)
			rel = strings.TrimSuffix(rel, ".fixture")
			if filepath.ToSlash(rel) == "backup/credentials_master.key" {
				rel = theCredentialKeyFile // the name these tests register it under
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			to := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				return err
			}
			return os.WriteFile(to, b, 0o600)
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { drop(dir) })
		return dir
	}
	movedAll := func(dir, id string, butTheGateCopy bool) {
		t.Helper()
		own := secureenclave.TheProfilesOwnKeyName(dir, id)
		if own == "" {
			t.Fatal("this test's hardware names no key for a profile")
		}
		for what, name := range theKeysNamed(t, dir) {
			if what == "gate copy" && butTheGateCopy {
				if name == own {
					t.Fatalf("the gate copy of %s moved before a log-in", id)
				}
				continue
			}
			if name != own {
				t.Fatalf("%s of %s is under %q, want %q", what, id, name, own)
			}
		}
	}

	// Logged in, no secret.
	ann := place("ann")
	if rec := theRecordOnDisk(t, ann); rec["profile"] != "data" || rec["id"] != nil || rec["v"] != float64(1) {
		t.Fatalf("the record as it was written: %v", rec)
	}
	s := startedAs(t, ann, "ann")
	if s.State() != StateOpen {
		t.Fatalf("ann is %s", s.State())
	}
	everythingOpens(t, ann)
	movedAll(ann, "ann", true)
	if rec := theRecordOnDisk(t, ann); rec["profile"] != "data" || rec["id"] != "ann" {
		t.Fatalf("ann's record: %v", rec)
	}
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("ann"), ""); err != nil {
		t.Fatal(err)
	}
	everythingOpens(t, ann)
	movedAll(ann, "ann", false)

	// Logged out, with a secret.
	dee := place("dee")
	s = startedAs(t, dee, "dee")
	if s.State() != StateLocked {
		t.Fatalf("dee is %s", s.State())
	}
	movedAll(dee, "dee", true)
	if err := s.Unlock(aLogInFor("dee"), "not the secret"); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("a wrong secret: %v", err)
	}
	if err := s.Unlock(aLogInFor("dee"), "first-secret"); err != nil {
		t.Fatal(err)
	}
	everythingOpens(t, dee)
	movedAll(dee, "dee", false)
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(aLogInFor("dee"), "first-secret"); err != nil {
		t.Fatalf("the second log-in: %v", err)
	}
	everythingOpens(t, dee)
	if secureenclave.TheProfilesOwnKeyName(ann, "ann") == secureenclave.TheProfilesOwnKeyName(dee, "dee") {
		t.Fatal("two profiles have one key name")
	}
}

// A record changed under a running core does not by itself keep the identity
// open: with no change of the secret unfinished, the profile this run opened is
// still logged out when its person asks, and then stays locked. A record that names no profile at all is a damaged record,
// and a logged-in profile with one reopens as it does with none.
func TestAnOpenProfileIsLoggedOutWhateverItsRecordSaysNow(t *testing.T) {
	aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "ann", "data")
	s := NewSession(OpenProfileOnceCalled(dir, "ann", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(dir, gateDirName, recordFile)
	was, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}

	// The record names nothing: damaged, so the profile reopens.
	if err := os.WriteFile(recordPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	s = startedAs(t, dir, "ann")
	if got, err := secureenclave.LoadRootSeed(dir); s.State() != StateOpen || err != nil || !bytes.Equal(got, theSeedOf64Bytes) {
		t.Fatalf("with a record that names nothing: %s, %v", s.State(), err)
	}

	// The record is made another profile's while the core runs.
	var rec map[string]any
	if err := json.Unmarshal(was, &rec); err != nil {
		t.Fatal(err)
	}
	rec["id"] = "ben"
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(recordPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Lock(); err != nil {
		t.Fatalf("the log-out of an open profile: %v", err)
	}
	if s.State() != StateLocked {
		t.Fatalf("after the log-out: %s", s.State())
	}
	if _, err := os.Stat(filepath.Join(dir, gateDirName, deviceHeldFile)); !os.IsNotExist(err) {
		t.Fatalf("the device-held copy is still there: %v", err)
	}
	if _, err := secureenclave.LoadRootSeed(dir); !errors.Is(err, secureenclave.ErrIdentityLocked) {
		t.Fatalf("the seed after the log-out: %v", err)
	}
	if err := s.Unlock(aLogInFor("ann"), ""); !errors.Is(err, ErrRecordIsAnothers) {
		t.Fatalf("a log-in over a record that is another profile's: %v", err)
	}
}

// With a change of the identity secret cut short AND the record changed under
// the running core, the log-out is refused and says so: the change cannot be
// finished with that record, and a log-out never leaves an unfinished change
// behind. Nothing is lost by it: with the record put back, the next start
// finishes the change and the profile opens to the same seed.
func TestALogOutIsRefusedAndSaysSoWhileAChangeCannotBeFinished(t *testing.T) {
	aPhone(t)
	dir := filepath.Join(t.TempDir(), "profiles", "ann", "data")
	s := NewSession(OpenProfileOnceCalled(dir, "ann", "data"), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dir) })
	if err := s.Found(); err != nil {
		t.Fatal(err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(dir, theSeedOf64Bytes); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(dir, gateDirName, recordFile)
	was, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	afterStep = func(step string) error {
		if step == "journalled" {
			return errors.New("the write failed")
		}
		return nil
	}
	if err := s.ChangeSecret("", "a secret"); err == nil {
		t.Fatal("the change was not cut short")
	}
	afterStep = nil
	var rec map[string]any
	if err := json.Unmarshal(was, &rec); err != nil {
		t.Fatal(err)
	}
	rec["id"] = "ben"
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(recordPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Lock(); !errors.Is(err, ErrNotLoggedOut) {
		t.Fatalf("the log-out: %v", err)
	}
	if s.State() != StateOpen {
		t.Fatalf("after a refused log-out the state is %s", s.State())
	}
	// The record is put back, and the core starts again.
	if err := os.WriteFile(recordPath, was, 0o600); err != nil {
		t.Fatal(err)
	}
	s = startedAs(t, dir, "ann")
	if got, err := secureenclave.LoadRootSeed(dir); s.State() != StateOpen || err != nil || !bytes.Equal(got, theSeedOf64Bytes) {
		t.Fatalf("after the record is put back: %s, %v", s.State(), err)
	}
	if err := s.Lock(); err != nil {
		t.Fatalf("the log-out once the change is finished: %v", err)
	}
	if err := s.Unlock(aLogInFor("ann"), "a secret"); err != nil {
		t.Fatalf("the log-in with the new secret: %v", err)
	}
}
