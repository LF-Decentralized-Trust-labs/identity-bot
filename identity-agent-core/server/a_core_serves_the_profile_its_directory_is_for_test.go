package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// aPhoneCoreAt is a phone-role core started the way an Identity Agent app on a phone starts one:
// with a data directory and, unless given, no profile id.
func aPhoneCoreAt(t *testing.T, dataDir, profileID string) (*CoreServer, http.Handler) {
	t.Helper()
	defer func(prev string) { thisPlatformGOOS = prev }(thisPlatformGOOS)
	thisPlatformGOOS = "ios"
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.LocalOwnerSecret = testOwnerSecret
	cfg.ProfileID = profileID
	cfg.DeviceKind = devicekind.PersonsDevice
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	t.Cleanup(s.Stop)
	return s, s.buildRouter()
}

// whatIsKeptIn is every file under a directory and its bytes, but for two that
// SQLite makes whenever a database is opened, even to read it: the shared
// memory file, an index that holds no data, and a write-ahead log nothing has
// been written to. A write to the database is in the log or in the database.
func whatIsKeptIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || strings.HasSuffix(path, "-shm") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil || len(b) == 0 && strings.HasSuffix(path, "-wal") {
			return err
		}
		out[path] = string(b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// nothingWasWrittenIn fails if what a directory keeps is not what it kept
// before. Any other core on the directory is stopped before the first look, so
// that what is found was done by the core under test.
func nothingWasWrittenIn(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	after := whatIsKeptIn(t, dir)
	for path, is := range after {
		if was, there := before[path]; !there || was != is {
			t.Errorf("%s was written", path)
		}
	}
	for path := range before {
		if _, there := after[path]; !there {
			t.Errorf("%s was removed", path)
		}
	}
}

func theKeyAHeldCopyNames(t *testing.T, dataDir, file string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "gate", file))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Wrap    string `json:"wrap"`
		WrapKey string `json:"wrap_key"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Wrap == "" || env.Wrap == "none" {
		t.Fatalf("%s is not wrapped: %s", file, raw)
	}
	return env.WrapKey
}

// TWO PROFILES OF ONE DEVICE ARE TWO PROFILES. An Identity Agent app on a phone
// or a computer keeps each profile at
// <root>/profiles/<id>/data and starts a core on that directory. Each core calls
// its profile by that id: the lock says so, the gate record says so, and the
// two gate keys rest under two hardware keys.
func TestTwoProfilesOfOneDeviceHaveTwoNamesAndTwoHardwareKeys(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	root := t.TempDir()
	ann, ben := filepath.Join(root, "profiles", "ann", "data"), filepath.Join(root, "profiles", "ben", "data")
	_, hAnn := aPhoneCoreAt(t, ann, "")
	_, hBen := aPhoneCoreAt(t, ben, "")
	if a, b := stateOf(t, hAnn), stateOf(t, hBen); a.Profile != "ann" || b.Profile != "ben" || a.State != "open" || b.State != "open" {
		t.Fatalf("the two profiles are called %q (%s) and %q (%s)", a.Profile, a.State, b.Profile, b.State)
	}
	for _, file := range []string{"gate-copy.key", "device-held.key"} {
		a, b := theKeyAHeldCopyNames(t, ann, file), theKeyAHeldCopyNames(t, ben, file)
		if a == "" || b == "" || a == b {
			t.Fatalf("%s of the two profiles is under the hardware keys %q and %q", file, a, b)
		}
	}
	for dir, id := range map[string]string{ann: "ann", ben: "ben"} {
		raw, err := os.ReadFile(filepath.Join(dir, "gate", "gate.json"))
		if err != nil {
			t.Fatal(err)
		}
		var rec struct{ Profile, ID string }
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID != id || rec.Profile != id {
			t.Fatalf("the gate record of %s: %s", id, raw)
		}
	}
	// A log-in result for one is not a log-in for the other.
	if w := askTheLock(t, hAnn, http.MethodPost, "/api/lock/lock", "", true); w.Code != 200 {
		t.Fatalf("log out: %d", w.Code)
	}
	logIn := func(profile string) string {
		theNonce++
		b, _ := json.Marshal(map[string]any{
			"profile": profile, "level": authprovider.LevelVerified, "score": 80,
			"at": time.Now().UTC().Format(time.RFC3339), "nonce": strings.Repeat("y", 16) + time.Now().Format("150405.000000") + string(rune('a'+theNonce%26)),
		})
		return string(b)
	}
	if w := askTheLock(t, hAnn, http.MethodPost, "/api/lock/unlock", logIn("ben"), true); w.Code != http.StatusBadRequest {
		t.Fatalf("a result for the other profile: %d %s", w.Code, w.Body.String())
	}
	if w := askTheLock(t, hAnn, http.MethodPost, "/api/lock/unlock", logIn("ann"), true); w.Code != 200 {
		t.Fatalf("a result for this profile: %d %s", w.Code, w.Body.String())
	}
}

// Which profile a core serves, from what it is started with.
func TestWhichProfileACoreServes(t *testing.T) {
	root := t.TempDir()
	in := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	for _, c := range []struct {
		name, dataDir, given, id string
		refused                  bool
		earlier                  []string
	}{
		{"where a profile is kept", in("profiles", "ann", "data"), "", "ann", false, []string{"data"}},
		{"the same with a trailing separator", in("profiles", "ann", "data") + string(filepath.Separator), "", "ann", false, []string{"data"}},
		{"the same, not cleaned", in("profiles", "ann", "x", "..", "data"), "", "ann", false, []string{"data"}},
		{"the id given, and the directory agrees", in("profiles", "ann", "data"), "ann", "ann", false, []string{"ann", "data"}},
		{"the id given, in another profile's directory", in("profiles", "ann", "data"), "ben", "", true, nil},
		{"a single directory", in("data"), "", "data", false, []string{"data"}},
		{"a directory of another name", in("my-agent"), "", "my-agent", false, []string{"my-agent"}},
		{"the id given for a directory of another name", in("my-agent"), "box", "box", false, []string{"box", "my-agent"}},
		{"profiles, but not data", in("profiles", "ann", "store"), "", "store", false, []string{"store"}},
	} {
		cfg := DefaultConfig()
		cfg.DataDir, cfg.ProfileID = c.dataDir, c.given
		id, earlier, err := theProfileThisCoreServes(cfg)
		if (err != nil) != c.refused || id != c.id {
			t.Fatalf("%s: id %q, %v", c.name, id, err)
		}
		for _, want := range c.earlier {
			found := false
			for _, got := range earlier {
				found = found || got == want
			}
			if !found {
				t.Fatalf("%s: the earlier names %q lack %q", c.name, earlier, want)
			}
		}
	}
	// A relative directory is read from where the process stands.
	t.Chdir(in())
	if err := os.MkdirAll(in("profiles", "ann", "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join("profiles", "ann", "data")
	if id, _, err := theProfileThisCoreServes(cfg); err != nil || id != "ann" {
		t.Fatalf("a relative directory: %q, %v", id, err)
	}
	t.Chdir(in("profiles", "ann", "data"))
	cfg.DataDir = "."
	id, earlier, err := theProfileThisCoreServes(cfg)
	if err != nil || id != "ann" || earlier[1] != "." {
		t.Fatalf("the directory given as %q: %q, %q, %v", cfg.DataDir, id, earlier, err)
	}
}

// A core told one profile in another's directory serves nothing, unlocks
// nothing, founds nothing, and changes nothing the directory keeps; started
// again with names that agree, the profile opens.
func TestACoreToldOneProfileInAnothersDirectoryServesNothing(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	root := t.TempDir()
	dir := filepath.Join(root, "profiles", "ann", "data")
	first, h := aPhoneCoreAt(t, dir, "")
	if st := stateOf(t, h); st.State != "open" {
		t.Fatalf("%+v", st)
	}
	first.Stop()
	before := whatIsKeptIn(t, dir)

	_, wrong := aPhoneCoreAt(t, dir, "ben")
	st := stateOf(t, wrong)
	if st.State != "locked" || !strings.Contains(st.Statement, "not served") {
		t.Fatalf("%+v", st)
	}
	if w := askTheLock(t, wrong, http.MethodGet, "/api/identity", "", true); w.Code != http.StatusLocked {
		t.Fatalf("a route of a core that serves nothing: %d", w.Code)
	}
	for _, as := range []string{"ann", "ben"} {
		body, _ := json.Marshal(map[string]any{"profile": as, "level": authprovider.LevelVerified, "score": 80,
			"at": time.Now().UTC().Format(time.RFC3339), "nonce": strings.Repeat("x", 20) + as})
		if w := askTheLock(t, wrong, http.MethodPost, "/api/lock/unlock", string(body), true); w.Code == 200 {
			t.Fatalf("unlocked as %s", as)
		}
	}
	if w := askTheLock(t, wrong, http.MethodPost, "/api/lock/lock", "", true); w.Code != 200 {
		t.Fatalf("a log-out asked of it: %d", w.Code)
	}
	if w := askTheLock(t, wrong, http.MethodPut, "/api/lock/secret", `{"new":"x"}`, true); w.Code == 200 {
		t.Fatal("a secret was set")
	}
	nothingWasWrittenIn(t, dir, before)

	// The same for a directory nothing was ever made in: nothing is founded.
	empty := filepath.Join(root, "profiles", "cat", "data")
	_, e := aPhoneCoreAt(t, empty, "dan")
	if st := stateOf(t, e); st.State != "locked" {
		t.Fatalf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(empty, "gate")); !os.IsNotExist(err) {
		t.Fatalf("a gate was made: %v", err)
	}
	if _, err := secureenclave.StoreIdentityRootSeed(empty, make([]byte, 32)); err == nil {
		t.Fatal("a seed was stored under no gate")
	}

	_, right := aPhoneCoreAt(t, dir, "ann")
	if st := stateOf(t, right); st.State != "open" || st.Profile != "ann" {
		t.Fatalf("started as itself: %+v", st)
	}
}

// THE GATE RECORD, THROUGH THE LOCK'S ROUTES. A record written before records
// carried an id (version 1, the profile called "data") is this profile's: the
// core started on it opens, and its person logs out and in. A record whose id
// names another profile is not: the core started on it stays locked, a log-in
// naming either profile is refused, and nothing in the directory is written.
func TestARecordWithNoIDLogsInAndOneNamingAnotherProfileIsRefused(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	dir := filepath.Join(t.TempDir(), "profiles", "ann", "data")
	first, h := aPhoneCoreAt(t, dir, "")
	if st := stateOf(t, h); st.State != "open" {
		t.Fatalf("%+v", st)
	}
	recordPath := filepath.Join(dir, "gate", "gate.json")
	rewrite := func(change func(map[string]any)) {
		t.Helper()
		raw, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		change(rec)
		raw, _ = json.Marshal(rec)
		if err := os.WriteFile(recordPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logIn := func(profile string) string {
		theNonce++
		b, _ := json.Marshal(map[string]any{
			"profile": profile, "level": authprovider.LevelVerified, "score": 80,
			"at": time.Now().UTC().Format(time.RFC3339), "nonce": strings.Repeat("w", 16) + time.Now().Format("150405.000000") + string(rune('a'+theNonce%26)),
		})
		return string(b)
	}

	// The record as it was written before: no id, version 1.
	rewrite(func(rec map[string]any) { delete(rec, "id"); rec["v"] = 1 })
	second, h := aPhoneCoreAt(t, dir, "")
	if st := stateOf(t, h); st.State != "open" || st.Profile != "ann" {
		t.Fatalf("a record with no id: %+v", st)
	}
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/lock", "", true); w.Code != 200 {
		t.Fatalf("log out: %d %s", w.Code, w.Body.String())
	}
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/unlock", logIn("ann"), true); w.Code != 200 {
		t.Fatalf("a log-in over a record that had no id: %d %s", w.Code, w.Body.String())
	}
	if st := stateOf(t, h); st.State != "open" {
		t.Fatalf("%+v", st)
	}

	// The record names another profile.
	rewrite(func(rec map[string]any) { rec["id"] = "ben" })
	first.Stop()
	second.Stop()
	before := whatIsKeptIn(t, dir)
	_, h = aPhoneCoreAt(t, dir, "")
	if st := stateOf(t, h); st.State != "locked" {
		t.Fatalf("a record that names another profile: %+v", st)
	}
	if w := askTheLock(t, h, http.MethodGet, "/api/identity", "", true); w.Code != http.StatusLocked {
		t.Fatalf("a route of it: %d", w.Code)
	}
	for _, as := range []string{"ann", "ben"} {
		if w := askTheLock(t, h, http.MethodPost, "/api/lock/unlock", logIn(as), true); w.Code == 200 {
			t.Fatalf("a log-in as %s passed over a record that names another profile", as)
		}
	}
	if w := askTheLock(t, h, http.MethodPut, "/api/lock/secret", `{"new":"x"}`, true); w.Code == 200 {
		t.Fatal("a secret was set")
	}
	_ = askTheLock(t, h, http.MethodPost, "/api/lock/lock", "", true)
	nothingWasWrittenIn(t, dir, before)
}
