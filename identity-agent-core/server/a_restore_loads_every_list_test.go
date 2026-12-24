package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/backup"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/update"
	"identity-agent-core/vault"
)

// updatesAreKept gives the servers of a test a release key, without which none
// keeps update settings, and no address to fetch from.
func updatesAreKept(t *testing.T) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UPDATE_TRUST_PUBKEY_HEX", hex.EncodeToString(pub))
	t.Setenv("UPDATE_MANIFEST_URL", "http://127.0.0.1:1/none")
}

// aDirectAID is an identifier the direct listener may be told to answer for.
func aDirectAID(n byte) string { return "E" + strings.Repeat(string('A'+rune(n)), 43) }

// makesAnAsset makes an asset through the route.
func makesAnAsset(t *testing.T, s *CoreServer, name, kind string) {
	t.Helper()
	if code, out := callRestore(t, s.buildRouter(), local("POST", "/api/assets", jsonOf(map[string]string{
		"display_name": name, "origin": "https://" + name + ".example", "asset_type": kind,
		"delegation_model": "standalone"}))); code != http.StatusCreated {
		t.Fatalf("make %s: %d %v", name, code, out)
	}
}

// makesOneOfEach adds one entry, named name, to every list but the assets.
func makesOneOfEach(t *testing.T, s *CoreServer, name string, n byte) {
	t.Helper()
	for what, add := range oneOfEach(t, s, name, n) {
		if err := add(); err != nil {
			t.Fatalf("make the %s %s: %v", what, name, err)
		}
	}
}

func oneOfEach(t *testing.T, s *CoreServer, name string, n byte) map[string]func() error {
	t.Helper()
	aid, log, pub := theirKeyLog(t, 1000400+int(n))
	st, h := s.assetHandler.Store, s.loginHandler
	signIn := login.InstalledAppSignIn{SiteAID: name, Key: "k", ApprovedAt: time.Now()}
	return map[string]func() error{
		"member":   func() error { return st.AddMember(asset.AssetMember{AssetID: "an-asset", PairwiseAID: name}) },
		"invite":   func() error { return st.CreateInvite(asset.AssetInvite{AssetID: "an-asset", Token: name}) },
		"employee": func() error { return st.UpsertEmployee(asset.Employee{PairwiseAID: name, Status: "active"}) },
		"website":  func() error { return h.Store.Put(login.SiteRelationship{SiteAID: name, PairwiseAID: "me"}) },
		"program":  func() error { return h.InstalledApps.Put(signIn) },
		"browser":  func() error { return h.BrowserSignIns.Put(signIn) },
		"secret": func() error {
			return s.Vault.SetCredential(name, []string{name + ".example"}, map[string]string{"X": "y"})
		},
		"direct": func() error { return s.allowlistOrNone().Allow(aDirectAID(n)) },
		"ask": func() error {
			return s.withOwnerConsents(func(q *ownerConsentQueue) error {
				q.records[name] = &ownerConsentRecord{ID: name, State: ownerConsentPending, Expires: time.Now().Add(time.Hour)}
				return s.saveOwnerConsentsLocked(q)
			})
		},
		"published key": func() error {
			_, err := s.keyRegistry().put(aid, registeredKey{KeyLog: log, PublicKeyB64: pub})
			return err
		},
		"identifier": func() error { s.rememberMintedPairwise(name, "a-key", nil); return nil },
	}
}

// whatItLists is every list of s, by what it holds. The assets and the sign-ins
// are read through the routes.
func whatItLists(t *testing.T, s *CoreServer) map[string]string {
	t.Helper()
	out := map[string][]string{}
	add := func(list, entry string) { out[list] = append(out[list], entry) }
	r := s.buildRouter()
	for list, path := range map[string]string{"assets": "/api/assets", "programs": "/api/login/installed-apps",
		"browsers": "/api/login/browser-sign-ins"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, local("GET", path, ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		for _, name := range []string{"agent-one", "agent-two", "agent-new", "utility", "old", "new"} {
			if strings.Contains(rec.Body.String(), `"`+name+`"`) {
				add(list, name)
			}
		}
	}
	for _, m := range s.assetHandler.Store.ListMembers("an-asset") {
		add("members", m.PairwiseAID)
	}
	for n, name := range []string{"old", "new"} {
		aid, _, _ := theirKeyLog(t, 1000400+n)
		if _, ok := s.keyRegistry().get(aid); ok {
			add("published", name)
		}
		if _, ok := s.assetHandler.Store.GetInvite(name); ok {
			add("invites", name)
		}
		if _, ok := s.getPairwiseKey(name); ok {
			add("minted", name)
		}
	}
	for _, e := range s.assetHandler.Store.ListEmployees() {
		add("employees", e.PairwiseAID)
	}
	for _, rel := range s.loginHandler.Store.All() {
		add("websites", rel.SiteAID)
	}
	for _, c := range s.Vault.ListServices() {
		add("secrets", c)
	}
	for _, a := range s.allowlistOrNone().List() {
		add("direct", a[1:2])
	}
	if err := s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for id := range q.records {
			add("asks", id)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{}
	for list, entries := range out {
		slices.Sort(entries)
		lists[list] = strings.Join(entries, " ")
	}
	lists["updates"] = s.UpdateService.GetSettings().Channel
	return lists
}

// listsAll fails for every list of s that is not as told: assets, and for the
// others, entries.
func listsAll(t *testing.T, when string, s *CoreServer, assets, entries, direct string) {
	t.Helper()
	got := whatItLists(t, s)
	want := map[string]string{"assets": assets, "direct": direct, "updates": "beta"}
	for _, list := range []string{"programs", "browsers", "members", "invites", "minted", "employees", "websites", "secrets", "asks", "published"} {
		want[list] = entries
	}
	for list, w := range want {
		if got[list] != w {
			t.Errorf("%s, %s: %q, want %q", when, list, got[list], w)
		}
	}
}

// startedAgainOn is a new server over s's data directory, as a start makes it.
func startedAgainOn(t *testing.T, s *CoreServer) *CoreServer {
	t.Helper()
	again, err := New(Config{DataDir: s.DataDir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: s.deviceKind()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(again.Stop)
	again.restoreMintedPairwise()
	return again
}

func holdsTwoAgentsAUtilityAndSignIns(t *testing.T, s *CoreServer) {
	t.Helper()
	if s.loginHandler == nil { // a machine a test built by hand, without New
		if err := s.initLoginHandler(); err != nil {
			t.Fatal(err)
		}
		s.Vault = vault.NewCredentialVault(s.DataDir)
		s.Vault.SetKeyProvider(func() ([]byte, error) {
			seed, err := secureenclave.LoadRootSeed(s.DataDir)
			if err != nil {
				return nil, err
			}
			return backup.DeriveVaultKEK(seed)
		})
		var err error
		if s.UpdateService, err = update.NewService(update.DefaultConfig(s.DataDir)); err != nil {
			t.Fatal(err)
		}
	}
	makesAnAsset(t, s, "agent-one", "ai_agent")
	makesAnAsset(t, s, "agent-two", "ai_agent")
	makesAnAsset(t, s, "utility", "app")
	makesOneOfEach(t, s, "old", 0)
	s.UpdateService.UpdateSettings(update.Settings{Channel: "beta"})
}

// usesEveryList reads every list, as a program in use has, so each is held in
// memory.
func usesEveryList(t *testing.T, s *CoreServer) {
	t.Helper()
	if got := whatItLists(t, s); len(got) != 1 || got["updates"] != "stable" {
		t.Fatalf("a new device already lists %v", got)
	}
}

const (
	assetsRestored = "agent-one agent-two utility"
	assetsAfter    = "agent-new agent-one agent-two utility"
)

// A person who recovers by the words lists what the copy held at once, and what
// they make next is added to it: all of it is there after the next start. A recovery
// abandoned before it is live gives the device its own lists back.
func TestARecoveryByTheWordsLoadsEveryList(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")

	fresh := aStartedDevice(t, rl)
	usesEveryList(t, fresh)
	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the recovery did not wait for the witnesses: %d %s", w.Code, w.Body)
	}
	if w := abandons(t, fresh, theOnlySession(t, fresh).ID, local); w.Code != http.StatusOK {
		t.Fatalf("the recovery was not abandoned: %d %s", w.Code, w.Body)
	}
	usesEveryList(t, fresh)

	front.closed.Store(false)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the recovery: %d %s", w.Code, w.Body)
	}
	listsAll(t, "once live", fresh, assetsRestored, "old", "A")
	if k, err := fresh.KeriDriver.GetKel("agent-one"); err != nil || k == nil {
		t.Errorf("the AI agent's identity is not held: %v, %v", k, err)
	}
	makesAnAsset(t, fresh, "agent-new", "ai_agent")
	makesOneOfEach(t, fresh, "new", 1)
	listsAll(t, "after one new entry of each", fresh, assetsAfter, "new old", "A B")
	fresh.Stop()
	listsAll(t, "after a start", startedAgainOn(t, fresh), assetsAfter, "new old", "A B")
}

// What is made while a restore writes its files waits, and is added to the list
// the restore brought: neither replaces the other.
func TestWhatIsMadeWhileARestoreWritesIsKeptBesideWhatItBrought(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, old)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")
	old.Stop()

	fresh := aStartedDevice(t, rl)
	if w := handsOver(t, fresh); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	usesEveryList(t, fresh)
	entries := oneOfEach(t, fresh, "new", 1)
	entries["asset"] = func() error {
		return fresh.assetHandler.Store.UpsertAsset(asset.Asset{ID: "agent-new", DisplayName: "agent-new"})
	}
	var once sync.Once
	var writing atomic.Bool
	made := make(chan error, len(entries))
	svc := fresh.recoveryService()
	hold := svc.HoldTheLists
	svc.HoldTheLists = func() func() {
		loadAgain := hold()
		once.Do(func() {
			writing.Store(true)
			for what, add := range entries {
				go func() {
					err := add()
					if writing.Load() {
						t.Errorf("the %s was made while the files were being written", what)
					}
					made <- err
				}()
			}
			time.Sleep(200 * time.Millisecond)
		})
		return func() { writing.Store(false); loadAgain() }
	}
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the recovery: %d %s", w.Code, w.Body)
	}
	for range entries {
		if err := <-made; err != nil {
			t.Fatal(err)
		}
	}
	listsAll(t, "once live", fresh, assetsAfter, "new old", "A B")
	fresh.Stop()
	listsAll(t, "after a start", startedAgainOn(t, fresh), assetsAfter, "new old", "A B")
}

// A machine restored by its owner's approval lists what the copy held at once,
// and what is made on it next is added to it. While it restores it answers
// nobody else.
func TestARestoreByApprovalLoadsEveryList(t *testing.T) {
	updatesAreKept(t)
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) { holdsTwoAgentsAUtilityAndSignIns(t, o.m.CoreServer) })
	usesEveryList(t, w.fresh)
	w.founded.srv.Close() // the old machine is lost
	svc := w.fresh.recoveryService()
	hold, asked := svc.HoldTheLists, 0
	svc.HoldTheLists = func() func() {
		asked, _ = callRestore(t, w.fresh.buildRouter(), local("POST", "/api/assets", "{}"))
		return hold()
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLivePromptly(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if asked != http.StatusServiceUnavailable {
		t.Errorf("while it restored, the machine answered %d", asked)
	}
	listsAll(t, "once live", w.fresh, assetsRestored, "old", "A")
	makesAnAsset(t, w.fresh, "agent-new", "ai_agent")
	makesOneOfEach(t, w.fresh, "new", 1)
	w.fresh.Stop()
	listsAll(t, "after a start", startedAgainOn(t, w.fresh), assetsAfter, "new old", "A B")
}

// writesAsARestore writes files as a restore does, with every list held, under
// the lock a start holds while it finishes a put-back.
func writesAsARestore(t *testing.T, s *CoreServer, files map[string]string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.holdTheLists()()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(s.DataDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A list that cannot be loaded does not stop the restore and is empty, never the
// one from before. Nothing is added to it or saved over its file, until files
// that are sound are restored.
func TestAListThatCannotBeLoadedStopsNoRestoreAndIsNotWrittenOver(t *testing.T) {
	s := aFreshPersonsDevice(t)
	if s.directAIDs == nil {
		t.Error("the list of the direct listener is not made with the server")
	}
	st, h := s.assetHandler.Store, s.loginHandler
	adds := func(name string) map[string]func() error {
		each := oneOfEach(t, s, name, 0)
		return map[string]func() error{
			"asset":  func() error { return st.UpsertAsset(asset.Asset{ID: name}) },
			"member": each["member"], "invite": each["invite"], "employee": each["employee"],
			"employee invite": func() error { return st.CreateEmployeeInvite(asset.EmployeeInvite{Token: name}) },
			"website":         func() error { return h.Store.Put(login.SiteRelationship{SiteAID: name, Scheme: 1}) },
			"browser":         each["browser"], "program": each["program"],
		}
	}
	holds := func(name string) (held []string) {
		_, isAsset, _ := st.GetAsset(name)
		_, invite := st.GetInvite(name)
		_, employee := st.GetEmployee(name)
		_, employeeInvite := st.GetEmployeeInvite(name)
		_, website := h.Store.Get(name)
		_, browser := h.BrowserSignIns.Get(name, "k")
		_, program := h.InstalledApps.Get(name, "k")
		member := slices.ContainsFunc(st.ListMembers("an-asset"), func(m asset.AssetMember) bool { return m.PairwiseAID == name })
		for what, is := range map[string]bool{"asset": isAsset, "invite": invite, "employee": employee, "employee invite": employeeInvite,
			"website": website, "browser": browser, "program": program, "member": member} {
			if is {
				held = append(held, what)
			}
		}
		slices.Sort(held)
		return held
	}
	addsAll := func(name string) {
		t.Helper()
		for what, add := range adds(name) {
			if err := add(); err != nil {
				t.Fatalf("%s %s: %v", what, name, err)
			}
		}
		if got := holds(name); len(got) != 8 {
			t.Fatalf("of %s only %v are held", name, got)
		}
	}
	addsAll("before")
	if err := h.Store.Put(login.SiteRelationship{SiteAID: "ended", Scheme: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.Store.Forget("ended"); err != nil {
		t.Fatal(err)
	}

	damaged := map[string]string{store.AssetsFile: "damaged", "asset_invites.json": "damaged", "employee_invites.json": "damaged",
		"employees.json": "damaged", "login_relationships.json": "damaged", login.ForgottenPartiesFile: "damaged",
		"browser_sign_ins.json": "damaged", "installed_app_sign_ins.json": "damaged"}
	restored := map[string]string{"asset_members.json": `[{"asset_id":"an-asset","pairwise_aid":"restored"}]`}
	for name, body := range damaged {
		restored[name] = body
	}
	writesAsARestore(t, s, restored)
	if got := holds("before"); len(got) != 0 {
		t.Errorf("still held from before the restore: %v", got)
	}
	if got := holds("restored"); !slices.Equal(got, []string{"member"}) {
		t.Errorf("of the file that is sound, %v is held", got)
	}
	for range 2 { // a second try finds nothing the first left
		for what, add := range adds("refused") {
			if err := add(); err == nil {
				t.Errorf("the %s was said to be saved", what)
			}
		}
		if err := h.Store.Forget("before"); err == nil {
			t.Error("a party was said to be forgotten")
		}
		if got := holds("refused"); len(got) != 0 {
			t.Errorf("held although refused: %v", got)
		}
	}
	if _, err := st.ListAssets(); err == nil {
		t.Error("assets that cannot be read are listed as none")
	}
	for name, body := range restored {
		if b, _ := os.ReadFile(filepath.Join(s.DataDir, name)); string(b) != body {
			t.Errorf("%s was written over with %q", name, b)
		}
	}

	// While the enrolments cannot be loaded, nothing is held or saved.
	for name := range damaged {
		restored[name] = "{}"
	}
	restored["asset_enrolments.json"] = "damaged"
	writesAsARestore(t, s, restored)
	if got := holds("restored"); len(got) != 0 {
		t.Errorf("held by a store that could not be made: %v", got)
	}
	if err := st.AddMember(asset.AssetMember{AssetID: "an-asset", PairwiseAID: "refused"}); err == nil {
		t.Error("a member was said to be saved")
	}
	if b, _ := os.ReadFile(filepath.Join(s.DataDir, "asset_enrolments.json")); string(b) != "damaged" {
		t.Errorf("the enrolments were written over with %q", b)
	}

	// Files that are sound open every list again.
	restored["asset_enrolments.json"] = "{}"
	writesAsARestore(t, s, restored)
	addsAll("after")
}

// While the assets cannot be loaded, the owner's requests that change them say
// so, and make no key and no log entry first.
func TestAnAssetThatCannotBeKeptIsAnsweredAsAnError(t *testing.T) {
	updatesAreKept(t)
	s := aStartedDevice(t, aPhonesWorld(t))
	if w := handsOver(t, s); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, s)
	id, err := s.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	events := func() int {
		log, err := s.DataStore.GetEvents(id.AID)
		if err != nil {
			t.Fatal(err)
		}
		return len(log)
	}
	members := `[{"asset_id":"a1","pairwise_aid":"m1"}]`
	writesAsARestore(t, s, map[string]string{store.AssetsFile: "damaged", "asset_members.json": members})
	before, r := events(), s.buildRouter()
	for _, ask := range [][3]string{
		{"POST", "/api/assets", `{"display_name":"one","origin":"https://one.example","asset_type":"website","delegation_model":"standalone"}`},
		{"POST", "/api/assets", `{"display_name":"two","origin":"https://two.example","asset_type":"website","delegation_model":"delegated"}`},
		{"DELETE", "/api/assets/a1/members/m1", ""},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, local(ask[0], ask[1], ask[2]))
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s %s %s: %d %s", ask[0], ask[1], ask[2], w.Code, w.Body)
		}
	}
	if got := events(); got != before {
		t.Errorf("the owner's log went from %d to %d events", before, got)
	}
	if b, _ := os.ReadFile(filepath.Join(s.DataDir, "asset_members.json")); string(b) != members {
		t.Errorf("the members were written over with %q", b)
	}
}

// A restore that cannot write one of its files lets every list go.
func TestARestoreThatCannotWriteAFileLetsTheListsGo(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, old)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")
	old.Stop()

	fresh := aStartedDevice(t, rl)
	if w := handsOver(t, fresh); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aid, _, _ := theirKeyLog(t, 1000400)
	inTheWay := filepath.Join(fresh.DataDir, "registered_keys", aid+".json")
	svc := fresh.recoveryService()
	hold := svc.HoldTheLists
	svc.HoldTheLists = func() func() { // in the way only once the files are being written
		loadAgain := hold()
		if err := os.MkdirAll(filepath.Join(inTheWay, "x"), 0o700); err != nil {
			t.Error(err)
		}
		return loadAgain
	}
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code == http.StatusOK || !strings.Contains(w.Body.String(), aid) {
		t.Fatalf("the recovery did not fail on the file: %d %s", w.Code, w.Body)
	}
	everyListIsLetGo(t, fresh)
}

// everyListIsLetGo fails, rather than waits for ever, where a list is still held.
func everyListIsLetGo(t *testing.T, s *CoreServer) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); s.holdTheLists()() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a list is still held")
	}
}

// panicsOnce is a log that panics at the first list that could not be loaded.
type panicsOnce struct{ done atomic.Bool }

func (p *panicsOnce) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "a restored list could not be loaded") && !p.done.Swap(true) {
		panic("while a list is loaded")
	}
	return len(b), nil
}

// A panic while one list is loaded leaves none of the others held.
func TestAPanicWhileAListIsLoadedLetsTheOthersGo(t *testing.T) {
	s := aFreshPersonsDevice(t)
	was := log.Writer()
	t.Cleanup(func() { log.SetOutput(was) })
	log.SetOutput(&panicsOnce{})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nothing panicked")
			}
		}()
		writesAsARestore(t, s, map[string]string{directAllowlistFileName: "damaged"})
	}()
	everyListIsLetGo(t, s)
}
