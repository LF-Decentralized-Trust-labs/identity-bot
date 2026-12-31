package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/iacrypto"
	"identity-agent-core/provider"
	"identity-agent-core/witness"
)

// Witnesses that may be found and never chosen, in the core as it runs: each way
// another party has of naming one, and each place an entry can come from. The
// witnesses here have made-up keys and stand on this computer.

const theTestWitnessesID = "development-witnesses"

// aListedWitness is a witness at an address on this computer that counts who
// asks it anything. It answers nothing: being asked is what shows it was found.
type aListedWitness struct {
	key, url string
	mu       sync.Mutex
	asked    []string
}

func (w *aListedWitness) takeAsked() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	was := w.asked
	w.asked = nil
	return was
}

func threeListedWitnesses(t *testing.T) []*aListedWitness {
	t.Helper()
	var out []*aListedWitness
	for i := byte(0); i < 3; i++ {
		w := &aListedWitness{key: iacrypto.NonTransferableAIDQB64(aWitnessKey(0x61 + i))}
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			w.mu.Lock()
			w.asked = append(w.asked, r.Method+" "+r.URL.Path)
			w.mu.Unlock()
			http.Error(rw, "asked", http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)
		w.url = srv.URL
		out = append(out, w)
	}
	return out
}

func theirEntry(ws []*aListedWitness, c provider.Capability) provider.Provider {
	p := provider.Provider{ID: theTestWitnessesID, Operator: "tests"}
	for _, w := range ws {
		// Marked the default, which an entry for lookup gains nothing by.
		p.Endpoints = append(p.Endpoints, provider.Endpoint{Capability: c, URL: w.url, AID: w.key, Default: true})
	}
	return p
}

// theWaysToFind is every way this core looks for a witness that somebody named:
// the logs it is shown, an invitation, a founding it is asked to anchor, a
// credential to check, a restore, its own events. Each gives the keys, of ws,
// it found. One for each reader classified as finding, by its name.
func theWaysToFind(t *testing.T, s *CoreServer, ws []*aListedWitness) map[string]func() []string {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation serves its log on this computer
	var keys []string
	for _, w := range ws {
		keys = append(keys, w.key)
	}
	org := newRotatingControllerWitnessedByToad(t, "names-them", 2, keys...)
	log := []map[string]interface{}{{"raw_bytes_b64": base64.StdEncoding.EncodeToString(org.icpRaw), "cesr_signature": org.icpSig}}
	icp, err := keri.ParseEvent(org.icpRaw)
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"kel": log})
	}))
	t.Cleanup(site.Close)

	asked := func(do func()) func() []string {
		return func() []string {
			for _, w := range ws {
				w.takeAsked()
			}
			do()
			var found []string
			for _, w := range ws {
				if len(w.takeAsked()) > 0 {
					found = append(found, w.key)
				}
			}
			return found
		}
	}
	at := func(pool []witness.BootstrapWitness) []string {
		var found []string
		for _, w := range pool {
			if slices.Contains(keys, w.WitnessKey) {
				found = append(found, w.WitnessKey)
			}
		}
		return found
	}
	return map[string]func() []string{
		"askTheWitnesses: a log naming them": asked(func() { s.askTheWitnesses(org.aid, log) }),
		"theOrganisationsLogAsFollowed: an invitation": asked(func() {
			s.theOrganisationsLogAsFollowed(redeemedInvite{siteAID: org.aid, siteOOBI: site.URL + "/public/oobi/" + org.aid}, icp)
		}),
		"foundingWitnessRule: a founding to anchor":         func() []string { return s.foundingWitnessRule(attemptParams{}).Accepted },
		"noLaterEstablishmentWitnessed: a rotation to sign": asked(func() { s.noLaterEstablishmentWitnessed(org.aid, log, establishmentOf(icp)) }),
		"registryLogFromWitnesses: a credential to check": asked(func() {
			s.registryLogFromWitnesses(http.DefaultClient, org.aid, "ERegistry", "ECredential", log)
		}),
		"witnessesWithKnownAddresses: a restore": func() []string { return at((&CoreServer{}).witnessesWithKnownAddresses()) },
		"KnownAddresses: a restore":              func() []string { return at(s.WitnessService.KnownAddresses()) },
		"designatedTargets: an event to send": asked(func() {
			s.WitnessService.KelHeldByEach(t.Context(), org.aid, keys)
		}),
	}
}

// whomItWouldName is every witness this core would name for a new root identity
// or for one-relationship identifiers, those it tried and could not confirm
// included.
func whomItWouldName(s *CoreServer) []string {
	var out []string
	add := func(p witness.WitnessProposal, err error) {
		if err != nil {
			out = append(out, err.Error())
		}
		for _, w := range p.Witnesses {
			out = append(out, w.Key)
		}
		for _, w := range p.NotDesignated {
			out = append(out, w.Key)
		}
	}
	add(s.WitnessService.ProposeWitnessesForNewIdentity(witness.AidKindRoot, ""))
	for i := 0; i < 60; i++ {
		add(s.WitnessService.ProposeWitnessesForNewIdentity(witness.AidKindPairwise, fmt.Sprintf("EPairwise%d", i)))
	}
	return out
}

// aCoreReading is a core whose registry is reg, with both lists read from it as a
// running core reads them.
func aCoreReading(t *testing.T, reg *provider.Registry) *CoreServer {
	t.Helper()
	s := adoptingOwner(t)
	s.Providers = reg
	choose, find := s.registryWitnesses()
	usesTheBootstrapPool(t, choose)
	usesTheLookupWitnesses(t, find)
	return s
}

// A witness listed only to be found is found in every way there is of naming it
// to this core, and is named for no identity.
func TestAWitnessListedForLookupIsFoundInEveryWayAndNeverNamed(t *testing.T) {
	ws := threeListedWitnesses(t)
	s := adoptingOwner(t)
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
	usesTheLookupWitnesses(t, witness.WitnessesFromRegistry(func() []witness.RegistryWitness {
		var out []witness.RegistryWitness
		for _, e := range theirEntry(ws, provider.CapabilityWitnessLookup).Endpoints {
			out = append(out, witness.RegistryWitness{Operator: "tests", URL: e.URL, AID: e.AID, Default: e.Default})
		}
		return out
	}))
	for way, find := range theWaysToFind(t, s, ws) {
		if got := find(); len(got) != 3 {
			t.Errorf("%s: found %d of the three", way, len(got))
		}
	}
	if got := whomItWouldName(s); len(got) != 0 {
		t.Errorf("it would name %v", got)
	}
}

// A production build neither finds nor chooses a witness offered to it for
// lookup, in any way another party has of naming one, whether the entry is in a
// file of the data folder or was added through the route.
func TestAProductionBuildNeitherFindsNorChoosesAWitnessOfferedForLookup(t *testing.T) {
	onlyInAProductionBuild(t)
	for _, from := range []string{"a file in the data folder", "POST /api/providers"} {
		t.Run(from, func(t *testing.T) {
			ws := threeListedWitnesses(t)
			// The shipped witnesses are public: a registry with this entry alone.
			s := aCoreReading(t, &provider.Registry{})
			s.Providers = theOwnersEntryIn(t, s, from, theirEntry(ws, provider.CapabilityWitnessLookup))
			if p, ok := s.Providers.Get(theTestWitnessesID); !ok || len(p.Endpoints) != 3 {
				t.Fatalf("the entry is not in the registry, so this proves nothing: %+v", p)
			}
			for way, find := range theWaysToFind(t, s, ws) {
				if got := find(); len(got) != 0 {
					t.Errorf("%s: a production build found %v", way, got)
				}
			}
			if got := whomItWouldName(s); len(got) != 0 {
				t.Errorf("a production build would name %v", got)
			}
		})
	}
}

// The same entry with the word "witness" is an operator of the owner's own, in
// every build: found, and chosen for new identities. It shows too that the ways
// above do find where there is something to find.
func TestAnOwnersEntryOfferedAsAWitnessIsFoundAndMayBeChosen(t *testing.T) {
	for _, from := range []string{"a file in the data folder", "POST /api/providers"} {
		t.Run(from, func(t *testing.T) {
			ws := threeListedWitnesses(t)
			s := aCoreReading(t, &provider.Registry{})
			s.Providers = theOwnersEntryIn(t, s, from, theirEntry(ws, provider.CapabilityWitness))
			for way, find := range theWaysToFind(t, s, ws) {
				if got := find(); len(got) != 3 {
					t.Errorf("%s: found %d of the three", way, len(got))
				}
			}
			if got := whomItWouldName(s); len(got) == 0 {
				t.Error("the owner's own witnesses are not chosen")
			}
		})
	}
}

// theOwnersEntryIn is the registry with p in it, put there the way from says,
// and with every operator that ships taken out: a test asks none of them.
func theOwnersEntryIn(t *testing.T, s *CoreServer, from string, p provider.Provider) *provider.Registry {
	t.Helper()
	dir := t.TempDir()
	entries := []provider.Provider{}
	for _, shipped := range provider.Load("").All() {
		entries = append(entries, provider.Provider{ID: shipped.ID, Operator: "taken out by the test"})
	}
	if from == "a file in the data folder" {
		entries = append(entries, p)
	}
	doc, err := json.Marshal(provider.Document{Version: 1, Providers: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "providers"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "providers", "mine.json"), doc, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := provider.Load(dir)
	if from == "POST /api/providers" {
		s.Providers = reg
		body, _ := json.Marshal(p)
		rec := httptest.NewRecorder()
		s.handleAddProvider(rec, ownerRequest(http.MethodPost, "/api/providers", bytes.NewReader(body), s))
		if rec.Code != http.StatusOK {
			t.Fatalf("the route answered %d %s", rec.Code, rec.Body.String())
		}
	}
	return reg
}

// The two builds themselves, each made here with test witnesses that have keys
// and stand on this computer. The development one lists the three as shipped,
// founds without naming one, and sends an identity's founding to the one it
// names. The production one, with the same file in it, does not list them, and
// started on the data folder the development one leaves it calls none of them.
func TestADevelopmentCoreFindsTheTestWitnessesAndAProductionCoreDoesNot(t *testing.T) {
	onlyInAProductionBuild(t)
	if testing.Short() {
		t.Skip("builds and runs two cores")
	}
	ws := threeListedWitnesses(t)
	overlay := aBuildWithTheseWitnesses(t, ws)
	listed := func(c *aRunningCore) *provider.Provider {
		var out struct {
			Providers []struct {
				ID, Source   string
				Capabilities []provider.Capability
			}
		}
		if code := c.asks(t, http.MethodGet, "/api/providers", nil, &out); code != http.StatusOK || len(out.Providers) == 0 {
			t.Fatalf("the operators were answered %d %+v", code, out)
		}
		for _, p := range out.Providers {
			if p.ID == theTestWitnessesID {
				got := &provider.Provider{ID: p.ID, Source: p.Source}
				for _, k := range p.Capabilities {
					got.Endpoints = append(got.Endpoints, provider.Endpoint{Capability: k})
				}
				return got
			}
		}
		return nil
	}

	builtForProduction := aCoreBuiltAs(t, "prod", overlay)
	if p := listed(aCoreRunning(t, builtForProduction, t.TempDir())); p != nil {
		t.Errorf("a production core lists the test witnesses: %+v", p)
	}

	folder := t.TempDir()
	dev := aCoreRunning(t, aCoreBuiltAs(t, "dev", overlay), folder)
	if p := listed(dev); p == nil || !strings.HasPrefix(p.Source, "shipped:") || len(p.Endpoints) != 1 ||
		p.Endpoints[0].Capability != provider.CapabilityWitnessLookup {
		t.Fatalf("a development core lists the test witnesses as %+v", p)
	}
	var proposed struct {
		Witnesses     []any                   `json:"witnesses"`
		NotDesignated []witness.NotDesignated `json:"not_designated"`
	}
	if code := dev.asks(t, http.MethodGet, "/api/events/witnesses-for-a-founding", nil, &proposed); code != http.StatusOK {
		t.Fatalf("whom it would name was answered %d", code)
	}
	if len(proposed.Witnesses)+len(proposed.NotDesignated) != 0 {
		t.Errorf("a development core with nobody to choose would name %+v", proposed)
	}

	// An identity whose founding names the second of them. Its front end holds the
	// keys, and hands the core the root seed they come from first.
	if code := dev.asks(t, http.MethodPost, "/api/keystore/root-seed", map[string]any{"seed_b64": base64.StdEncoding.EncodeToString(appRootSeed)}, nil); code >= 300 {
		t.Fatalf("handing over a root seed was answered %d", code)
	}
	k := appSeeds(2)
	var prepared prepareEventResponse
	if code := dev.asks(t, http.MethodPost, "/api/events/prepare", map[string]any{"t": "icp", "k": []string{verkeyOf(k[0])}, "kt": "1",
		"n": []string{digestOfSeed(t, k[1])}, "nt": "1", "b": []string{ws[1].key}, "bt": "1"}, &prepared); code != http.StatusOK {
		t.Fatalf("preparing a founding was answered %d", code)
	}
	raw, err := base64.StdEncoding.DecodeString(prepared.RawB64)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws {
		w.takeAsked()
	}
	if code := dev.asks(t, http.MethodPost, "/api/events/commit", map[string]any{"raw_b64": prepared.RawB64,
		"sigs": []string{appSign(t, k[0], raw, true)}}, nil); code != http.StatusCreated {
		t.Fatalf("committing a founding was answered %d", code)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if len(ws[1].takeAsked()) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("a development core did not find the test witness its identity names")
		}
	}
	if a, b := ws[0].takeAsked(), ws[2].takeAsked(); len(a)+len(b) != 0 {
		t.Errorf("it asked test witnesses its identity does not name: %v %v", a, b)
	}
	dev.stop()

	// The folder names the witness, by its key in the identity's log, and says
	// nowhere where it is.
	if !aFileHolds(t, folder, ws[1].key) {
		t.Fatal("the witness's key is in no file of the folder, so looking for its address there proves nothing")
	}
	for _, w := range ws {
		if at := strings.TrimPrefix(w.url, "http://"); aFileHolds(t, folder, at) {
			t.Errorf("the folder holds the address %s of a witness that may only be found", at)
		}
		w.takeAsked()
	}
	prod := aCoreRunning(t, builtForProduction, folder)
	const passedOver = "which this agent has no address for"
	for end := time.Now().Add(20 * time.Second); !strings.Contains(prod.said.String(), passedOver); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the production core did not come to send the identity's log to its witness, so this proves nothing")
		}
	}
	time.Sleep(time.Second) // what it would send beside that
	prod.stop()
	for _, w := range ws {
		if got := w.takeAsked(); len(got) != 0 {
			t.Errorf("a production core on that folder called a test witness: %v", got)
		}
	}
}

// aFileHolds is whether any file under dir holds these bytes.
func aFileHolds(t *testing.T, dir, what string) bool {
	t.Helper()
	held := false
	if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		held = held || bytes.Contains(data, []byte(what))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return held
}

// aBuildWithTheseWitnesses is a build overlay in which the test witnesses are ws,
// and no other operator offers anything, so that neither core reaches a real one.
func aBuildWithTheseWitnesses(t *testing.T, ws []*aListedWitness) string {
	t.Helper()
	dir := t.TempDir()
	core, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	three := theirEntry(ws, provider.CapabilityWitnessLookup)
	replace := map[string]string{}
	for file, p := range map[string]provider.Provider{
		"development/witnesses.json": three,
		"providers/default.json":     {ID: "nobody.example", Operator: "offers nothing"},
	} {
		at := filepath.Join(core, "provider", filepath.FromSlash(file))
		if _, err := os.Stat(at); err != nil {
			t.Fatalf("the file this test replaces is gone: %v", err)
		}
		data, err := json.Marshal(provider.Document{Version: 1, Providers: []provider.Provider{p}})
		if err != nil {
			t.Fatal(err)
		}
		replace[at] = filepath.Join(dir, filepath.Base(at))
		if err := os.WriteFile(replace[at], data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlay, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return overlay
}

// aCoreBuiltAs builds a core in this mode and gives where the program is.
func aCoreBuiltAs(t *testing.T, mode, overlay string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "core-"+mode+".exe")
	if out, err := exec.Command("go", "build", "-overlay", overlay, "-ldflags", "-X identity-agent-core/buildmode.rawMode="+mode,
		"-o", bin, "..").CombinedOutput(); err != nil {
		t.Fatalf("a %s core could not be built: %v %s", mode, err, out)
	}
	return bin
}

// aRunningCore is a core as a program of its own: where it answers, what it has
// printed, and how it is stopped, which may be done more than once.
type aRunningCore struct {
	base string
	said *printed
	stop func()
}

// printed is what a program has printed so far, read while it still runs.
type printed struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (p *printed) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.Write(b)
}

func (p *printed) String() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.String()
}

// aCoreRunning runs the program on this data folder until it is stopped, or the
// test ends.
func aCoreRunning(t *testing.T, bin, folder string) *aRunningCore {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	cmd := exec.Command(bin)
	c := &aRunningCore{base: "http://127.0.0.1:" + port, said: &printed{}}
	cmd.Stdout, cmd.Stderr = c.said, c.said
	// What it does every few minutes it does each second here: a core started on
	// an identity it already holds sends that identity's log to its witnesses then.
	// What it would send to anybody but this computer goes to a proxy that is
	// not there.
	const nowhere = "http://127.0.0.1:1"
	cmd.Env = append(os.Environ(), "AGENT_DATA_DIR="+folder, "PORT="+port, "HOME="+t.TempDir(), "TUNNEL_PROVIDER=none", devicekind.EnvVar+"="+string(devicekind.PersonsDevice),
		LocalOwnerSecretEnv+"="+testOwnerSecret, "RECORD_ANCHOR_INTERVAL=1s", "HTTP_PROXY="+nowhere, "HTTPS_PROXY="+nowhere, "NO_PROXY=127.0.0.1,localhost")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	t.Cleanup(func() {
		c.stop()
		if t.Failed() {
			t.Logf("%s said:\n%s", filepath.Base(bin), c.said)
		}
	})
	for i := 0; ; i++ {
		if resp, err := http.Get(c.base + "/api/provisioning/pairing"); err == nil {
			resp.Body.Close()
			return c
		}
		if i > 300 {
			t.Fatalf("%s did not come up", filepath.Base(bin))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// asks sends the owner's request to the running core and reads its answer.
func (c *aRunningCore) asks(t *testing.T, method, path string, body, out any) int {
	t.Helper()
	sent, _ := json.Marshal(body)
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(sent))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		t.Logf("%s %s: %d %s", method, path, resp.StatusCode, got)
	} else if out != nil {
		if err := json.Unmarshal(got, out); err != nil {
			t.Fatalf("%s %s answered %s: %v", method, path, got, err)
		}
	}
	return resp.StatusCode
}
