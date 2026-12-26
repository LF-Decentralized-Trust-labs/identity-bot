package provider

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/buildmode"
	"identity-agent-core/iacrypto"
)

// The file of test witnesses, what a development build makes of it, and that a
// production build makes nothing of it. Keys here are made up for the test,
// except where the file's own are looked at.

const theTestWitnessesID = "development-witnesses"

// theFileOfTestWitnesses is the file as it ships.
func theFileOfTestWitnesses(t *testing.T) Document {
	t.Helper()
	var doc Document
	d := json.NewDecoder(bytes.NewReader(developmentWitnesses))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		t.Fatalf("development/witnesses.json is not a registry document: %v", err)
	}
	return doc
}

func aMadeUpPublicKey(n byte) []byte {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)).Public().(ed25519.PublicKey)
}

func aMadeUpKey(n byte) string { return iacrypto.NonTransferableAIDQB64(aMadeUpPublicKey(n)) }

// withTheKeys gives the file's witnesses these keys, in its order, for the rest
// of the test.
func withTheKeys(t *testing.T, keys ...string) {
	t.Helper()
	doc := theFileOfTestWitnesses(t)
	es := doc.Providers[0].Endpoints
	if len(es) != len(keys) {
		t.Fatalf("%d keys for %d witnesses", len(keys), len(es))
	}
	for i := range es {
		es[i].AID = keys[i]
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	was := developmentWitnesses
	developmentWitnesses = data
	t.Cleanup(func() { developmentWitnesses = was })
}

func inADevelopmentBuild(t *testing.T) {
	t.Helper()
	if !buildmode.IsDev() {
		t.Skip("holds in a development build; TestTheDevelopmentHalfHolds runs it as one")
	}
}

func inAProductionBuild(t *testing.T) {
	t.Helper()
	if buildmode.IsDev() {
		t.Skip("pins what a production build does")
	}
}

// aDataFolderWith is a data folder whose owner put this registry in it.
func aDataFolderWith(t *testing.T, document string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, providersDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, providersDirName, "mine.json"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func anEntryNamedLikeTheTestWitnesses(capability, key string) string {
	return `{"version":1,"providers":[{"id":"` + theTestWitnessesID + `","operator":"the owner","endpoints":[` +
		`{"capability":"` + capability + `","url":"https://mine.example","aid":"` + key + `"}]}]}`
}

// The test witnesses' keys are written into the file once the witnesses run.
// This fails until all three are there.
func TestEveryTestWitnessHasItsKey(t *testing.T) {
	const fill = "\nFILL IN: identity-agent-core/provider/development/witnesses.json, the \"aid\" of this witness: " +
		"the non-transferable identifier it signs its receipts with, 44 characters beginning with B, " +
		"which the running witness gives in \"service_aid\" at this address with /health after it. Copy it from there, never type it, " +
		"and compare the two afterwards: about half of all mistyped keys are valid keys of nobody, which this test cannot tell. " +
		"Each witness has a key of its own."
	at := map[string]string{}
	for _, p := range theFileOfTestWitnesses(t).Providers {
		for _, e := range p.Endpoints {
			if e.AID == "" {
				t.Errorf("%s has no key.%s", e.URL, fill)
				continue
			}
			if _, err := iacrypto.KeyFromNonTransferableAID(e.AID); err != nil {
				t.Errorf("the key of %s is not a witness key: %v.%s", e.URL, err, fill)
				continue
			}
			if other, taken := at[e.AID]; taken {
				t.Errorf("%s and %s have the same key.%s", other, e.URL, fill)
			}
			at[e.AID] = e.URL
		}
	}
}

// The file names three test witnesses under the one id, for lookup only, none
// the default, and shares no id, key or host with the services every build ships.
func TestTheTestWitnessesAreForLookupOnlyAndNoneIsAShippedService(t *testing.T) {
	doc := theFileOfTestWitnesses(t)
	if len(doc.Providers) != 1 || doc.Providers[0].ID != theTestWitnessesID {
		t.Fatalf("the file lists %+v, want the one operator %s", doc.Providers, theTestWitnessesID)
	}
	var urls []string
	for _, e := range doc.Providers[0].Endpoints {
		urls = append(urls, e.URL)
		if e.Capability != CapabilityWitnessLookup {
			t.Errorf("%s offers %q, want %q and nothing else", e.URL, e.Capability, CapabilityWitnessLookup)
		}
		if e.Default {
			t.Errorf("%s is marked the default", e.URL)
		}
	}
	want := []string{"https://witness1-dev.grapeid.org", "https://witness2-dev.grapeid.org", "https://witness3-dev.grapeid.org"}
	if !slices.Equal(urls, want) {
		t.Errorf("the file lists %v, want %v", urls, want)
	}

	files, err := embeddedProviders.ReadDir(providersDirName)
	if err != nil || len(files) == 0 {
		t.Fatalf("no shipped registry to compare with: %v", err)
	}
	for _, f := range files {
		data, err := embeddedProviders.ReadFile(providersDirName + "/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		var shipped Document
		if err := json.Unmarshal(data, &shipped); err != nil {
			t.Fatal(err)
		}
		for _, sp := range shipped.Providers {
			for _, p := range doc.Providers {
				if strings.EqualFold(sp.ID, p.ID) {
					t.Errorf("%s and the test witnesses share the id %s", f.Name(), sp.ID)
				}
				for _, se := range sp.Endpoints {
					for _, e := range p.Endpoints {
						if se.AID != "" && se.AID == e.AID {
							t.Errorf("%s and %s share a key", se.URL, e.URL)
						}
						a, _ := url.Parse(se.URL)
						b, _ := url.Parse(e.URL)
						if a == nil || b == nil || b.Hostname() == "" || strings.EqualFold(a.Hostname(), b.Hostname()) {
							t.Errorf("%s and %s share a host, or one has none", se.URL, e.URL)
						}
					}
				}
			}
		}
	}
}

// A production build does not load the file, and to it the word is one it does
// not know, in a file of the data folder and in an entry added while it runs.
func TestAProductionBuildLoadsNoTestWitnessAndDoesNotKnowTheWord(t *testing.T) {
	inAProductionBuild(t)
	withTheKeys(t, aMadeUpKey(1), aMadeUpKey(2), aMadeUpKey(3))

	if p, ok := Load("").Get(theTestWitnessesID); ok {
		t.Errorf("a production build loaded %+v", p)
	}
	if CapabilityWitnessLookup.Known() {
		t.Errorf("a production build knows the word %q", CapabilityWitnessLookup)
	}
	neitherFoundNorChosen := func(from string, r *Registry) {
		t.Helper()
		if _, ok := r.Get(theTestWitnessesID); !ok {
			t.Fatalf("%s: the entry is not in the registry, so this case proves nothing", from)
		}
		if got := r.Offering(CapabilityWitnessLookup); len(got) != 0 {
			t.Errorf("%s: a production build finds %+v", from, got)
		}
		for _, p := range r.Offering(CapabilityWitness) {
			if p.ID == theTestWitnessesID {
				t.Errorf("%s: a production build may choose %+v", from, p)
			}
		}
	}
	entry := anEntryNamedLikeTheTestWitnesses("witness-lookup", aMadeUpKey(4))
	neitherFoundNorChosen("a file in the data folder", Load(aDataFolderWith(t, entry)))

	r := Load("")
	var doc Document
	if err := json.Unmarshal([]byte(entry), &doc); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(doc.Providers[0], "added by the owner"); err != nil {
		t.Fatal(err)
	}
	neitherFoundNorChosen("an entry added while it runs", r)
}

// An owner's entry with the test witnesses' id is the owner's own operator in a
// production build as in any other: what it lists as a witness may be chosen,
// and it brings none of the file's.
func TestAnOwnersEntryWithTheSameIDIsTheOwnersInAProductionBuild(t *testing.T) {
	inAProductionBuild(t)
	withTheKeys(t, aMadeUpKey(1), aMadeUpKey(2), aMadeUpKey(3))
	p, ok := Load(aDataFolderWith(t, anEntryNamedLikeTheTestWitnesses("witness", aMadeUpKey(4)))).Get(theTestWitnessesID)
	if !ok || len(p.Endpoints) != 1 || p.Endpoints[0].AID != aMadeUpKey(4) || !p.Supports(CapabilityWitness) ||
		strings.HasPrefix(p.Source, "shipped:") {
		t.Fatalf("the owner's entry is %+v", p)
	}
}

// A development build loads the three, to be found and never chosen, and says
// they came with the build.
func TestDevelopmentBuildLoadsTheThreeForLookupOnly(t *testing.T) {
	inADevelopmentBuild(t)
	withTheKeys(t, aMadeUpKey(1), aMadeUpKey(2), aMadeUpKey(3))
	r := Load("")
	p, ok := r.Get(theTestWitnessesID)
	if !ok {
		t.Fatal("a development build did not load the test witnesses")
	}
	if !strings.HasPrefix(p.Source, "shipped:") {
		t.Errorf("their source is %q, want one that begins with shipped:", p.Source)
	}
	if got := r.Offering(CapabilityWitnessLookup); len(got) != 1 || len(got[0].EndpointsFor(CapabilityWitnessLookup)) != 3 {
		t.Errorf("the witnesses to be found are %+v, want the three", got)
	}
	for _, c := range []Capability{CapabilityWitness, CapabilityWatcher, CapabilityMailbox, CapabilityRelay, CapabilityTunnel, CapabilityBackup} {
		if p.Supports(c) || r.IsOfficialService(c, aMadeUpKey(1)) || r.IsOfficialService(c, "https://witness1-dev.grapeid.org") {
			t.Errorf("the test witnesses count as offering %s", c)
		}
	}
	// The services every build ships are untouched.
	if g, ok := r.Get("grapeid.org"); !ok || len(g.EndpointsFor(CapabilityWitness)) != 3 {
		t.Errorf("the shipped witnesses are %+v", g)
	}
}

// Asked to choose for lookup, the selector refuses: an operator offering it is
// found and never chosen. In a production build the word is unknown to it.
func TestTheSelectorNeverChoosesAWitnessThatMayOnlyBeFound(t *testing.T) {
	r := &Registry{providers: map[string]*Provider{}}
	if err := r.Add(Provider{ID: "x", Endpoints: []Endpoint{{Capability: CapabilityWitnessLookup, URL: "https://x.example", AID: aMadeUpKey(1)}}}, "test"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Capability{CapabilityWitnessLookup, CapabilityWitness} {
		if got, err := NewSelector(r).Choose(c); err == nil {
			t.Errorf("asked for %s, the selector chose %+v", c, got)
		}
	}
}

// A test witness with no valid key is not used, and the log says so; the rest
// are. With none left the operator is not listed at all.
func TestDevelopmentBuildUsesNoTestWitnessWithoutAKey(t *testing.T) {
	inADevelopmentBuild(t)
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	transferable := iacrypto.VerkeyQB64(aMadeUpPublicKey(9))
	withTheKeys(t, "", aMadeUpKey(2), transferable)
	p, ok := Load("").Get(theTestWitnessesID)
	if !ok || len(p.Endpoints) != 1 || p.Endpoints[0].AID != aMadeUpKey(2) {
		t.Fatalf("with one valid key of three, the operator is %+v", p)
	}
	for _, u := range []string{"https://witness1-dev.grapeid.org", "https://witness3-dev.grapeid.org"} {
		if !strings.Contains(said.String(), "the test witness at "+u+" is not used") {
			t.Errorf("the log does not say that %s is not used:\n%s", u, said.String())
		}
	}

	withTheKeys(t, "", "", "")
	r := Load("")
	if p, ok := r.Get(theTestWitnessesID); ok {
		t.Errorf("with no key at all the operator is listed: %+v", p)
	}
	if got := r.Offering(CapabilityWitnessLookup); len(got) != 0 {
		t.Errorf("with no key at all these are found: %+v", got)
	}
}

// The owner's later word wins in a development build too: an entry with the test
// witnesses' id, from the data folder or added while it runs, replaces them
// whole. For lookup it is found, as a witness it may be chosen, and it no longer
// says it came with the build.
func TestDevelopmentBuildLetsTheOwnersEntryReplaceTheThree(t *testing.T) {
	inADevelopmentBuild(t)
	withTheKeys(t, aMadeUpKey(1), aMadeUpKey(2), aMadeUpKey(3))
	for _, c := range []Capability{CapabilityWitnessLookup, CapabilityWitness} {
		entry := anEntryNamedLikeTheTestWitnesses(string(c), aMadeUpKey(4))
		added := Load("")
		var doc Document
		if err := json.Unmarshal([]byte(entry), &doc); err != nil {
			t.Fatal(err)
		}
		if err := added.Add(doc.Providers[0], "added by the owner"); err != nil {
			t.Fatal(err)
		}
		for from, r := range map[string]*Registry{"the data folder": Load(aDataFolderWith(t, entry)), "the route": added} {
			p, ok := r.Get(theTestWitnessesID)
			if !ok || len(p.Endpoints) != 1 || p.Endpoints[0].AID != aMadeUpKey(4) || strings.HasPrefix(p.Source, "shipped:") {
				t.Errorf("%s, %s: the entry is %+v, want the owner's alone", from, c, p)
			}
			mine := slices.ContainsFunc(r.Offering(c), func(o *Provider) bool { return o.ID == theTestWitnessesID })
			chosen := slices.ContainsFunc(r.Offering(CapabilityWitness), func(o *Provider) bool { return o.ID == theTestWitnessesID })
			if !mine || chosen != (c == CapabilityWitness) {
				t.Errorf("%s, %s: offered as listed %v, may be chosen %v", from, c, mine, chosen)
			}
		}
	}
}

// The tests above that hold only in a development build, run as one, so that
// every ordinary run of the tests covers them.
func TestTheDevelopmentHalfHolds(t *testing.T) {
	inAProductionBuild(t)
	if testing.Short() {
		t.Skip("builds these tests again as a development build")
	}
	out, err := exec.Command("go", "test", "-count=1", "-v", "-vet=off", "-timeout=5m", "-run", "^(TestDevelopmentBuild|TestTheSelectorNever)",
		"-ldflags", "-X identity-agent-core/buildmode.rawMode=dev", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("as a development build: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestDevelopmentBuild") || strings.Contains(string(out), "--- SKIP: ") {
		t.Fatalf("as a development build none of these tests ran, or one was skipped:\n%s", out)
	}
}
