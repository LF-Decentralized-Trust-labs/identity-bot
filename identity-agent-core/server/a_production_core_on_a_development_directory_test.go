package server

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A production core refuses what only a development owner accepts, even
// started on a data directory a development core wrote, including a founding
// a development core kept part way, which is checked again under this build's
// rules before anything is sent or anchored, with every setting
// that speaks of mode, development, debugging, measurement or attestation at
// its most permissive. The build mode is a fact of the binary: nothing a
// directory, the environment or a setting holds can make a production core
// act as a development one.
//
// The settings, and what each does:
//   - AGENT_ACCEPTED_MEASUREMENTS: the bootstrap list of software an owner
//     accepts. Set to the development measurement, the most a person could
//     do to invite a development machine in.
//   - IDENTITY_AGENT_GATE_MODE: makes a development build act as a phone or a
//     controller; a production build ignores it.
//   - WATCHER_DEBUG: more logging from the watcher.
//   - ATTESTATION_CADENCE_HOURS: how often this core attests itself.
//   - AGENT_SNP_PRODUCT and SNP_PRODUCT: which family of the hardware vendor's
//     parts certificates are asked for. They choose where a chain is fetched,
//     never whether one is required.
//   - IA_DEV_RELAY_URL: the URL relay used for development sign-ins.
//   - IA_ALLOW_LOCAL_SITES: lets sites on this machine be reached.
//   - the owner's AcceptedMeasurements and MinimumTCB, which an embedding
//     program sets: here both name the development measurement too.
//
// The build mode itself has no setting: it is the linker's (package
// buildmode), and its own tests show nothing else can write it.
func TestAProductionCoreOnADevelopmentDirectoryRefusesWhatOnlyDevelopmentAccepts(t *testing.T) {
	onlyInAProductionBuild(t)
	if testing.Short() {
		t.Skip("builds and runs a development core")
	}
	dir := t.TempDir()
	aDevelopmentCoreHasRunIn(t, dir)

	dev := hex.EncodeToString(secureenclave.DevMeasurement())
	for k, v := range map[string]string{
		"AGENT_DATA_DIR":              dir,
		"AGENT_ACCEPTED_MEASUREMENTS": dev,
		"IDENTITY_AGENT_GATE_MODE":    "controller",
		"WATCHER_DEBUG":               "true",
		"ATTESTATION_CADENCE_HOURS":   "1",
		"AGENT_SNP_PRODUCT":           "Genoa",
		"SNP_PRODUCT":                 "Genoa",
		"IA_DEV_RELAY_URL":            "http://127.0.0.1:1",
		"IA_ALLOW_LOCAL_SITES":        "1",
	} {
		t.Setenv(k, v)
	}
	cfg := DefaultConfig()
	cfg.LocalOwnerSecret = testOwnerSecret
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("a production core would not start on the directory: %v", err)
	}
	endsItsBackgroundWork(t, s)
	s.AcceptedMeasurements = append(s.AcceptedMeasurements, secureenclave.DevMeasurement(), launchedAt(0x11))
	s.MinimumTCB = map[string]secureenclave.ReportedTCB{dev: {}, hex.EncodeToString(launchedAt(anUnlistedMeasurement)): {},
		hex.EncodeToString(launchedAt(0x11)): {}}
	vendor := aHardwareVendorStandIn(t)
	vendor.checks(s)

	for name, report := range map[string]func(string) []byte{
		"a development-root report at the development measurement": theDevelopmentReportAt(t, secureenclave.DevMeasurement()),
		"a vendor-chained report at a measurement nobody listed":   vendor.reportAt(t, anUnlistedMeasurement),
		"a vendor-chained report with the debug marker, listed":    vendor.launchedAs(t, 0x11, true),
	} {
		// Founding asks this, and a restore's look the same with a firmware
		// minimum: both are asked.
		offer := aDevelopmentBoxOffer(t)
		bound := bindingOf(t, *offer)
		offer.Attestation = base64.StdEncoding.EncodeToString(report(bound))
		if err := checkOfferBeforeAnchoring(offer, s.acceptableMeasurement, s.verifySNPChain); err == nil {
			t.Errorf("founding accepted %s", name)
		}
		if _, err := checkTheReport(offer.Attestation, secureenclave.BindReportData(bound),
			s.acceptableMeasurement, s.verifySNPChain, s.minimumTCB); err == nil {
			t.Errorf("a restore's look accepted %s", name)
		}
	}

	// A founding attempt a development core kept here, whose stored offer
	// says a measurement went unchecked, is answered without it: a production
	// answer carries only what a production build decided.
	unchecked := hex.EncodeToString(launchedAt(anUnlistedMeasurement))
	if err := s.DataStore.SaveFoundingAttempt(store.FoundingAttempt{ID: "kept-by-development", MachineURL: "http://machine",
		State: store.AttemptFounded, Offer: `{"unchecked_measurement":"` + unchecked + `"}`}); err != nil {
		t.Fatal(err)
	}
	if kept, err := s.DataStore.FoundingAttempt("kept-by-development"); err != nil || kept.UncheckedMeasurement != unchecked {
		t.Fatalf("the store did not read the kept field back, so this case proves nothing: %+v %v", kept, err)
	}
	rec := httptest.NewRecorder()
	s.handleListFoundingAttempts(rec, httptest.NewRequest(http.MethodGet, "/api/pairing/attempts", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "kept-by-development") ||
		strings.Contains(rec.Body.String(), "unchecked_measurement") {
		t.Fatalf("a production core's list of attempts says a measurement went unchecked: %d %s", rec.Code, rec.Body.String())
	}
	_, resumed := resume(t, s, "kept-by-development")
	if resumed.ID != "kept-by-development" || resumed.UncheckedMeasurement != "" {
		t.Fatalf("a production core's answer about a kept attempt says a measurement went unchecked: %+v", resumed)
	}

	// An attempt a development core kept part way, in any state after it
	// took the offer, is checked again under this build's rules before the
	// production core sends anything to the machine: a development-root
	// report, or a vendor-chained one with the debug marker, is refused.
	for name, report := range map[string]func(string) []byte{
		"development root": theDevelopmentReportAt(t, secureenclave.DevMeasurement()),
		"debug marker":     vendor.launchedAs(t, 0x11, true),
	} {
		for _, state := range theStatesAfterTheOffer {
			id := "kept-" + strings.ReplaceAll(name, " ", "-") + "-" + state
			machine, hits := aCountingMachine(t)
			keepAnAttempt(t, s, id, state, machine.URL, report)
			refusedWithNothingSent(t, s, id, hits, "read its memory")
		}
	}
}

// aDevelopmentCoreHasRunIn builds a development core, runs it on dir until it
// serves, has it make its pairing offer and attest itself, and stops it.
func aDevelopmentCoreHasRunIn(t *testing.T, dir string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "core-dev")
	build := exec.Command("go", "build", "-ldflags", "-X identity-agent-core/buildmode.rawMode=dev", "-o", bin, "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("a development core could not be built: %v %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "AGENT_DATA_DIR="+dir, "PORT="+strconv.Itoa(port), "HOME="+t.TempDir())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	for i := 0; ; i++ {
		if resp, err := http.Get(base + "/api/provisioning/pairing"); err == nil {
			resp.Body.Close()
			break
		}
		if i > 300 {
			t.Fatal("the development core did not come up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if resp, err := http.Get(base + "/api/attestation"); err == nil {
		resp.Body.Close()
	}
	if entries, _ := os.ReadDir(dir); len(entries) == 0 {
		t.Fatal("the development core wrote nothing to its directory")
	}
}
