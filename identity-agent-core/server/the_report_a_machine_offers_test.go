package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/buildmode"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// Which attestation report a machine offers, and which one an owner accepts,
// asked through the routes a running core mounts.
//
// A machine offers its hardware's report in either build mode. Where there is
// none, a development build offers the development report and a production
// build offers nothing.
//
// A production owner accepts only a report that chains to the hardware vendor
// at a measurement it lists. A development owner also accepts the development
// root's report at the development measurement, and a vendor-chained report at
// any measurement, saying so in its answer.

// hardwareState is what the hardware does when asked for a report.
type hardwareState struct {
	name   string
	report func(value string) (*secureenclave.SNPReport, error)
}

// theHardwareStates are present, absent and failing. Present answers a
// report a stand-in for real hardware would give; absent answers what a
// machine with no sealed hardware answers; failing answers nothing at all.
func theHardwareStates() []hardwareState {
	return []hardwareState{
		{"present", func(v string) (*secureenclave.SNPReport, error) {
			return &secureenclave.SNPReport{Raw: syntheticReport(v, stubBoxMeasurement)}, nil
		}},
		{"absent", func(string) (*secureenclave.SNPReport, error) {
			return nil, errors.New("no sealed hardware")
		}},
		{"failing", func(string) (*secureenclave.SNPReport, error) { return nil, nil }},
	}
}

// hardwareThat makes the hardware the founding and restore offers ask behave
// as h for the rest of the test.
func hardwareThat(t *testing.T, h hardwareState) {
	t.Helper()
	prev := snpReportForOffer
	snpReportForOffer = h.report
	t.Cleanup(func() { snpReportForOffer = prev })
}

// hardwareThatGives makes the hardware answer report(value).
func hardwareThatGives(t *testing.T, report func(value string) []byte) {
	t.Helper()
	hardwareThat(t, hardwareState{"given", func(v string) (*secureenclave.SNPReport, error) {
		return &secureenclave.SNPReport{Raw: report(v)}, nil
	}})
}

// theDevelopmentReportAt is a development-root report bound to value at
// measurement m.
func theDevelopmentReportAt(t *testing.T, m []byte) func(string) []byte {
	return func(v string) []byte {
		raw, err := secureenclave.GenerateDevSNPReport(v, m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
}

// isTheDevelopmentReport is a report the development attestation root signed.
func isTheDevelopmentReport(b64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 {
		return false
	}
	return secureenclave.VerifyDevSNPReport(raw) == nil
}

// hardwareGave is what the hardware gives for value in state h, base64, or
// empty where it gives nothing.
func hardwareGave(h hardwareState, value string) string {
	rep, err := h.report(value)
	if err != nil || rep == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(rep.Raw)
}

func onlyInAProductionBuild(t *testing.T) {
	t.Helper()
	if buildmode.IsDev() {
		t.Skip("pins what a production build does; build the test binary without the development flag")
	}
}

func onlyInADevelopmentBuild(t *testing.T) {
	t.Helper()
	if !buildmode.IsDev() {
		t.Skip("exercises a development build; build the test binary with " +
			"-ldflags \"-X identity-agent-core/buildmode.rawMode=dev\"")
	}
}

// The founding offer, as POST /api/pairing/begin answers it.
func beginOffer(t *testing.T, m *foundingMachine) pairingBeginResponse {
	t.Helper()
	status, body := post(t, m, "/api/pairing/begin", []byte("{}"))
	if status != http.StatusOK {
		t.Fatalf("begin: %d %s", status, body)
	}
	var offer pairingBeginResponse
	if err := json.Unmarshal(body, &offer); err != nil {
		t.Fatal(err)
	}
	return offer
}

func bindingOf(t *testing.T, offer pairingBeginResponse) string {
	t.Helper()
	bound, err := iacrypto.PairingOfferBinding(offer.PublicKey, offer.NextPublicKey,
		offer.NextPostQuantumDigest, offer.BackupSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// The pairing offer, as GET /api/provisioning/pairing answers it.
func provisioningOffer(t *testing.T, m *foundingMachine) pairingOffer {
	t.Helper()
	resp, err := m.srv.Client().Get(m.srv.URL + "/api/provisioning/pairing")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pairing: %d", resp.StatusCode)
	}
	var offer pairingOffer
	if err := json.NewDecoder(resp.Body).Decode(&offer); err != nil {
		t.Fatal(err)
	}
	return offer
}

// restoreOfferAttestation is the report a fresh machine's restore offer
// carries for nonce, and the value it must be bound to.
func restoreOfferAttestation(t *testing.T, w *aCheckWorld, id, nonce string) (string, string) {
	t.Helper()
	st, out := callRestore(t, w.fresh.buildRouter(),
		httptest.NewRequest("GET", "/api/restore/exchanges/"+id+"/offer?nonce="+nonce, nil))
	if st != http.StatusOK {
		t.Fatalf("offer: %d %v", st, out)
	}
	got, _ := out["attestation"].(string)
	binding, _ := out["attestation_binding"].(string)
	return got, iacrypto.RestoreReportValue(binding, nonce)
}

// --- what a machine offers ---------------------------------------------

// A production build never offers the development report. Through the
// founding offer, with the hardware present, absent or failing, it offers
// exactly what the hardware gave, or nothing. The pairing offer asks the
// hardware directly rather than through the stand-in, so on a machine without
// sealed hardware it offers nothing in every state, and never the development
// report.
func TestAProductionBuildOffersOnlyWhatItsHardwareGives(t *testing.T) {
	onlyInAProductionBuild(t)
	for _, h := range theHardwareStates() {
		t.Run(h.name, func(t *testing.T) {
			aMachineThatMayFound(t)
			m := aFoundingMachine(t)
			hardwareThat(t, h)

			offer := beginOffer(t, m)
			if isTheDevelopmentReport(offer.Attestation) {
				t.Fatal("a production build's founding offer carries the development report")
			}
			if want := hardwareGave(h, bindingOf(t, offer)); offer.Attestation != want {
				t.Fatalf("the founding offer carries %d bytes of base64, the hardware gave %d",
					len(offer.Attestation), len(want))
			}

			p := provisioningOffer(t, m)
			if isTheDevelopmentReport(p.Attestation) {
				t.Fatal("a production build's pairing offer carries the development report")
			}
			if !secureenclave.SNPAvailable() && (p.Attestation != "" || p.AttestationBinding != "") {
				t.Fatalf("a production build without sealed hardware offered a report on pairing: %+v", p)
			}
		})
	}
}

// A production build never offers the development report on a restore's
// offer either, through GET /api/restore/exchanges/{id}/offer.
func TestAProductionBuildsRestoreOfferCarriesOnlyWhatItsHardwareGives(t *testing.T) {
	onlyInAProductionBuild(t)
	for _, h := range theHardwareStates() {
		t.Run(h.name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
				t.Fatalf("expect: %d", code)
			}
			_, id := w.begun(t)
			hardwareThat(t, h)

			got, value := restoreOfferAttestation(t, w, id, randomB64url())
			if isTheDevelopmentReport(got) {
				t.Fatal("a production build's restore offer carries the development report")
			}
			if want := hardwareGave(h, value); got != want {
				t.Fatalf("the restore offer carries %d bytes of base64, the hardware gave %d", len(got), len(want))
			}
		})
	}
}

// A production build never gives the development report through the public
// attestation either: without sealed hardware it has none.
func TestAProductionBuildsPublicAttestationIsNeverTheDevelopmentReport(t *testing.T) {
	onlyInAProductionBuild(t)
	if secureenclave.SNPAvailable() {
		t.Skip("this machine has sealed hardware; the case pinned here is a machine without it")
	}
	s := &CoreServer{attestationLimiter: newIPRateLimiter(60, time.Minute)}
	w := httptest.NewRecorder()
	s.handlePublicAttestation(w, httptest.NewRequest(http.MethodGet,
		"/api/attestation?challenge=a-value-the-caller-chose-just-now", nil))
	if bytes.Contains(w.Body.Bytes(), []byte(`"report"`)) {
		t.Fatalf("a production build without sealed hardware attested: %d %s", w.Code, w.Body.String())
	}
	if sealedHardwareStatus("any-binding", "", nil) != nil {
		t.Fatal("a production build without sealed hardware reported a sealed-hardware status")
	}
}

// A development machine offers its hardware's report where there is one,
// and the development report where there is none, through the founding offer
// and a restore's offer. The pairing offer asks the hardware directly, so on a
// machine without sealed hardware it offers the development report.
func TestADevelopmentMachineOffersItsHardwareReportAndOtherwiseTheDevelopmentOne(t *testing.T) {
	onlyInADevelopmentBuild(t)
	for _, h := range theHardwareStates() {
		t.Run(h.name, func(t *testing.T) {
			aMachineThatMayFound(t)
			m := aFoundingMachine(t)
			hardwareThat(t, h)

			offer := beginOffer(t, m)
			theOfferedReportIs(t, "founding offer", h, offer.Attestation, bindingOf(t, offer))

			if !secureenclave.SNPAvailable() {
				p := provisioningOffer(t, m)
				theDevelopmentReportBoundTo(t, "pairing offer", p.Attestation, p.AID)
			}

			w := aCheckOfABackup(t)
			if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
				t.Fatalf("expect: %d", code)
			}
			_, id := w.begun(t)
			hardwareThat(t, h)
			got, value := restoreOfferAttestation(t, w, id, randomB64url())
			theOfferedReportIs(t, "restore offer", h, got, value)
		})
	}
}

// theOfferedReportIs fails unless a development machine in state h offered
// the hardware's report where it gave one, and the development report bound to
// value where it did not.
func theOfferedReportIs(t *testing.T, what string, h hardwareState, b64, value string) {
	t.Helper()
	if want := hardwareGave(h, value); want != "" {
		if b64 != want {
			t.Fatalf("a development machine with hardware did not offer the hardware's report on its %s", what)
		}
		return
	}
	theDevelopmentReportBoundTo(t, what, b64, value)
}

// theDevelopmentReportBoundTo fails unless b64 is the development report,
// launched at the development measurement, bound to value.
func theDevelopmentReportBoundTo(t *testing.T, what, b64, value string) {
	t.Helper()
	if !isTheDevelopmentReport(b64) {
		t.Fatalf("a development build's %s does not carry the development report", what)
	}
	raw, _ := base64.StdEncoding.DecodeString(b64)
	parsed, err := secureenclave.ParseSNPReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Measurement, secureenclave.DevMeasurement()) {
		t.Fatalf("a development build's %s is not launched at the development measurement", what)
	}
	if !bytes.Equal(parsed.ReportData, secureenclave.BindReportData(value)) {
		t.Fatalf("a development build's %s is bound to something else", what)
	}
}

// --- a stand-in for the hardware vendor ----------------------------------

// aHardwareVendor is a throwaway root, intermediate and chip certificate,
// served the way the vendor's certificate service serves them, so a report
// can be checked by the real chain code without leaving the test.
type aHardwareVendor struct {
	srv  *httptest.Server
	chip *ecdsa.PrivateKey
}

func aHardwareVendorStandIn(t *testing.T) *aHardwareVendor {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(serial int64, name string, ca bool, pub *ecdsa.PublicKey, parent *x509.Certificate,
		signer *ecdsa.PrivateKey) *x509.Certificate {
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rootKey, interKey, chipKey := newKey(), newKey(), newKey()
	root := issue(1, "a test root", true, &rootKey.PublicKey, nil, rootKey)
	inter := issue(2, "a test intermediate", true, &interKey.PublicKey, root, rootKey)
	chip := issue(3, "a test chip", false, &chipKey.PublicKey, inter, interKey)

	var chain bytes.Buffer
	for _, c := range []*x509.Certificate{inter, root} {
		chain.WriteString("-----BEGIN CERTIFICATE-----\n")
		chain.WriteString(base64.StdEncoding.EncodeToString(c.Raw))
		chain.WriteString("\n-----END CERTIFICATE-----\n")
	}
	v := &aHardwareVendor{chip: chipKey}
	v.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cert_chain") {
			_, _ = w.Write(chain.Bytes())
			return
		}
		_, _ = w.Write(chip.Raw)
	}))
	t.Cleanup(v.srv.Close)
	return v
}

// signedAt is a report bound to value at measurement m, signed by key in the
// layout a report carries: r then s, each 72 bytes little-endian, over
// everything before them, with SHA-384.
func signedAt(t *testing.T, key *ecdsa.PrivateKey, value string, m byte) []byte {
	t.Helper()
	return signedLaunched(t, key, syntheticReport(value, m))
}

// signedLaunched is raw signed by key.
func signedLaunched(t *testing.T, key *ecdsa.PrivateKey, raw []byte) []byte {
	t.Helper()
	digest := sha512.Sum384(raw[:0x2A0])
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	put := func(at int, n *big.Int) {
		field := raw[at : at+72]
		clear(field)
		be := n.Bytes()
		for i, b := range be {
			field[len(be)-1-i] = b
		}
	}
	put(0x2A0, r)
	put(0x2A0+72, s)
	return raw
}

// reportAt is the vendor's chip signing a report at measurement m, launched
// as the build under test launches a machine (syntheticReport).
func (v *aHardwareVendor) reportAt(t *testing.T, m byte) func(string) []byte {
	return func(value string) []byte { return signedAt(t, v.chip, value, m) }
}

// launchedAs is the vendor's chip signing a report at measurement m, launched
// with the debug marker or not, whatever the build.
func (v *aHardwareVendor) launchedAs(t *testing.T, m byte, debug bool) func(string) []byte {
	return func(value string) []byte { return signedLaunched(t, v.chip, syntheticReportLaunched(value, m, debug)) }
}

// checks makes s check reports the real way: its own development and vendor
// code, with the vendor's service at this stand-in.
func (v *aHardwareVendor) checks(s *CoreServer) {
	s.snpChainVerifier = nil
	s.snpVerifierOnce.Do(func() {
		s.snpVerifier = secureenclave.NewAMDKDSVerifier("")
		s.snpVerifier.BaseURL = v.srv.URL
		s.snpVerifier.HTTPClient = v.srv.Client()
	})
}

// anUnreachableVendor is a vendor service that does not answer.
func anUnreachableVendor(t *testing.T, s *CoreServer) {
	t.Helper()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	s.snpChainVerifier = nil
	s.snpVerifierOnce.Do(func() {
		s.snpVerifier = secureenclave.NewAMDKDSVerifier("")
		s.snpVerifier.BaseURL = down.URL
		s.snpVerifier.HTTPClient = down.Client()
	})
}

const anUnlistedMeasurement = 0x42

func launchedAt(b byte) []byte { return bytes.Repeat([]byte{b}, secureenclave.MeasurementSize) }

// aFoundingOffering is a machine whose hardware gives report, and an owner
// that checks reports the real way against vendor, accepting accepted.
func aFoundingOffering(t *testing.T, report func(string) []byte, vendor *aHardwareVendor,
	accepted ...[]byte) (*foundingMachine, *CoreServer, string) {
	t.Helper()
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	hardwareThatGives(t, report)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	owner.AcceptedMeasurements = accepted
	if vendor != nil {
		vendor.checks(owner)
	}
	return m, owner, code
}

func notFounded(t *testing.T, m *foundingMachine, rec *httptest.ResponseRecorder, a store.FoundingAttempt, why string) {
	t.Helper()
	if a.State == store.AttemptFounded {
		t.Fatalf("%s: %s", why, rec.Body.String())
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatalf("%s: the machine founded %s", why, id.AID)
	}
}

// --- what a production owner accepts -------------------------------------

// A production owner never founds on a development report, through
// POST /api/pairing/adopt: not when it names the development measurement as
// acceptable, and not when its chain check would accept anything, because the
// debug bit the development report carries is refused first.
func TestAProductionOwnerNeverFoundsOnADevelopmentReport(t *testing.T) {
	onlyInAProductionBuild(t)
	m, owner, code := aFoundingOffering(t, theDevelopmentReportAt(t, secureenclave.DevMeasurement()), nil)
	acceptsThatBox(owner)
	owner.AcceptedMeasurements = append(owner.AcceptedMeasurements, secureenclave.DevMeasurement())

	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "a production owner founded on a development report")
	if a.State != store.AttemptRefused || a.Reason != "attestation_refused" {
		t.Fatalf("a development report was not refused at its attestation: %d %s", rec.Code, rec.Body.String())
	}
}

// A production owner never accepts a development report on a restore's
// offer, through POST /api/restore/device/look, even naming the development
// measurement as acceptable and with a chain check that accepts anything.
func TestAProductionOwnerNeverAcceptsARestoreOfferWithADevelopmentReport(t *testing.T) {
	onlyInAProductionBuild(t)
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	hardwareThatGives(t, theDevelopmentReportAt(t, secureenclave.DevMeasurement()))
	w.owner.AcceptedMeasurements = append(w.owner.AcceptedMeasurements, secureenclave.DevMeasurement())
	floors := map[string]secureenclave.ReportedTCB{hex.EncodeToString(secureenclave.DevMeasurement()): {}}
	for k, v := range w.owner.MinimumTCB {
		floors[k] = v
	}
	w.owner.MinimumTCB = floors

	st, out := w.looked(t, code)
	if st != http.StatusUnprocessableEntity || out["code"] != "debug_allowed" {
		t.Fatalf("a production owner did not refuse a development report on a restore: %d %v", st, out)
	}
}

// A production build's chain check trusts the hardware vendor and nothing
// else: a report the development root signed, which the development check
// accepts, is refused. The vendor's service is a stand-in that knows no part,
// so nothing leaves the test.
func TestAProductionChainCheckRefusesWhatTheDevelopmentRootSigned(t *testing.T) {
	onlyInAProductionBuild(t)
	raw, err := secureenclave.DevAttestationReport("any value")
	if err != nil {
		t.Fatal(err)
	}
	if err := secureenclave.VerifyDevSNPReport(raw); err != nil {
		t.Fatalf("the development root did not verify its own report: %v", err)
	}
	amd := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(amd.Close)
	s := &CoreServer{}
	s.snpVerifierOnce.Do(func() {
		s.snpVerifier = secureenclave.NewAMDKDSVerifier("")
		s.snpVerifier.BaseURL = amd.URL
		s.snpVerifier.HTTPClient = amd.Client()
	})
	if err := s.verifySNPChain(raw); err == nil {
		t.Fatal("a production build's chain check accepted a report the development root signed")
	}
}

// A production owner founds on a vendor-chained report at a measurement it
// lists, and refuses the same report at a measurement it does not, through
// POST /api/pairing/adopt with the real chain code. What a development owner
// accepts at any measurement, production refuses. The founded answer carries
// only the keys it carried before (no unchecked_measurement).
func TestAProductionOwnerRefusesAVendorChainedMachineAtAnUnlistedMeasurement(t *testing.T) {
	onlyInAProductionBuild(t)
	vendor := aHardwareVendorStandIn(t)

	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(stubBoxMeasurement), secureenclave.DevMeasurement())
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "a production owner founded at a measurement it does not list")
	if a.Reason != "attestation_refused" || !strings.Contains(a.Error, "has not accepted") {
		t.Fatalf("the refusal is not the measurement's: %s", rec.Body.String())
	}
	answerKeysAreMains(t, rec.Body.Bytes())

	m, owner, code = aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(anUnlistedMeasurement))
	rec, a = adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("a production owner refused a vendor-chained machine it lists, so the stand-in proves nothing: %s",
			rec.Body.String())
	}
	answerKeysAreMains(t, rec.Body.Bytes())
}

// A production owner refuses a genuine vendor-chained report that carries the
// debug marker, at a measurement it lists, through POST /api/pairing/adopt:
// a machine launched for development is never founded by a production owner.
func TestAProductionOwnerRefusesAMachineLaunchedForDevelopment(t *testing.T) {
	onlyInAProductionBuild(t)
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.launchedAs(t, anUnlistedMeasurement, true), vendor,
		launchedAt(anUnlistedMeasurement))
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "a production owner founded on a machine launched for development")
	if !strings.Contains(a.Error, "read its memory") {
		t.Fatalf("the refusal is not the debug marker's: %s", rec.Body.String())
	}
}

// answerKeysAreMains fails if a founding attempt's answer has a key the
// answer did not have before development owners could accept an unlisted
// measurement.
func answerKeysAreMains(t *testing.T, body []byte) {
	t.Helper()
	mains := map[string]bool{"attempt_id": true, "exchange_id": true, "machine_url": true, "claimer_aid": true,
		"owner_aid": true, "kind": true, "machine_aid": true, "anchor_said": true, "expires_at": true,
		"standing": true, "state": true, "reason": true, "error": true, "created_at": true, "updated_at": true}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	for k := range got {
		if !mains[k] {
			t.Fatalf("a production answer carries %q, which it did not before: %s", k, body)
		}
	}
}

// A production restore look's answer never says a measurement went unchecked.
func TestAProductionRestoreLookNeverSaysAMeasurementWentUnchecked(t *testing.T) {
	onlyInAProductionBuild(t)
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	st, out := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("look: %d %v", st, out)
	}
	if _, has := out["measurement_not_checked"]; has {
		t.Fatalf("a production look says a measurement went unchecked: %v", out)
	}
}

// The development branches are never taken in a production build. The
// reports only those branches accept (a development-root report at the
// development measurement, a vendor-chained report at a measurement nobody
// listed) are refused through the adoption route, and the development
// branch's log line is never written: the log is captured here, in the test,
// so nothing in the core is added to observe it.
func TestNoDevelopmentBranchRunsInAProductionBuild(t *testing.T) {
	onlyInAProductionBuild(t)
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	vendor := aHardwareVendorStandIn(t)
	for name, report := range map[string]func(string) []byte{
		"a development-root report":                             theDevelopmentReportAt(t, secureenclave.DevMeasurement()),
		"a vendor-chained report at an unlisted value":          vendor.reportAt(t, anUnlistedMeasurement),
		"a vendor-chained report with the debug marker, listed": vendor.launchedAs(t, 0x11, true),
	} {
		m, owner, code := aFoundingOffering(t, report, vendor, secureenclave.DevMeasurement(), launchedAt(0x11))
		rec, a := adopt(t, owner, m.srv.URL, code, "")
		notFounded(t, m, rec, a, "a production owner accepted "+name)
	}
	if bytes.Contains(logged.Bytes(), []byte("DEVELOPMENT BUILD")) {
		t.Fatalf("a production build ran a development branch:\n%s", logged.String())
	}
}

// --- what a development owner accepts ------------------------------------

// A development owner founds on a machine offering a vendor-chained report at
// a measurement it has not listed, end to end through POST /api/pairing/adopt,
// with the chain checked by the real code against a stand-in for the vendor's
// certificate service. Its answer says the measurement was not checked.
func TestADevelopmentOwnerFoundsOnAVendorChainedMachineAtAnyMeasurement(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		secureenclave.DevMeasurement())

	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("a development owner did not found on a vendor-chained machine: %d %s", rec.Code, rec.Body.String())
	}
	var answer map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	if answer["unchecked_measurement"] != hex.EncodeToString(launchedAt(anUnlistedMeasurement)) {
		t.Fatalf("the answer does not say which measurement went unchecked: %s", rec.Body.String())
	}
}

// A development owner founds on a listed measurement without saying anything
// went unchecked.
func TestADevelopmentOwnersAnswerIsSilentWhereTheMeasurementWasListed(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(anUnlistedMeasurement))
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("a development owner did not found on a listed machine: %s", rec.Body.String())
	}
	answerKeysAreMains(t, rec.Body.Bytes())
}

// A development owner refuses a development-root report at any measurement
// other than the development one, listed or not.
func TestADevelopmentOwnerRefusesTheDevelopmentRootAtAnotherMeasurement(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	for name, listed := range map[string][][]byte{
		"unlisted": {secureenclave.DevMeasurement()},
		"listed":   {secureenclave.DevMeasurement(), launchedAt(anUnlistedMeasurement)},
	} {
		t.Run(name, func(t *testing.T) {
			m, owner, code := aFoundingOffering(t, theDevelopmentReportAt(t, launchedAt(anUnlistedMeasurement)),
				vendor, listed...)
			rec, a := adopt(t, owner, m.srv.URL, code, "")
			notFounded(t, m, rec, a, "a development owner founded on the development root at another measurement")
			if !strings.Contains(a.Error, "development root") {
				t.Fatalf("the refusal does not say why: %s", rec.Body.String())
			}
		})
	}
}

// A development owner founds on the development root at the development
// measurement, as before.
func TestADevelopmentOwnerFoundsOnTheDevelopmentRootAtTheDevelopmentMeasurement(t *testing.T) {
	onlyInADevelopmentBuild(t)
	m, owner, code := aFoundingOffering(t, theDevelopmentReportAt(t, secureenclave.DevMeasurement()),
		aHardwareVendorStandIn(t), secureenclave.DevMeasurement())
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("a development owner did not found a development machine: %s", rec.Body.String())
	}
	answerKeysAreMains(t, rec.Body.Bytes())
}

// A development owner refuses a report that neither root signed: one signed
// by a key the vendor's chip certificate does not hold.
func TestADevelopmentOwnerRefusesAReportNeitherRootSigned(t *testing.T) {
	onlyInADevelopmentBuild(t)
	stranger, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, func(v string) []byte { return signedAt(t, stranger, v, anUnlistedMeasurement) },
		vendor, secureenclave.DevMeasurement())
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "a development owner founded on a report neither root signed")
	if a.State != store.AttemptRefused {
		t.Fatalf("a report neither root signed was not refused: %s", rec.Body.String())
	}
}

// The vendor's service not answering is a wait in either build, never an
// acceptance: the attempt waits for the attestation service and founds
// nothing.
func TestAnUnreachableVendorIsAWaitInEitherBuild(t *testing.T) {
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), nil,
		launchedAt(anUnlistedMeasurement), secureenclave.DevMeasurement())
	anUnreachableVendor(t, owner)
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "an unreachable vendor was taken as an acceptance")
	if rec.Code != http.StatusAccepted || a.Reason != reasonWaitingForAttestation {
		t.Fatalf("an unreachable vendor gave %d %s %q", rec.Code, a.State, a.Reason)
	}
}

// A development owner's restore look accepts a vendor-chained machine at a
// measurement it has not listed and says so in its answer.
func TestADevelopmentRestoreLookSaysAMeasurementWentUnchecked(t *testing.T) {
	onlyInADevelopmentBuild(t)
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	vendor := aHardwareVendorStandIn(t)
	hardwareThatGives(t, vendor.reportAt(t, anUnlistedMeasurement))
	w.owner.AcceptedMeasurements = [][]byte{secureenclave.DevMeasurement()}
	vendor.checks(w.owner)

	st, out := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("a development owner refused a vendor-chained machine's restore offer: %d %v", st, out)
	}
	if out["measurement_not_checked"] != true || out["measurement"] != hex.EncodeToString(launchedAt(anUnlistedMeasurement)) {
		t.Fatalf("the look does not say the measurement went unchecked: %v", out)
	}
}

// A development owner refuses a machine launched as production: a genuine
// vendor-chained report without the debug marker, listed or not, through
// POST /api/pairing/adopt and the restore look. Neither realm's owner founds
// on the other's machine.
func TestADevelopmentOwnerRefusesAMachineLaunchedAsProduction(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	for name, listed := range map[string][][]byte{
		"unlisted": {secureenclave.DevMeasurement()},
		"listed":   {secureenclave.DevMeasurement(), launchedAt(anUnlistedMeasurement)},
	} {
		t.Run(name, func(t *testing.T) {
			m, owner, code := aFoundingOffering(t, vendor.launchedAs(t, anUnlistedMeasurement, false), vendor, listed...)
			rec, a := adopt(t, owner, m.srv.URL, code, "")
			notFounded(t, m, rec, a, "a development owner founded on a machine launched as production")
			if !strings.Contains(a.Error, "launched as production") {
				t.Fatalf("the refusal does not say why: %s", rec.Body.String())
			}
		})
	}

	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	hardwareThatGives(t, vendor.launchedAs(t, stubBoxMeasurement, false))
	vendor.checks(w.owner)
	st, out := w.looked(t, code)
	if st != http.StatusUnprocessableEntity || out["code"] != "launched_as_production" {
		t.Fatalf("a development owner's look did not refuse a machine launched as production: %d %v", st, out)
	}
}

// A development owner refuses a genuine vendor-chained report with the debug
// marker that is bound to other keys, through POST /api/pairing/adopt.
func TestADevelopmentOwnerRefusesAReportBoundToOtherKeys(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	other := vendor.reportAt(t, anUnlistedMeasurement)
	m, owner, code := aFoundingOffering(t, func(string) []byte { return other("other keys") }, vendor,
		secureenclave.DevMeasurement())
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	notFounded(t, m, rec, a, "a development owner founded on a report bound to other keys")
	if !strings.Contains(a.Error, "different keys") {
		t.Fatalf("the refusal is not the binding's: %s", rec.Body.String())
	}
}

// A development owner's restore look refuses a genuine vendor-chained report
// with the debug marker that is bound to another nonce, and releases nothing.
func TestADevelopmentRestoreLookRefusesAReportForAnotherNonce(t *testing.T) {
	onlyInADevelopmentBuild(t)
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, _ := w.begun(t)
	vendor := aHardwareVendorStandIn(t)
	signed := vendor.reportAt(t, anUnlistedMeasurement)
	hardwareThatGives(t, func(v string) []byte { return signed(v + "-another-nonce") })
	vendor.checks(w.owner)
	st, out := w.looked(t, code)
	if st != http.StatusUnprocessableEntity || out["code"] != "attestation_binding_mismatch" {
		t.Fatalf("a report for another nonce was not refused: %d %v", st, out)
	}
	if _, has := out["look_id"]; has {
		t.Fatalf("a refused look released something: %v", out)
	}
}

// The measurement a development owner did not check stays with the founding
// attempt: read back from the device's store, as a resume or the list of
// attempts answers it, not only on the answer that checked the offer.
func TestAnUncheckedMeasurementStaysWithTheAttempt(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		secureenclave.DevMeasurement())
	_, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("not founded: %+v", a)
	}
	want := hex.EncodeToString(launchedAt(anUnlistedMeasurement))
	kept, err := owner.DataStore.FoundingAttempt(a.ID)
	if err != nil || kept.UncheckedMeasurement != want {
		t.Fatalf("the device's store does not keep the unchecked measurement: %+v %v", kept, err)
	}
	rec, again := resume(t, owner, a.ID)
	if again.UncheckedMeasurement != want {
		t.Fatalf("a resumed attempt's answer lost the unchecked measurement: %s", rec.Body.String())
	}
}

// The check itself says a measurement went unchecked, so what a caller tells
// the person is what was decided, even where the owner's list changes while
// the chain is being checked.
func TestTheCheckItselfSaysAMeasurementWentUnchecked(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	offer := aDevelopmentBoxOffer(t)
	offer.Attestation = base64.StdEncoding.EncodeToString(vendor.reportAt(t, anUnlistedMeasurement)(bindingOf(t, *offer)))
	owner := &CoreServer{}
	vendor.checks(owner)
	asked := 0
	listChangesDuringTheCheck := func([]byte) bool { asked++; return asked > 1 }
	report, notChecked, err := checkTheOffersReport(offer, listChangesDuringTheCheck, owner.verifySNPChain)
	if err != nil {
		t.Fatal(err)
	}
	if !notChecked || keptOfferOf(offer, report, notChecked).UncheckedMeasurement == "" {
		t.Fatal("the check accepted an unlisted measurement and did not say so")
	}
	_, listedNotChecked, err := checkTheOffersReport(offer, func([]byte) bool { return true }, owner.verifySNPChain)
	if err != nil || listedNotChecked {
		t.Fatalf("a listed measurement was said to be unchecked: %v", err)
	}
}
