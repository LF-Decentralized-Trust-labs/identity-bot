package server

import (
	"encoding/binary"

	"identity-agent-core/buildmode"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/secureenclave"
)

// Fixtures that stand in for a machine's sealed hardware: the report it
// offers, and an owner's device that accepts it. Outside any _test.go file for
// the reason fixtures_for_tests.go gives, and reached the same way.

// stubBoxMeasurement fills the measurement of the stand-in machine's report.
const stubBoxMeasurement = 0x11

// A report shaped the way the hardware produces one, so the checks are
// exercised rather than described. Launched as the build under test would
// launch a machine: with the debug marker in a development build, which is how
// a machine is launched for development, and without it otherwise.
func syntheticReport(bindTo string, measurement byte) []byte {
	return syntheticReportLaunched(bindTo, measurement, buildmode.IsDev())
}

// syntheticReportLaunched is syntheticReport launched with the debug marker
// set or not, whatever the build.
func syntheticReportLaunched(bindTo string, measurement byte, debug bool) []byte {
	raw := make([]byte, secureenclave.ReportSize)
	policy := secureenclave.LaunchPolicyProduction
	if debug {
		policy = secureenclave.LaunchPolicyDevelopment // production's, with debugging allowed
	}
	binary.LittleEndian.PutUint64(raw[0x08:], policy)      // POLICY
	copy(raw[0x50:], secureenclave.BindReportData(bindTo)) // REPORT_DATA
	for i := 0; i < secureenclave.MeasurementSize; i++ {
		raw[0x90+i] = measurement
	}
	for i := 0; i < secureenclave.ChipIDSize; i++ {
		raw[0x1A0+i] = 0x5A // CHIP_ID must not be masked
	}
	raw[0x2A0] = 0x01 // a signature must be present
	return raw
}

// acceptsThatBox configures an Identity Agent to adopt what aBoxThatProvesItself offers:
// the measurement is accepted, and the chain check stands in for AMD.
func acceptsThatBox(s *CoreServer) {
	measurement := make([]byte, secureenclave.MeasurementSize)
	for i := range measurement {
		measurement[i] = stubBoxMeasurement
	}
	s.AcceptedMeasurements = [][]byte{measurement}
	// A core made as a program makes one decides by its publisher's list.
	s.measurementPolicy = nil
	s.snpChainVerifier = func([]byte) error { return nil }
}

// aMachineThatCanAttest makes a real Identity Agent under test offer a report, the way a
// sealed one does. For the tests that pair with an actual CoreServer rather
// than a stand-in HTTP server.
//
// Restored on cleanup, because it is process-wide and a test that left it set
// would silently give every later test hardware it does not have.
func aMachineThatCanAttest(t coretypes.TB) {
	t.Helper()
	prev := snpReportForOffer
	snpReportForOffer = func(binding string) (*secureenclave.SNPReport, error) {
		return &secureenclave.SNPReport{Raw: syntheticReport(binding, stubBoxMeasurement)}, nil
	}
	t.Cleanup(func() { snpReportForOffer = prev })
}

// resetExpectedClaimForTest clears what an instance was told, so each test
// starts from a box nobody has spoken to.
func resetExpectedClaimForTest() {
	expectedClaim.Lock()
	defer expectedClaim.Unlock()
	expectedClaim.token, expectedClaim.ownerAID, expectedClaim.set = "", "", false
}

// aMachineThatProvesItself makes the machine a test starts next one that may
// found and that offers a report, and that nobody has spoken to: what a
// machine is offered as and told to expect is kept once for a process, and a
// test runs several machines in one.
func aMachineThatProvesItself(t coretypes.TB) {
	t.Helper()
	fresh := func() {
		resetLocalPairingOfferForTest()
		resetExpectedClaimForTest()
		resetPairingOfferForTest()
	}
	fresh()
	t.Cleanup(fresh)
	aMachineThatCanAttest(t)
	t.Cleanup(secureenclave.UseFoundingVerdict(func() secureenclave.FoundingVerdict {
		return secureenclave.FoundingVerdict{Permitted: true, Platform: "test"}
	}))
}
