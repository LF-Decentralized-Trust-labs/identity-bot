package server

import (
	"encoding/binary"

	"identity-agent-core/buildmode"
	"identity-agent-core/secureenclave"
)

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
