package server

import (
	"encoding/base64"

	"identity-agent-core/buildmode"
	"identity-agent-core/secureenclave"
)

// measurementNotChecked is the measurement a development build accepted a
// machine's report at without its being on the owner's list, in hex, or
// empty.
//
// A development owner accepts a report that chained to the hardware vendor at
// any measurement (checkTheReport). It says so to the person, beside the log
// line, so somebody looking at a development owner's answer can see the
// software the machine launched was not checked. Called only once the report
// has been accepted. A production build refuses an unlisted measurement and
// this is always empty there.
func measurementNotChecked(attestationB64 string, accept func([]byte) bool) string {
	if !buildmode.IsDev() || accept == nil {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(attestationB64)
	if err != nil {
		return ""
	}
	report, err := secureenclave.ParseSNPReport(raw)
	if err != nil || accept(report.Measurement) {
		return ""
	}
	return report.MeasurementHex()
}
