package server

import "identity-agent-core/secureenclave"

// keptOffer is a machine's offer as an owner's device keeps it with a
// founding attempt: the offer as received and, where a development build
// accepted it at a measurement on no list, that measurement in hex. Kept in
// the one JSON value, so the attempt's every later answer carries it. Absent
// in a production build, which keeps the offer as received.
type keptOffer struct {
	*pairingBeginResponse
	UncheckedMeasurement string `json:"unchecked_measurement,omitempty"`
}

// keptOfferOf is offer with what the check of its report, report, did not
// check.
func keptOfferOf(offer *pairingBeginResponse, report *secureenclave.ParsedReport) keptOffer {
	kept := keptOffer{pairingBeginResponse: offer}
	if report != nil && report.MeasurementNotChecked {
		kept.UncheckedMeasurement = report.MeasurementHex()
	}
	return kept
}
