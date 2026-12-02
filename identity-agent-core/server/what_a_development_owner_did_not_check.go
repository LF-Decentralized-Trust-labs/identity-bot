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

// keptOfferOf is offer with the measurement of its report, report, where the
// check of it said the measurement went unchecked (measurementNotChecked).
func keptOfferOf(offer *pairingBeginResponse, report *secureenclave.ParsedReport, measurementNotChecked bool) keptOffer {
	kept := keptOffer{pairingBeginResponse: offer}
	if report != nil && measurementNotChecked {
		kept.UncheckedMeasurement = report.MeasurementHex()
	}
	return kept
}
