package server

import (
	"identity-agent-core/buildmode"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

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

// foundingAnswer is a founding attempt as it is answered. Only a development
// build says a measurement went unchecked: a production build answers without
// the field, even for an attempt a development build kept in the same data
// directory, so a production answer carries only what a production build
// decided.
func foundingAnswer(a store.FoundingAttempt) store.FoundingAttempt {
	if !buildmode.IsDev() {
		a.UncheckedMeasurement = ""
	}
	return a
}

// foundingAnswers is foundingAnswer of each.
func foundingAnswers(all []store.FoundingAttempt) []store.FoundingAttempt {
	out := make([]store.FoundingAttempt, len(all))
	for i, a := range all {
		out[i] = foundingAnswer(a)
	}
	return out
}
