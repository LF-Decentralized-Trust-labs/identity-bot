package server

import (
	"encoding/json"
	"errors"

	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// checkTheKeptOfferAgain applies this build's own rules again to the offer a
// founding attempt kept, before the step its state calls for acts on it.
//
// An attempt is kept on disk between steps, and the core that resumes it may
// not be the one that checked its offer: a production core may be started on
// a data directory a development core wrote, or the reverse, and a kept offer
// may have been changed on disk. So whatever was decided when the offer was
// taken is decided again here, under the rules of the build that is about to
// act:
//
//   - at every step after the offer was taken, the checks that need no
//     network: the report is bound to the kept offer's keys, the debug marker
//     is refused in a production build and required in a development build,
//     the measurement is one this owner accepts (or, in a development build,
//     the development measurement for the development root, or any
//     measurement for a report that chains to the hardware vendor);
//   - immediately before the owner identity anchors the founding, which
//     cannot be taken back, the whole check again, the chain included. The
//     vendor's certificates are cached in this process, so this asks the
//     vendor's service again only after a restart; where the service does not
//     answer, the attempt waits, as at the first check.
//
// A kept offer that no longer passes is refused as the first check would
// refuse it (attestation_refused, with its words), before anything is sent to
// the machine. Where the owner identity had already anchored the machine, it
// is given up for it, as an abandoned founding's is (ADR-087 decision 7). The
// measurement a development build did not check comes from this check too.
func (s *CoreServer) checkTheKeptOfferAgain(a *store.FoundingAttempt, params attemptParams) error {
	if a.State == store.AttemptStarted || store.AttemptIsFinal(a.State) {
		return nil
	}
	err := s.theKeptOfferPasses(a, params, a.State == store.AttemptChecked)
	var r *errRefuse
	if errors.As(err, &r) && a.MachineAID != "" {
		if gerr := s.giveUpIfItAnchored(a); gerr != nil {
			return wait(reasonWaitingForOwnerLog, "the founding was refused and the owner identity could not be given up yet: %v", gerr)
		}
	}
	return err
}

func (s *CoreServer) theKeptOfferPasses(a *store.FoundingAttempt, params attemptParams, beforeAnchoring bool) error {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(a.Offer), &offer); err != nil {
		return refuse(reasonInternal, "the kept offer cannot be read: %v", err)
	}
	accept, err := s.acceptableFor(params)
	if err != nil {
		return err
	}
	chain := theChainIsCheckedBeforeAnchoring
	if beforeAnchoring {
		chain = s.verifySNPChain
	}
	report, measurementNotChecked, err := checkTheOffersReport(&offer, accept, chain)
	if errors.Is(err, secureenclave.ErrChainUnavailable) {
		return wait(reasonWaitingForAttestation, "%v", err)
	} else if err != nil {
		return refuse(reasonAttestationRefused, "%v", err)
	}
	kept := keptOfferOf(&offer, report, measurementNotChecked)
	if raw, err := json.Marshal(kept); err == nil && string(raw) != a.Offer {
		a.Offer = string(raw)
	}
	a.UncheckedMeasurement = kept.UncheckedMeasurement
	return nil
}

// theChainIsCheckedBeforeAnchoring stands in for the chain check at the steps
// that only send to the machine: the chain is checked in full again before
// the owner identity anchors anything (checkTheKeptOfferAgain).
func theChainIsCheckedBeforeAnchoring([]byte) error { return nil }

// acceptableFor is which measurements this owner accepts for an attempt: its
// policy, and the measurements the person named on the request, if any.
func (s *CoreServer) acceptableFor(params attemptParams) (func([]byte) bool, error) {
	if len(params.AcceptedMeasurements) == 0 {
		return s.acceptableMeasurement, nil
	}
	extra, err := parseMeasurements(params.AcceptedMeasurements)
	if err != nil {
		return nil, refuse(reasonUnreadableMeasurement, "unreadable measurement: %v", err)
	}
	return s.acceptableOrOwnerNamed(extra), nil
}
