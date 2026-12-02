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
// may have been changed on disk. What is checked again depends on whether the
// owner identity has anchored the founding, which cannot be taken back:
//
//   - before it anchors (offered, prepare_sent, checked), everything, under
//     the running build's rules: the report is bound to the kept offer's keys,
//     the debug marker is refused in a production build and required in a
//     development build, the launch settings are ones this build accepts,
//     the measurement is one this owner accepts now (or,
//     in a development build, the development measurement for the development
//     root, or any measurement for a report that chains to the hardware
//     vendor). Without the network at offered and prepare_sent; at checked,
//     immediately before anchoring, the hardware vendor's chain too, which
//     waits as the first check does when the vendor's service does not answer.
//     A kept offer that no longer passes is refused as the first check would
//     refuse it (attestation_refused, with its words), before anything is sent
//     to the machine, and the attempt ends refused, as any refusal before
//     anchoring ends it;
//   - after it anchors (anchored, commit_sent, committed), only what
//     separates the two builds and does not change with time
//     (theKeptOfferIsOfThisBuild).
//
// This check never gives an owner identity up. The measurement a development
// build did not check comes from the check before anchoring.
func (s *CoreServer) checkTheKeptOfferAgain(a *store.FoundingAttempt, params attemptParams) error {
	switch a.State {
	case store.AttemptOffered, store.AttemptPrepareSent:
		return s.theKeptOfferPasses(a, params, false)
	case store.AttemptChecked:
		return s.theKeptOfferPasses(a, params, true)
	case store.AttemptAnchored, store.AttemptCommitSent, store.AttemptCommitted:
		return theKeptOfferIsOfThisBuild(a)
	}
	return nil
}

// theKeptOfferIsOfThisBuild checks, after the owner identity anchored the
// founding, that the kept offer is one this build could have founded on: its
// report is bound to the kept keys, it carries the debug marker in a
// development build and not in a production one, its launch settings are
// ones this build accepts, and a report the development root signed is at the
// development measurement. A founding anchored by a build that did not check
// the launch settings, on a machine launched with ones this build refuses, is
// therefore held here.
//
// The debug marker is what tells the two builds' foundings apart: every
// report a development build accepts carries it, and a production build
// refuses every report that does. So a production core never completes a
// founding a development core anchored, nor the reverse, without asking the
// vendor's service again. The owner's list of measurements is not applied: it
// was applied before anchoring, and a list that has since expired or rotated
// is no reason to leave a machine that took the commit. Nothing here depends
// on the clock or the network.
//
// A kept offer that fails is not refused for good, and nothing is given up:
// the attempt stays where it is, saying why (attestation_refused), and is
// left for the person to abandon, which asks the machine what became of the
// founding before anything is given up.
func theKeptOfferIsOfThisBuild(a *store.FoundingAttempt) error {
	var offer pairingBeginResponse
	if err := json.Unmarshal([]byte(a.Offer), &offer); err != nil {
		return wait(reasonInternal, "the kept offer cannot be read: %v", err)
	}
	anyMeasurement := func([]byte) bool { return true }
	if _, _, err := checkTheOffersReport(&offer, anyMeasurement, theChainIsCheckedBeforeAnchoring); err != nil {
		return wait(reasonAttestationRefused, "%v; the founding was anchored, so it is held until the person "+
			"abandons it, which asks the machine what became of it first", err)
	}
	return nil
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

// theChainIsCheckedBeforeAnchoring stands in for the chain check where the
// chain is not asked again: at the steps before anchoring that only send to
// the machine, and after anchoring. The chain is checked in full immediately
// before the owner identity anchors (checkTheKeptOfferAgain).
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
