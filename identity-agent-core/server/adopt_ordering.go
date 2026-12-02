package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"identity-agent-core/buildmode"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
)

// checkOfferBeforeAnchoring decides whether a machine's offer may be founded
// on.
//
// Everything here has to happen before the owner identity anchors the
// founding, because an anchor is never withdrawn: once the owner's log seals
// an event over these keys, any party checking the two logs later finds them
// sound. A check that runs afterwards can only discover that the owner already
// said something they did not mean.
//
// acceptableMeasurement decides whether the software the machine launched is
// software this owner accepts. Which measurements those are is a question about
// who publishes and approves them, so it is answered elsewhere and passed in.
func checkOfferBeforeAnchoring(offer *pairingBeginResponse,
	acceptableMeasurement func([]byte) bool, verifyChain func([]byte) error) error {
	_, _, err := checkTheOffersReport(offer, acceptableMeasurement, verifyChain)
	return err
}

// checkTheOffersReport is checkOfferBeforeAnchoring, answering as well the
// report it accepted and whether its measurement went unchecked
// (checkTheReportFully), for a caller that tells the person what was checked.
func checkTheOffersReport(offer *pairingBeginResponse, acceptableMeasurement func([]byte) bool,
	verifyChain func([]byte) error) (*secureenclave.ParsedReport, bool, error) {

	if offer.Attestation == "" {
		return nil, false, fmt.Errorf("this box did not prove what it is, so it was not adopted. A machine " +
			"with no attestation may be an ordinary computer, or a sealed one whose proof was " +
			"removed in transit, and those look the same from here — so neither is taken on trust")
	}
	// The report must be about THESE keys. Without this it says only that some
	// sealed machine exists somewhere, which is true of every sealed machine
	// and says nothing about the one being adopted — a genuine report from any
	// of them would pass.
	expected, err := iacrypto.PairingOfferBinding(
		offer.PublicKey, offer.NextPublicKey, offer.NextPostQuantumDigest, offer.BackupSigningKey)
	if err != nil {
		return nil, false, fmt.Errorf("this box's offer is incomplete: %w", err)
	}
	return checkTheReportFully(offer.Attestation, secureenclave.BindReportData(expected),
		acceptableMeasurement, verifyChain, nil)
}

// attestationRefusal is a report refused, with the restore exchange's stable
// code beside the words founding has always said.
type attestationRefusal struct {
	code string
	err  error
}

func (a *attestationRefusal) Error() string { return a.err.Error() }
func (a *attestationRefusal) Unwrap() error { return a.err }

func refuseReport(code string, err error) error { return &attestationRefusal{code: code, err: err} }

// tcbMinimum is the firmware level a device accepts beside a measurement, or
// found false where its policy names none.
type tcbMinimum func(measurement []byte) (secureenclave.ReportedTCB, bool)

// checkTheReport is the one check of a machine's attestation report, for a
// founding and a restore alike: checkTheReportFully, without saying whether a
// measurement went unchecked.
func checkTheReport(attestationB64 string, wantReportData []byte, acceptableMeasurement func([]byte) bool,
	verifyChain func([]byte) error, minimum tcbMinimum) (*secureenclave.ParsedReport, error) {
	report, _, err := checkTheReportFully(attestationB64, wantReportData, acceptableMeasurement, verifyChain, minimum)
	return report, err
}

// checkTheReportFully is checkTheReport, saying as well whether a development
// build accepted the report at a measurement on no list (measurementNotChecked),
// which a production build never does. In order: the report data is
// wantReportData, debugging is off in a production build and required in a
// development build, the launch settings are ones this build accepts
// (secureenclave.LaunchSettingsRefused), the measurement is accepted, the
// firmware meets the minimum (where minimum is given), and last the AMD signature chain. The chain is last because it is the only step that
// goes to the network, and every earlier comparison of a report not yet known
// to be genuine can only refuse it: nothing is accepted until the chain passes.
func checkTheReportFully(attestationB64 string, wantReportData []byte, acceptableMeasurement func([]byte) bool,
	verifyChain func([]byte) error, minimum tcbMinimum) (report *secureenclave.ParsedReport, measurementNotChecked bool, err error) {
	if attestationB64 == "" {
		return nil, false, refuseReport("attestation_missing", fmt.Errorf("the machine did not prove what it is"))
	}
	raw, err := base64.StdEncoding.DecodeString(attestationB64)
	if err != nil {
		return nil, false, refuseReport("attestation_missing", fmt.Errorf("this box's attestation could not be read: %w", err))
	}
	report, err = secureenclave.ParseSNPReport(raw)
	if err != nil {
		return nil, false, refuseReport("attestation_missing", fmt.Errorf("this box's attestation is not usable: %w", err))
	}
	if !bytes.Equal(report.ReportData, wantReportData) {
		return nil, false, refuseReport("attestation_binding_mismatch", fmt.Errorf("this box's hardware vouched for different keys than the ones it "+
			"offered, so the keys did not come from the machine the proof describes"))
	}

	if secureenclave.DebugReportRefused(report.DebugAllowed(), buildmode.IsDev()) {
		return nil, false, refuseReport("debug_allowed", fmt.Errorf("this box was started in a state where whoever runs the hardware can "+
			"read its memory, so nothing it holds would be private"))
	}
	if buildmode.IsDev() && !report.DebugAllowed() {
		// A development owner founds only on a machine launched for
		// development, whose report carries the debug marker: a development
		// root report always does, and a machine on real hardware should be
		// launched with it for development and never for production (ADR-043
		// Amendment 1 states what follows when a launcher does otherwise). So
		// neither realm's owner founds on, or restores onto, the other's machine.
		return nil, false, refuseReport("launched_as_production", fmt.Errorf("this machine was launched as production; "+
			"a development build founds on, or restores onto, only a machine launched for development"))
	}
	// Debugging is one launch setting of several. The others are held to a
	// list of whole values, so a machine launched with a migration agent, or
	// with a setting nobody has decided on, is refused in either build.
	if err := report.LaunchSettingsRefused(buildmode.IsDev()); err != nil {
		return nil, false, refuseReport("launch_settings_not_accepted", err)
	}
	if report.DebugAllowed() && buildmode.IsDev() {
		// A development owner adopts a debug-attested box on purpose. The AMD KDS
		// chain check below still runs, so this remains a real sealed machine —
		// only the debug refusal is relaxed, and only in a development build.
		log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** adopting a debug-attested box — allowed only because this is a development build; production refuses it")
	}

	if acceptableMeasurement == nil {
		return nil, false, refuseReport("measurement_not_accepted", fmt.Errorf("this owner has no statement of which software is acceptable, and "+
			"treating that as 'any' would adopt a box running anything"))
	}
	unlisted := false
	if !acceptableMeasurement(report.Measurement) {
		if !buildmode.IsDev() {
			return nil, false, refuseReport("measurement_not_accepted", fmt.Errorf("this box launched software this owner has not accepted"))
		}
		// A development owner goes on, and accepts this measurement only if
		// the chain below shows the report came from the hardware vendor's
		// part (see the end of this function).
		unlisted = true
	}
	if minimum != nil {
		floor, ok := minimum(report.Measurement)
		switch {
		case !ok && !buildmode.IsDev():
			return nil, false, refuseReport("tcb_policy_missing", fmt.Errorf("this device's list sets no minimum firmware level for this software"))
		case ok && !secureenclave.TCBOf(report.ReportedTCB).AtLeast(floor):
			return nil, false, refuseReport("tcb_below_minimum", fmt.Errorf("this box runs firmware below the minimum this device accepts"))
		}
	}

	// And last, the check that makes the rest of them evidence.
	//
	// Everything above reads fields out of the report and compares them. A
	// report is 1184 bytes that anything can produce: the measurement is a
	// value its author chooses, so software emulating a sealed machine passes
	// every check so far. The signature, verified back to AMD's root, is what
	// separates "this machine says it is sealed" from "this machine is sealed".
	//
	// Deliberately not the operator's verification. The host running the
	// instance verifies chains too, and that establishes nothing for an owner:
	// it is the party a sealed VM exists to exclude, vouching for itself. This
	// runs on the owner's own machine, against AMD, or it is not a check.
	if verifyChain == nil {
		return nil, false, refuseReport("attestation_chain_invalid", fmt.Errorf("this owner cannot check whether the proof came from real AMD "+
			"hardware, and a proof nobody checked is a claim"))
	}
	if err := verifyChain(raw); err != nil {
		// An unreachable service is not a forgery. Kept separate because the
		// responses differ: a bad signature means this machine is not what it
		// says and must not be adopted, while an outage means nothing is known
		// yet and the answer is to try again.
		if errors.Is(err, secureenclave.ErrChainUnavailable) {
			return nil, false, refuseReport("attestation_chain_unavailable", fmt.Errorf("whether this box is genuine AMD hardware could not be "+
				"established, so it was not adopted rather than adopted on an unchecked "+
				"proof — this is usually temporary: %w", err))
		}
		return nil, false, refuseReport("attestation_chain_invalid", fmt.Errorf("this box's proof did not come from the AMD part it names: %w", err))
	}
	if buildmode.IsDev() {
		// Development only, and only for a report carrying the debug marker
		// (refused above otherwise). The development root's key is public in
		// the source, so a development owner already accepts a report anybody
		// can produce. A report that root signed must therefore carry the
		// development measurement, and nothing else. A report that chained to
		// the hardware vendor is accepted at any measurement: that gives up
		// nothing the public development key has not already given up, and it
		// lets development run the real chain check against real hardware.
		// It is said, for the caller to tell the person. Production
		// refused an unlisted measurement above and never gets here.
		if secureenclave.VerifyDevSNPReport(raw) == nil {
			if !bytes.Equal(report.Measurement, secureenclave.DevMeasurement()) {
				return nil, false, refuseReport("measurement_not_accepted", fmt.Errorf("this box's proof is signed by the "+
					"development root at a measurement other than the development one"))
			}
		} else if unlisted {
			measurementNotChecked = true
			log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** accepting a hardware-attested machine at measurement %x "+
				"without a measurement list; production refuses this", report.Measurement)
		}
	}
	return report, measurementNotChecked, nil
}

// acceptableMeasurement answers whether this owner accepts the software a box
// launched.
//
// The list of measurements an owner will accept has to come from somewhere, and
// nothing publishes one yet. Rather than invent an answer, this reports that
// there is no policy — which the caller above turns into a refusal, because a
// missing policy read as "accept anything" would make every other check here
// decorative.
//
// The deliberate consequence: adopting a sealed box requires a measurement
// policy. There is no longer an allow_unattested to set instead — a machine
// that will not say what it is is refused, full stop. That is the right failure
// while the question of who signs the measurement list is open, and it is the
// hook that question plugs into when it is answered.
func (s *CoreServer) acceptableMeasurement(measurement []byte) bool {
	accepted, _ := s.currentMeasurements()
	if len(accepted) == 0 {
		return false
	}
	for _, allowed := range accepted {
		if bytes.Equal(allowed, measurement) {
			return true
		}
	}
	return false
}

// verifySNPChain checks a report against AMD, on this machine.
//
// The verifier caches what it fetches, so it is built once and kept rather than
// made per adoption — otherwise adopting several instances would ask AMD for
// the same certificate each time, which is both wasteful and a good way to be
// rate-limited at the worst moment.
//
// AGENT_SNP_PRODUCT names the CPU family AMD's service knows. It defaults to
// Genoa, which also covers Siena and Bergamo — those are Zen 4c parts in the
// Genoa family, and asking for them by their own names returns 404.
func (s *CoreServer) verifySNPChain(report []byte) error {
	// A seam, and only a seam. It substitutes WHO checks the report — never
	// whether one is required. The flag that used to skip this entirely is
	// gone, so a test that wants a box adopted has to present a report and say
	// what would accept it, which is the shape production runs in.
	if s.snpChainVerifier != nil {
		return s.snpChainVerifier(report)
	}
	if buildmode.IsDev() {
		// A development build also trusts the development attestation root,
		// because a development machine without sealed hardware cannot produce
		// a report the hardware vendor signed. Tried first, as it needs no
		// network; a report it does not verify goes to the vendor's chain
		// below, exactly as in production, so a development machine on real
		// hardware is checked the real way. Production trusts only the vendor,
		// so it refuses a development report's signature; and a development
		// report also carries the debug bit, which production refuses before
		// this runs. Which measurement each root may vouch for is decided in
		// checkTheReport.
		if secureenclave.VerifyDevSNPReport(report) == nil {
			return nil
		}
	}
	s.snpVerifierOnce.Do(func() {
		s.snpVerifier = secureenclave.NewAMDKDSVerifier(os.Getenv("AGENT_SNP_PRODUCT"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return s.snpVerifier.VerifyChain(ctx, report)
}
