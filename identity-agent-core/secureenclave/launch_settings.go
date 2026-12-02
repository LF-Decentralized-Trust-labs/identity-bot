package secureenclave

import (
	"bytes"
	"fmt"
)

// What a sealed machine was launched with, and which launches an owner accepts.
//
// POLICY is chosen by whoever launches the machine and is not part of the
// launch measurement: the same software can be launched with debugging
// allowed, or with a migration agent allowed, and measure exactly the same. A
// migration agent is part of what the machine trusts (it can move the
// machine's memory elsewhere), so a machine launched with one allowed is not
// the machine its measurement describes. An owner therefore accepts a report
// only at a POLICY value on a short list of whole values, never by looking at
// single bits. A bit a later firmware defines is then refused until somebody
// decides what it means and adds a value on purpose.
//
// The accepted values, with every field decided:
//
//	bits 7:0, 15:8  minimum firmware ABI   0.0: no minimum is asked of the launcher
//	bit 16          SMT allowed            1: these machines run with SMT on
//	bit 17          reserved               1: the hardware requires it
//	bit 18          migration agent        0: refused, in both realms
//	bit 19          debugging              0 for production, 1 for development
//	bit 20          single socket          0: not asked of the launcher
//	bits 63:21      reserved or newer      0: refused until decided
//
// What this does not do: a launcher that asks for something stricter (SMT
// off, a single socket, a minimum firmware version) is refused too, because
// its value is not listed. Accepted by design for now: a value is added here,
// in the Dart list and in the vector file when a launcher needs one.
//
// The Dart verifier in packages/agent_client holds the same list, and both are
// tested against launch-settings-vectors.json in this directory.
const (
	// LaunchPolicyProduction is the POLICY of a machine launched for production.
	LaunchPolicyProduction uint64 = 0x30000

	// LaunchPolicyDevelopment is the POLICY of a machine launched for
	// development on real hardware: production's, with debugging allowed.
	LaunchPolicyDevelopment uint64 = 0xb0000

	// launchPolicyDevelopmentReport is the POLICY a development attestation
	// report carries (GenerateDevSNPReport): the debug bit alone. No hardware
	// produces it, because the hardware requires bit 17.
	launchPolicyDevelopmentReport uint64 = policyDebugBit
)

// AcceptedLaunchPolicies is every POLICY value an owner of that realm accepts.
func AcceptedLaunchPolicies(dev bool) []uint64 {
	if dev {
		return []uint64{LaunchPolicyDevelopment, launchPolicyDevelopmentReport}
	}
	return []uint64{LaunchPolicyProduction}
}

// LaunchPolicyAccepted reports whether an owner of that realm accepts a
// machine launched with this POLICY. The whole value must be on the list.
func LaunchPolicyAccepted(policy uint64, dev bool) bool {
	for _, accepted := range AcceptedLaunchPolicies(dev) {
		if policy == accepted {
			return true
		}
	}
	return false
}

// NamesAMigrationAgent reports whether the report names a migration agent's
// report id. A machine with none carries a field of one repeated filler byte:
// the hardware writes ones (read from reports of real machines), and a
// development attestation report leaves zeros. Anything else is an id.
func (p *ParsedReport) NamesAMigrationAgent() bool {
	return !allZero(p.ReportIDMA) && !bytes.Equal(p.ReportIDMA, bytes.Repeat([]byte{0xFF}, len(p.ReportIDMA)))
}

// LaunchSettingsRefused says why an owner of that realm refuses the way this
// machine was launched, or nil when it accepts it. Every place that decides
// whether to rely on a report asks this, so the list is applied in one way.
func (p *ParsedReport) LaunchSettingsRefused(dev bool) error {
	if !LaunchPolicyAccepted(p.Policy, dev) {
		return fmt.Errorf("this machine was launched with settings this owner does not accept "+
			"(launch policy %#x), so it is not known to keep what it holds private", p.Policy)
	}
	if p.NamesAMigrationAgent() {
		return fmt.Errorf("this machine was launched with a migration agent, which can move " +
			"what the machine holds somewhere else")
	}
	return nil
}
