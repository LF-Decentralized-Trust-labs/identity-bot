//go:build devsealedvolume

package secureenclave

import (
	"fmt"

	"identity-agent-core/buildmode"
)

// A DEVELOPMENT MACHINE'S VOLUME KEY, WHICH THE NEXT DEVELOPMENT IMAGE CAN DERIVE.
//
// A development machine is launched with the guest policy's DEBUG bit set, so
// its host can read and write its memory. Binding its disk to the software it
// runs protects nothing on it, and it stops the machine moving to a newer
// development image with its data. So a development build seals its volume with
// a key bound to the guest policy and not to the measurement: every development
// image launched with the development policy on one processor derives it, at
// any firmware level.
//
// This file is compiled only into a development build: the release pipeline
// sets the devsealedvolume build tag together with the development linker flag
// (package buildmode), and a production build has no code that asks for this
// key. A build with the tag that is not a development build refuses.

// DevelopmentKeyBuilt reports whether this build can derive the development
// volume key.
const DevelopmentKeyBuilt = true

// developmentKeyFields is what the development key is bound to: the guest
// policy, on this chip's own key, at a firmware level the guest names.
//
//   - The firmware always mixes in the VMPL, the host data, the ID key and
//     this field selection itself (ABI 1.58 table 18; sealedKeyFields says
//     which). The selection here is not the production one, so a development
//     key differs from a production key even under the same policy. A
//     production launch also has DEBUG clear, so the policy mixed in differs,
//     and the purpose strings differ besides.
//   - TCB_VERSION is selected and named as 0, the lowest level, which never
//     exceeds the committed level the firmware checks a requested level
//     against. Without it the key is
//     derived at the level the platform reports, which moves at every
//     firmware commit, and every development volume would stop opening at
//     each one. A debug guest gives its host everything already, so binding
//     its key to a level protects nothing.
const developmentKeyFields = fieldGuestPolicy | fieldTCBVersion

// developmentKeyRequest is the one MSG_KEY_REQ a development build makes for
// its volume.
func developmentKeyRequest() snpKeyRequest {
	return snpKeyRequest{
		KeySelect:        keyRootVCEKFamily | keySelVCEK,
		GuestFieldSelect: developmentKeyFields,
		TCBVersion:       0,
	}
}

// ownLaunchAllowsDebug reads this guest's own attestation report and says
// whether its policy lets the host debug it. A test in this package stands
// another in its place.
var ownLaunchAllowsDebug = func() (bool, error) {
	r, err := GetSNPReport("development-volume-key")
	if err != nil {
		return false, err
	}
	p, err := ParseSNPReport(r.Raw)
	if err != nil {
		return false, err
	}
	return p.DebugAllowed(), nil
}

// DeriveDevelopmentKey asks the processor for the development volume key for
// purpose. It refuses in a build that is not a development build, and in a
// guest whose own report says its host may not debug it: a development key is
// only ever made where the host can already read everything it protects.
func DeriveDevelopmentKey(purpose string) ([]byte, error) {
	if !buildmode.IsDev() {
		return nil, fmt.Errorf("this build carries the development volume key but is not a development build, so it derives none")
	}
	debug, err := ownLaunchAllowsDebug()
	if err != nil {
		return nil, fmt.Errorf("could not read this machine's own launch report, so no development key is derived: %w", err)
	}
	if !debug {
		return nil, fmt.Errorf("this machine was launched with a policy that does not let its host debug it, " +
			"so it is not a development machine and no development key is derived")
	}
	req := developmentKeyRequest()
	rsp, err := askFirmwareForKey(req)
	if err != nil {
		return nil, err
	}
	defer wipe(rsp)
	firmwareKey, err := firmwareKeyFrom(rsp)
	if err != nil {
		return nil, err
	}
	defer wipe(firmwareKey)
	return deriveForPurpose(firmwareKey, purpose), nil
}

// THE KEY DEVELOPMENT VOLUMES WERE SEALED WITH BEFORE THIS RELEASE.
//
// A development machine made before this release opens its volume only with
// the key that release derived. Package volume uses it once, to give such a
// volume the development key, and the next release removes it.

// earlierKeyRequest is the request that release made.
func earlierKeyRequest() snpKeyRequest {
	return snpKeyRequest{GuestFieldSelect: fieldTCBVersion}
}

// earlierKeyOffset is where that release read its key.
const earlierKeyOffset = 0x04

// DeriveEarlierDevelopmentVolumeKey derives the key a development volume made
// before this release is sealed with, under the same refusals as
// DeriveDevelopmentKey.
func DeriveEarlierDevelopmentVolumeKey() ([]byte, error) {
	if !buildmode.IsDev() {
		return nil, fmt.Errorf("not a development build, so the earlier development volume key is not derived")
	}
	debug, err := ownLaunchAllowsDebug()
	if err != nil {
		return nil, fmt.Errorf("could not read this machine's own launch report: %w", err)
	}
	if !debug {
		return nil, fmt.Errorf("this machine was launched with a policy that does not let its host debug it, so the earlier development volume key is not derived")
	}
	req := earlierKeyRequest()
	rsp, err := askFirmwareForKey(req)
	if err != nil {
		return nil, err
	}
	defer wipe(rsp)
	if len(rsp) != keyRspSize {
		return nil, fmt.Errorf("the firmware's key response is %d bytes, want %d", len(rsp), keyRspSize)
	}
	// STATUS is read as for any key.
	checked, err := firmwareKeyFrom(rsp)
	if err != nil {
		return nil, err
	}
	wipe(checked)
	key := append([]byte(nil), rsp[earlierKeyOffset:earlierKeyOffset+DerivedKeySize]...)
	defer wipe(key)
	if allZero(key) {
		return nil, fmt.Errorf("the firmware returned an all-zero key, which is not a key")
	}
	return deriveForPurpose(key, "tenant-data-volume-v1"), nil
}
