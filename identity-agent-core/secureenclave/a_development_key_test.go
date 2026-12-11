//go:build devsealedvolume

package secureenclave

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"identity-agent-core/buildmode"
)

// The development volume key: asked only in a development build, only on a
// development launch, bound to the guest policy alone, under its own purpose.
// Run in a development build with
//
//	go test -tags devsealedvolume -ldflags "-X identity-agent-core/buildmode.rawMode=dev" ./secureenclave

func launchedWithDebug(t *testing.T, debug bool) {
	t.Helper()
	prev := ownLaunchAllowsDebug
	ownLaunchAllowsDebug = func() (bool, error) { return debug, nil }
	t.Cleanup(func() { ownLaunchAllowsDebug = prev })
}

// The request, byte for byte: the VCEK named, GUEST_POLICY and TCB_VERSION
// selected with the level named as 0, VMPL 0, no SVN.
func TestTheDevelopmentKeyRequestBytes(t *testing.T) {
	req := developmentKeyRequest()
	want := make([]byte, 0x20)
	binary.LittleEndian.PutUint32(want[0x00:], 0b010)
	binary.LittleEndian.PutUint64(want[0x08:], 0b100001) // GUEST_POLICY and TCB_VERSION, TCB_VERSION 0
	if b := requestBytes(&req); !bytes.Equal(b, want) {
		t.Fatalf("the development key request is\n%x\nwant\n%x", b, want)
	}
	if developmentKeyFields&fieldMeasurement != 0 {
		t.Fatal("the development key is bound to the measurement, so the next image cannot open the volume")
	}
}

// The request the earlier release made, byte for byte: default key selection,
// TCB_VERSION alone selected at level 0.
func TestTheEarlierKeyRequestBytes(t *testing.T) {
	req := earlierKeyRequest()
	want := make([]byte, 0x20)
	binary.LittleEndian.PutUint64(want[0x08:], 1<<5)
	if b := requestBytes(&req); !bytes.Equal(b, want) {
		t.Fatalf("the earlier key request is\n%x\nwant\n%x", b, want)
	}
}

func TestADevelopmentKeyIsRefusedOnALaunchThatDoesNotAllowDebug(t *testing.T) {
	if !buildmode.IsDev() {
		t.Skip("needs a development build")
	}
	launchedWithDebug(t, false)
	asked := standInFirmware(t, keyResponse(0, counting(1)))
	for _, derive := range []func() ([]byte, error){
		func() ([]byte, error) { return DeriveDevelopmentKey("p") },
		DeriveEarlierDevelopmentVolumeKey,
	} {
		if _, err := derive(); err == nil || !strings.Contains(err.Error(), "debug") {
			t.Fatalf("derived a development key on a launch that does not allow debug: %v", err)
		}
	}
	if len(*asked) != 0 {
		t.Fatal("the firmware was asked for a key on a launch that does not allow debug")
	}
}

func TestADevelopmentKeyIsRefusedInABuildThatIsNotADevelopmentBuild(t *testing.T) {
	if buildmode.IsDev() {
		t.Skip("needs a production build with the tag")
	}
	launchedWithDebug(t, true)
	asked := standInFirmware(t, keyResponse(0, counting(1)))
	if _, err := DeriveDevelopmentKey("p"); err == nil {
		t.Fatal("a build that is not a development build derived a development key")
	}
	if _, err := DeriveEarlierDevelopmentVolumeKey(); err == nil {
		t.Fatal("a build that is not a development build derived the earlier key")
	}
	if len(*asked) != 0 {
		t.Fatal("the firmware was asked")
	}
}

// Recorded outputs for a stand-in firmware. Regenerating these to make the
// test pass is the mistake this guards against: every development volume would
// stop opening.
func TestTheDevelopmentKeysHaveNotChanged(t *testing.T) {
	if !buildmode.IsDev() {
		t.Skip("needs a development build")
	}
	launchedWithDebug(t, true)
	rsp := keyResponse(0, counting(0x80))
	copy(rsp[0x04:0x20], counting(0x40))
	asked := standInFirmware(t, rsp)

	dev, err := DeriveDevelopmentKey("tenant-data-volume-dev-v1")
	if err != nil {
		t.Fatal(err)
	}
	// Recorded once, computed by an HKDF-SHA384 written apart from this code.
	if want := "aba24ed7093c8a6c5fdf917ef1ed651fafb2629a70ed843d95ad0b234b92aca0"; hexOf(dev) != want {
		t.Fatalf("the development key is %x, want %s", dev, want)
	}
	earlier, err := DeriveEarlierDevelopmentVolumeKey()
	if err != nil {
		t.Fatal(err)
	}
	// Recorded once, computed by an HKDF-SHA384 written apart from this code.
	if want := "5c84267ff4abc7a55e4ea89d1aa8ac09e3d223b64b437f55654c2740fb41bb0c"; hexOf(earlier) != want {
		t.Fatalf("the earlier key is %x, want %s", earlier, want)
	}
	if bytes.Equal(dev, earlier) {
		t.Fatal("the development key equals the earlier key")
	}
	if got := (*asked)[0].GuestFieldSelect; got != fieldGuestPolicy|fieldTCBVersion {
		t.Fatalf("the development key asked for fields %#b", got)
	}
	if got := (*asked)[1].GuestFieldSelect; got != fieldTCBVersion {
		t.Fatalf("the earlier key asked for fields %#b", got)
	}
}
