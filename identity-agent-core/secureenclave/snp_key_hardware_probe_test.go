//go:build linux && snphardware

package secureenclave

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// A PROBE OF THE KEY DERIVATION, RUN ON A REAL SEALED MACHINE.
//
// The suite tests the bytes this package sends and reads; only the processor
// can show what it derives from them. This probe asks the firmware for keys
// under several field selections and prints, for each, the STATUS, whether the
// reserved bytes 04h–1Fh were zero, and a SHA-256 digest of DERIVED_KEY. It
// never prints a key. It also prints the report's public fields that are
// mixed into a key or describe the launch (measurement, policy, VMPL, signing
// key, host data, ID key digest and the firmware levels), so that a difference
// between two runs can be attributed.
//
// It is a test behind the snphardware build tag, so it is in no binary this
// repository builds and never runs in the ordinary suite. To run it, build the
// test binary for the guest and copy it in:
//
//	GOOS=linux GOARCH=amd64 go test -c -tags snphardware -o snp-key-probe ./secureenclave
//	sudo ./snp-key-probe -test.run TestFirmwareKeySelectionsOnThisProcessor -test.v
//
// Then compare the lines between launches on the same processor:
//
//   - the same image, launched the same way, twice: every digest the same;
//   - a different image: the selections that include MEASUREMENT differ;
//   - the same image with a different policy (debugging allowed, say): the
//     selections that include GUEST_POLICY differ;
//   - before and after the host changes its firmware or its reported level:
//     whether the selections without TCB_VERSION change.

func TestFirmwareKeySelectionsOnThisProcessor(t *testing.T) {
	report, err := getSNPReport(make([]byte, ReportDataSize))
	if err != nil {
		t.Skipf("not inside an SEV-SNP guest with its device open to this user: %v", err)
	}
	committedTCB := binary.LittleEndian.Uint64(report[0x1E0:])
	t.Logf("measurement   %s", hex.EncodeToString(report[offMeasurement:offMeasurement+MeasurementSize]))
	t.Logf("policy        %#x", binary.LittleEndian.Uint64(report[offPolicy:]))
	t.Logf("vmpl          %d", binary.LittleEndian.Uint32(report[0x30:]))
	t.Logf("signing key   %d (0 VCEK, 1 VLEK, 7 none)", (binary.LittleEndian.Uint32(report[offSignerInfo:])>>2)&7)
	t.Logf("host data     %s", hex.EncodeToString(report[offHostData:offHostData+32]))
	t.Logf("id key digest %s", hex.EncodeToString(report[0xE0:0x110]))
	t.Logf("current tcb   %#016x", binary.LittleEndian.Uint64(report[0x38:]))
	t.Logf("reported tcb  %#016x", binary.LittleEndian.Uint64(report[offReportedTCB:]))
	t.Logf("committed tcb %#016x", committedTCB)

	sealed := sealedKeyRequest()
	withKeySel := func(r snpKeyRequest, sel uint32) snpKeyRequest {
		r.KeySelect = keyRootVCEKFamily | sel<<keySelShift
		return r
	}
	selecting := func(fields uint64, tcb uint64) snpKeyRequest {
		r := sealed
		r.GuestFieldSelect = fields
		r.TCBVersion = tcb
		return r
	}

	for _, c := range []struct {
		name string
		req  snpKeyRequest
	}{
		{"this software's request (MEASUREMENT, GUEST_POLICY; VCEK)", sealed},
		{"the same, KEY_SEL 0 (the firmware's default key)", withKeySel(sealed, 0)},
		{"MEASUREMENT, GUEST_POLICY, TCB_VERSION 0", selecting(fieldMeasurement|fieldGuestPolicy|fieldTCBVersion, 0)},
		{"MEASUREMENT, GUEST_POLICY, TCB_VERSION committed", selecting(fieldMeasurement|fieldGuestPolicy|fieldTCBVersion, committedTCB)},
		{"MEASUREMENT only", selecting(fieldMeasurement, 0)},
		{"GUEST_POLICY only", selecting(fieldGuestPolicy, 0)},
		{"TCB_VERSION=0 selected, nothing else", selecting(fieldTCBVersion, 0)},
		{"nothing selected", selecting(0, 0)},
	} {
		req := c.req
		rsp, err := askFirmwareForKeyHere(&req)
		if err != nil {
			t.Logf("%-58s refused: %v", c.name, err)
			continue
		}
		status := binary.LittleEndian.Uint32(rsp[keyRspStatusOffset:])
		reservedZero := allZero(rsp[keyRspReservedFrom:keyRspKeyOffset])
		digest := sha256.Sum256(rsp[keyRspKeyOffset : keyRspKeyOffset+keyRspDerivedKeyLen])
		wipe(rsp)
		t.Logf("%-58s status %#x  reserved 04h-1Fh zero: %-5v  sha256(DERIVED_KEY) %x",
			c.name, status, reservedZero, digest)
	}
}
