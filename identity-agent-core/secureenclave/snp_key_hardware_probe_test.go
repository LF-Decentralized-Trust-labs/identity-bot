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
// never prints a key. Comparing digests between runs shows which launch facts
// each selection is bound to.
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
//   - before and after a firmware update: whether the selections without
//     TCB_VERSION change shows which firmware level the chip's key is taken at
//     when the guest names none.

func TestFirmwareKeySelectionsOnThisProcessor(t *testing.T) {
	report, err := getSNPReport(make([]byte, ReportDataSize))
	if err != nil {
		t.Skipf("not inside an SEV-SNP guest with its device open to this user: %v", err)
	}
	committedTCB := binary.LittleEndian.Uint64(report[0x1E0:])
	t.Logf("measurement   %s", hex.EncodeToString(report[offMeasurement:offMeasurement+MeasurementSize]))
	t.Logf("policy        %#x", binary.LittleEndian.Uint64(report[offPolicy:]))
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
		{"TCB_VERSION 0 only (no launch fact)", selecting(fieldTCBVersion, 0)},
		{"nothing selected (no launch fact)", selecting(0, 0)},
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
