package secureenclave

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unsafe"
)

// The attestation side of the guest device, pinned to its sources the same way
// the key request is (snp_key_request_test.go): AMD's SEV-SNP firmware ABI
// specification, publication 56860 revision 1.54, and Linux's sev-guest.h.

// struct snp_guest_request_ioctl: a byte, padding to 8, then three 64-bit
// fields, the last being exitinfo2 with the firmware's error in its low half.
func TestTheRequestEnvelopeIsLaidOutAsTheHeader(t *testing.T) {
	var a snpGuestRequestIoctl
	if got := unsafe.Sizeof(a); got != 32 {
		t.Fatalf("snp_guest_request_ioctl is %d bytes, want 32", got)
	}
	for _, f := range []struct {
		name      string
		got, want uintptr
	}{
		{"msg_version", unsafe.Offsetof(a.MsgVersion), 0},
		{"req_data", unsafe.Offsetof(a.ReqData), 8},
		{"resp_data", unsafe.Offsetof(a.RespData), 16},
		{"fw_error (exitinfo2 bits 31:0)", unsafe.Offsetof(a.FWError), 24},
		{"vmm_error (exitinfo2 bits 63:32)", unsafe.Offsetof(a.VMMError), 28},
	} {
		if f.got != f.want {
			t.Errorf("%s is at %d, want %d", f.name, f.got, f.want)
		}
	}
}

// _IOWR('S', nr, struct snp_guest_request_ioctl).
func TestTheIoctlNumbersAreTheHeaders(t *testing.T) {
	iowr := func(nr uint32) uint32 {
		const dirReadWrite = 3
		return dirReadWrite<<30 | uint32(unsafe.Sizeof(snpGuestRequestIoctl{}))<<16 | uint32('S')<<8 | nr
	}
	if snpGetReportIoctl != iowr(0) {
		t.Errorf("SNP_GET_REPORT is %#x, want %#x", snpGetReportIoctl, iowr(0))
	}
	if snpGetDerivedKeyIoctl != iowr(1) {
		t.Errorf("SNP_GET_DERIVED_KEY is %#x, want %#x", snpGetDerivedKeyIoctl, iowr(1))
	}
}

// MSG_REPORT_REQ (table 20) is struct snp_report_req: REPORT_DATA at 00h, VMPL
// at 40h, and 44h–5Fh, holding KEY_SEL and reserved bytes, zero.
func TestTheReportRequestIsLaidOutAsTable20(t *testing.T) {
	var r snpReportReq
	if got := unsafe.Sizeof(r); got != 0x60 {
		t.Fatalf("MSG_REPORT_REQ is %#x bytes, want 0x60", got)
	}
	if unsafe.Offsetof(r.UserData) != 0x00 || unsafe.Offsetof(r.VMPL) != 0x40 || unsafe.Offsetof(r.Reserved) != 0x44 {
		t.Fatalf("MSG_REPORT_REQ fields are at %#x, %#x, %#x; want 0x00, 0x40, 0x44",
			unsafe.Offsetof(r.UserData), unsafe.Offsetof(r.VMPL), unsafe.Offsetof(r.Reserved))
	}
	if got := unsafe.Sizeof(snpReportResp{}); got != 4000 {
		t.Fatalf("snp_report_resp is %d bytes, want 4000", got)
	}
}

// reportResponse is a MSG_REPORT_RSP payload (table 23) in the driver's
// 4000-byte buffer.
func reportResponse(status, size uint32, report []byte) []byte {
	rsp := make([]byte, 4000)
	binary.LittleEndian.PutUint32(rsp[0x00:], status)
	binary.LittleEndian.PutUint32(rsp[0x04:], size)
	copy(rsp[0x20:], report)
	return rsp
}

func TestTheReportIsReadFromOffset20h(t *testing.T) {
	report := buildReport(nil)
	got, err := reportFrom(reportResponse(0, ReportSize, report))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, report) {
		t.Fatal("the report was not read from REPORT at 20h")
	}
}

func TestAMalformedReportResponseIsRefused(t *testing.T) {
	report := buildReport(nil)
	for _, c := range []struct {
		name string
		rsp  []byte
		says string
	}{
		{"invalid parameters", reportResponse(fwStatusInvalidParam, ReportSize, report), "0x16"},
		{"invalid key selection", reportResponse(fwStatusInvalidKey, ReportSize, report), "0x27"},
		{"short report", reportResponse(0, ReportSize-1, report), "report"},
		{"short buffer", reportResponse(0, ReportSize, report)[:0x20+ReportSize-1], "too short"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := reportFrom(c.rsp)
			if err == nil || got != nil {
				t.Fatalf("accepted: %d bytes, %v", len(got), err)
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("the refusal %q does not say %q", err, c.says)
			}
		})
	}
}

// ATTESTATION_REPORT (table 21) and the ECDSA P-384 signature inside it (table
// 115), by the numbers the tables print, so a constant cannot drift to a
// neighbouring field and still pass a fixture built from the same constant.
func TestTheReportOffsetsAreTable21(t *testing.T) {
	for _, f := range []struct {
		name      string
		got, want int
	}{
		{"POLICY", offPolicy, 0x08},
		{"PLATFORM_INFO", offPlatformInfo, 0x40},
		{"SIGNING_KEY word", offSignerInfo, 0x48},
		{"REPORT_DATA", offReportData, 0x50},
		{"MEASUREMENT", offMeasurement, 0x90},
		{"HOST_DATA", offHostData, 0xC0},
		{"REPORTED_TCB", offReportedTCB, 0x180},
		{"CHIP_ID", offChipID, 0x1A0},
		{"SIGNATURE", offSignature, 0x2A0},
		{"report size (through 49Fh)", ReportSize, 0x4A0},
		{"REPORT_DATA size", ReportDataSize, 0x90 - 0x50},
		{"MEASUREMENT size", MeasurementSize, 0xC0 - 0x90},
		{"CHIP_ID size", ChipIDSize, 0x1E0 - 0x1A0},
		{"chain check: REPORTED_TCB", reportTCBOffset, 0x180},
		{"chain check: CHIP_ID", reportChipIDOffset, 0x1A0},
		{"chain check: SIGNATURE", reportSignatureOffset, 0x2A0},
		{"chain check: signed bytes (00h to 29Fh)", reportSignedLength, 0x2A0},
		{"chain check: R and S (table 115)", ecdsaComponentLength, 0x48},
	} {
		if f.got != f.want {
			t.Errorf("%s is %#x, want %#x", f.name, f.got, f.want)
		}
	}
	if policyDebugBit != 1<<19 {
		t.Error("DEBUG is not POLICY bit 19 (table 8)")
	}
	if signerNone != 7 {
		t.Error("SIGNING_KEY None is not 7 (table 21)")
	}
}

// TCB_VERSION (table 3): BOOT_LOADER bits 7:0, TEE 15:8, SNP 55:48, MICROCODE
// 63:56.
func TestTheTCBVersionIsReadAsTable3(t *testing.T) {
	got := TCBOf(0x4433_0000_0000_2211)
	if want := (ReportedTCB{Bootloader: 0x11, TEE: 0x22, SNP: 0x33, Microcode: 0x44}); got != want {
		t.Fatalf("TCBOf read %+v, want %+v", got, want)
	}
}
