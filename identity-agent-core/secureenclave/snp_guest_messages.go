package secureenclave

import (
	"encoding/binary"
	"fmt"
	"log"
	"strings"
	"sync"
	"unsafe"
)

// THE MESSAGES A GUEST SENDS THE PROCESSOR'S SECURITY FIRMWARE, AND ITS ANSWERS.
//
// Every layout here is copied from its source, and each field cites the row it
// came from, so a reader can check it without trusting this file:
//
//   - "ABI 1.54" is AMD's "SEV Secure Nested Paging Firmware ABI
//     Specification", publication 56860, revision 1.54. Section 7.2 is key
//     derivation (tables 16 to 19) and section 7.3 is attestation (tables 20
//     to 23).
//   - "sev-guest.h" is the Linux user interface to the guest device,
//     include/uapi/linux/sev-guest.h. The driver takes a request and a
//     response buffer through struct snp_guest_request_ioctl, encrypts the
//     request to the firmware, decrypts the firmware's answer and copies its
//     payload unchanged into the response buffer. So a response buffer holds
//     the specification's message exactly, from its offset 00h.
//
// The structures are written for the in-memory layout the kernel reads on
// x86-64 (little-endian, natural alignment), and a test pins every offset and
// size, because a wrong offset here yields bytes of the right length rather
// than an error.

// snpGuestDevice is the guest device the Linux driver registers.
const snpGuestDevice = "/dev/sev-guest"

// snpGuestRequestIoctl is struct snp_guest_request_ioctl (sev-guest.h): the
// envelope every guest request travels in. 32 bytes.
type snpGuestRequestIoctl struct {
	// MsgVersion is msg_version: the message version, which must not be zero.
	MsgVersion uint8
	_          [7]byte // alignment before the 64-bit fields, as the C compiler lays it out
	// ReqData and RespData are req_data and resp_data: the addresses of the
	// request and the response buffer. Typed as pointers, not integers, so the
	// collector sees them and keeps what they point to (8 bytes each on the
	// 64-bit targets this runs on, as __u64 is).
	ReqData  unsafe.Pointer
	RespData unsafe.Pointer
	// FWError and VMMError are the two halves of exitinfo2: bits 31:0 are the
	// firmware's error code and bits 63:32 the hypervisor's, laid out as the
	// header's anonymous struct inside the union.
	FWError  uint32
	VMMError uint32
}

// The guest device's ioctl numbers (sev-guest.h): _IOWR('S', nr, struct
// snp_guest_request_ioctl), which is direction 3 in bits 31:30, the 32-byte
// argument size in bits 29:16, 'S' (53h) in bits 15:8 and nr in bits 7:0.
const (
	snpGetReportIoctl     = 0xC0205300 // SNP_GET_REPORT, nr 0
	snpGetDerivedKeyIoctl = 0xC0205301 // SNP_GET_DERIVED_KEY, nr 1
)

// snpMessageVersion is the message version this code speaks: version 1 of
// MSG_KEY_REQ and MSG_REPORT_REQ (ABI 1.54 table 100, message types 3 and 5).
const snpMessageVersion = 1

// ---------------------------------------------------------------------------
// Key derivation: MSG_KEY_REQ and MSG_KEY_RSP (ABI 1.54 section 7.2).

// snpKeyRequest is MSG_KEY_REQ (ABI 1.54 table 17), which sev-guest.h names
// struct snp_derived_key_req. 32 bytes.
type snpKeyRequest struct {
	// KeySelect is the 32-bit word at 00h. Bit 0 is ROOT_KEY_SELECT, bits 2:1
	// are KEY_SEL, bits 31:3 are reserved and must be zero. sev-guest.h names
	// the whole word root_key_select.
	KeySelect uint32
	// Reserved is the word at 04h, which must be zero.
	Reserved uint32
	// GuestFieldSelect is GUEST_FIELD_SELECT at 08h: which launch facts are
	// mixed into the key (ABI 1.54 table 18, the field* constants below).
	GuestFieldSelect uint64
	// VMPL is the VMPL at 10h mixed into the key. It must be at or above the
	// requesting VMPL.
	VMPL uint32
	// GuestSVN is GUEST_SVN at 14h, mixed in only when its field is selected.
	// It must not exceed the SVN given at launch in the ID block.
	GuestSVN uint32
	// TCBVersion is TCB_VERSION at 18h, mixed in only when its field is
	// selected. It must not exceed the firmware's CommittedTcb.
	TCBVersion uint64
}

// The fields of the word at MSG_KEY_REQ 00h (ABI 1.54 table 17).
const (
	// keyRootVCEKFamily is ROOT_KEY_SELECT = 0 (bit 0): derive from the chip's
	// endorsement key, as KEY_SEL then chooses. 1 would select the VMRK, the
	// root that travels with a guest when it is migrated, which is not this
	// chip's.
	keyRootVCEKFamily = 0 << 0
	// keySelShift is where KEY_SEL (bits 2:1) starts.
	keySelShift = 1
	// keySelVCEK is KEY_SEL = 1: derive with the VCEK, this chip's own key.
	keySelVCEK = 1 << keySelShift
)

// The bits of GUEST_FIELD_SELECT (ABI 1.54 table 18). Bits 63:6 are reserved
// and must be zero.
const (
	fieldGuestPolicy = 1 << 0 // GUEST_POLICY: the guest policy given at launch
	fieldImageID     = 1 << 1 // IMAGE_ID: the image ID given at launch in the ID block
	fieldFamilyID    = 1 << 2 // FAMILY_ID: the family ID given at launch in the ID block
	fieldMeasurement = 1 << 3 // MEASUREMENT: the measurement of the guest at launch
	fieldGuestSVN    = 1 << 4 // GUEST_SVN: the GUEST_SVN in the request
	fieldTCBVersion  = 1 << 5 // TCB_VERSION: the TCB_VERSION in the request
)

// MSG_KEY_RSP (ABI 1.54 table 19), which sev-guest.h carries as struct
// snp_derived_key_resp, a 64-byte buffer.
const (
	keyRspSize          = 0x40 // the whole message, and the size of snp_derived_key_resp
	keyRspStatusOffset  = 0x00 // STATUS, 32 bits
	keyRspReservedFrom  = 0x04 // 04h–1Fh reserved
	keyRspKeyOffset     = 0x20 // DERIVED_KEY, 256 bits
	keyRspDerivedKeyLen = 0x20
)

// The STATUS codes MSG_KEY_RSP and MSG_REPORT_RSP name (ABI 1.54 tables 19 and
// 23).
const (
	fwStatusSuccess      = 0x00
	fwStatusInvalidParam = 0x16
	fwStatusInvalidKey   = 0x27
)

// sealedKeyFields is what the key this software keeps its data under is bound
// to: the launch measurement and the guest policy.
//
// The firmware always mixes in, besides these (ABI 1.54 table 16): the chip's
// key the request selects, the VMPL, the host data given at launch, the ID key
// or author key given at launch (none, when no ID block is given), and this
// field selection itself. Of the inputs a guest may choose, each is decided
// here on purpose:
//
//   - MEASUREMENT, selected. The measurement covers what was loaded into the
//     guest at launch: its firmware, kernel, initial filesystem and command
//     line, and the command line names the root hash of the verified root
//     filesystem. A key bound to it is a key for this software only. Different
//     software derives a different key and cannot open what this one sealed.
//
//   - GUEST_POLICY, selected. The policy is fixed at launch and is not part of
//     the measurement (the launch digest covers the pages loaded, ABI 1.54
//     table 68). It says, among other things, whether the host may debug the
//     guest (bit 19). Binding it means the same software launched with a
//     different policy, debugging allowed included, derives a different key.
//     A development build launched with debugging allowed can therefore never
//     derive a production key, which is what the separation of the two modes
//     asks of data at rest.
//
//   - IMAGE_ID and FAMILY_ID, not selected. They come from the ID block, which
//     the launcher may supply and sign with an ID key of its choosing. Without
//     an ID block they are zero and selecting them binds nothing. With one,
//     they are labels whoever holds the ID key chooses, and the measurement
//     already says which software this is. The ID key itself is always mixed
//     in, so a launch under a different ID key derives a different key anyway.
//
//   - GUEST_SVN, not selected. It may not exceed the SVN in the ID block, so
//     without one it can only be zero, and with one it would tie the key to a
//     number the ID key's holder sets rather than to the software.
//
//   - TCB_VERSION, not selected. The chip key itself is derived from
//     chip-unique secrets and a TCB version (ABI 1.54 section 2.3), and the
//     version used for key derivation never exceeds the committed level
//     (section 3.3). Attestation reports are signed with the chip key at the
//     reported level, which the hypervisor sets and which the firmware keeps
//     at or below the installed level (sections 3.4 and 7.3). The
//     specification does not name the level used for key derivation when this
//     field is not selected; read with those sections, the key depends on the
//     firmware level the platform uses, so a firmware update that raises it
//     can change the key, and the volume is then reached by a restore. This is
//     to be confirmed on hardware: the probe in snp_key_hardware_probe_test.go
//     compares keys before and after the host changes its firmware or its
//     reported level.
//     Selecting the field lets the guest name a level, at or below the
//     committed level, which the key is then derived at. That is what a
//     forward-only ratchet would use: a level recorded beside the volume,
//     moved up when the committed level rises, so an older firmware level
//     cannot derive the key. It is a known fix, not built. Without it the key
//     cannot be relied on to refuse an older firmware level on the same chip;
//     the owner's device checks the firmware level against a minimum when it
//     adopts or restores a machine, not at every boot.
//
// The host data given at launch is always mixed in (table 16), so whoever
// launches a sealed machine must give the same host data, or none, at every
// launch of it, or its volume will not open.
//
// The VMPL is 0, the most privileged level, so the key cannot be obtained from
// a less privileged level of the same guest. The root is this chip's VCEK
// (ROOT_KEY_SELECT 0, KEY_SEL 1), named explicitly rather than left to the
// firmware's default, which would use a VLEK if one were installed. A VLEK is
// loaded onto a provider's machines from a seed held by the manufacturer's key
// service, so it is not unique to one chip, and installing one later would
// change which key the default derives. If the host has disabled the VCEK for
// this guest (VcekDis) or masked the chip key (MaskChipKey), the firmware
// answers INVALID_KEY and no key is derived: the volume stays closed.
const sealedKeyFields = fieldMeasurement | fieldGuestPolicy

// sealedKeyRequest is the one MSG_KEY_REQ this software makes.
func sealedKeyRequest() snpKeyRequest {
	return snpKeyRequest{
		KeySelect:        keyRootVCEKFamily | keySelVCEK,
		GuestFieldSelect: sealedKeyFields,
		VMPL:             0,
		GuestSVN:         0,
		TCBVersion:       0,
	}
}

// firmwareKeyFrom reads DERIVED_KEY out of a MSG_KEY_RSP payload, refusing any
// answer that is not a key.
//
// STATUS and the 32 bytes at 20h decide. Refused: a payload that is not
// exactly the 64 bytes of MSG_KEY_RSP; a non-zero STATUS, when the firmware
// wrote no key; and an all-zero key, which is the state of a buffer nothing
// wrote to.
//
// Bytes 04h–1Fh are "Reserved" in the specification, not "must be zero", so a
// later firmware may define them. They are not read as part of the key and do
// not refuse it; if any is non-zero, that is logged once per process, naming
// the offsets and not the values.
func firmwareKeyFrom(rsp []byte) ([]byte, error) {
	if len(rsp) != keyRspSize {
		return nil, fmt.Errorf("the firmware's key response is %d bytes, want %d", len(rsp), keyRspSize)
	}
	if status := binary.LittleEndian.Uint32(rsp[keyRspStatusOffset:]); status != fwStatusSuccess {
		return nil, fmt.Errorf("the firmware derived no key: %s", firmwareStatusText(status))
	}
	if set := nonZeroOffsets(rsp, keyRspReservedFrom, keyRspKeyOffset); len(set) > 0 {
		reservedBytesNoted.Do(func() {
			noteReservedBytes("the firmware's key response has non-zero bytes in its reserved range 04h-1Fh, at %s; the key at 20h is used as it is", strings.Join(set, ", "))
		})
	}
	key := rsp[keyRspKeyOffset : keyRspKeyOffset+keyRspDerivedKeyLen]
	if allZero(key) {
		return nil, fmt.Errorf("the firmware returned an all-zero key, which is not a key")
	}
	return append([]byte(nil), key...), nil
}

// reservedBytesNoted makes the note on reserved bytes once per process, and
// noteReservedBytes is where it goes; a test in this package reads it.
var (
	reservedBytesNoted sync.Once
	noteReservedBytes  = log.Printf
)

// nonZeroOffsets names, in hex, the offsets in [from, to) whose byte is not
// zero.
func nonZeroOffsets(b []byte, from, to int) []string {
	var set []string
	for i := from; i < to; i++ {
		if b[i] != 0 {
			set = append(set, fmt.Sprintf("%02Xh", i))
		}
	}
	return set
}

// firmwareStatusText names a STATUS code from tables 19 and 23.
func firmwareStatusText(status uint32) string {
	switch status {
	case fwStatusInvalidParam:
		return "status 0x16, invalid parameters"
	case fwStatusInvalidKey:
		return "status 0x27, invalid key selection (the chip key is masked or disabled for this guest, or the selected key is not installed)"
	}
	return fmt.Sprintf("status 0x%x", status)
}

// ---------------------------------------------------------------------------
// Attestation: MSG_REPORT_REQ and MSG_REPORT_RSP (ABI 1.54 section 7.3).

// snpReportReq is MSG_REPORT_REQ (ABI 1.54 table 20), which sev-guest.h names
// struct snp_report_req. 96 bytes.
type snpReportReq struct {
	// UserData is REPORT_DATA at 00h, 512 bits, copied into the report.
	UserData [ReportDataSize]byte
	// VMPL is the VMPL at 40h to put in the report.
	VMPL uint32
	// Reserved is 44h–5Fh, which sev-guest.h names rsvd[28]. ABI 1.54 places
	// KEY_SEL in bits 1:0 of 44h; zero lets the firmware sign with the VCEK, or
	// a VLEK where one is installed, and the report says which in SIGNING_KEY.
	Reserved [28]byte
}

// snpReportResp is struct snp_report_resp (sev-guest.h): a 4000-byte buffer
// holding MSG_REPORT_RSP (ABI 1.54 table 23).
type snpReportResp struct {
	Data [4000]byte
}

// MSG_REPORT_RSP (ABI 1.54 table 23).
const (
	reportRspStatusOffset = 0x00 // STATUS, 32 bits
	reportRspSizeOffset   = 0x04 // REPORT_SIZE, 32 bits
	reportRspReportOffset = 0x20 // REPORT; 08h–1Fh are reserved
)

// reportFrom reads the attestation report out of a MSG_REPORT_RSP payload.
func reportFrom(rsp []byte) ([]byte, error) {
	if len(rsp) < reportRspReportOffset+ReportSize {
		return nil, fmt.Errorf("the firmware's report response is %d bytes, too short to hold a report", len(rsp))
	}
	// A non-zero STATUS means no report was written, and a zeroed buffer would
	// otherwise be read as a report of the right length with every field
	// present.
	if status := binary.LittleEndian.Uint32(rsp[reportRspStatusOffset:]); status != fwStatusSuccess {
		return nil, fmt.Errorf("the firmware produced no report: %s", firmwareStatusText(status))
	}
	// A short report is a truncated one, and reading past what the firmware
	// wrote returns whatever the buffer held.
	if size := binary.LittleEndian.Uint32(rsp[reportRspSizeOffset:]); size < ReportSize {
		return nil, fmt.Errorf("the firmware wrote a %d-byte report, want at least %d", size, ReportSize)
	}
	return append([]byte(nil), rsp[reportRspReportOffset:reportRspReportOffset+ReportSize]...), nil
}
