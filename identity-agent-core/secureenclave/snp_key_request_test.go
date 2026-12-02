package secureenclave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

// The key a sealed machine keeps its data under is only as good as the request
// that asks for it and the reading of the answer. Neither can be watched on a
// test machine, so these tests pin the bytes against the specification's
// tables (snp_guest_messages.go cites them) and run DeriveKey against a
// stand-in firmware.

// requestBytes is the request as the kernel reads it: the struct's own memory.
func requestBytes(r *snpKeyRequest) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(r)), unsafe.Sizeof(*r))
}

// MSG_KEY_REQ is 32 bytes, with each field at its offset in ABI 1.54 table 17
// and sev-guest.h's struct snp_derived_key_req.
func TestTheKeyRequestIsLaidOutAsTable17(t *testing.T) {
	var r snpKeyRequest
	if got := unsafe.Sizeof(r); got != 0x20 {
		t.Fatalf("MSG_KEY_REQ is %#x bytes, want 0x20", got)
	}
	for _, f := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"ROOT_KEY_SELECT and KEY_SEL", unsafe.Offsetof(r.KeySelect), 0x00},
		{"reserved", unsafe.Offsetof(r.Reserved), 0x04},
		{"GUEST_FIELD_SELECT", unsafe.Offsetof(r.GuestFieldSelect), 0x08},
		{"VMPL", unsafe.Offsetof(r.VMPL), 0x10},
		{"GUEST_SVN", unsafe.Offsetof(r.GuestSVN), 0x14},
		{"TCB_VERSION", unsafe.Offsetof(r.TCBVersion), 0x18},
	} {
		if f.got != f.want {
			t.Errorf("%s is at %#x, want %#x (ABI 1.54 table 17)", f.name, f.got, f.want)
		}
	}
}

// The request this software makes, byte for byte: the VCEK named explicitly,
// exactly MEASUREMENT and GUEST_POLICY selected, VMPL 0, and no SVN or TCB
// version supplied.
func TestTheSealedKeyRequestBytes(t *testing.T) {
	req := sealedKeyRequest()
	b := requestBytes(&req)

	want := make([]byte, 0x20)
	binary.LittleEndian.PutUint32(want[0x00:], 0b010) // ROOT_KEY_SELECT 0 (bit 0), KEY_SEL 1 (bits 2:1)
	binary.LittleEndian.PutUint64(want[0x08:], 0b001001)
	if !bytes.Equal(b, want) {
		t.Fatalf("the key request is\n%x\nwant\n%x", b, want)
	}

	if root := binary.LittleEndian.Uint32(b[0x00:]) & 1; root != 0 {
		t.Error("ROOT_KEY_SELECT is not 0, so the key is not derived from this chip's endorsement key")
	}
	if sel := (binary.LittleEndian.Uint32(b[0x00:]) >> 1) & 3; sel != 1 {
		t.Errorf("KEY_SEL is %d, want 1 (the VCEK)", sel)
	}
	if rsv := binary.LittleEndian.Uint32(b[0x00:]) >> 3; rsv != 0 {
		t.Errorf("reserved bits 31:3 of 00h are %#x, want 0", rsv)
	}
	if rsv := binary.LittleEndian.Uint32(b[0x04:]); rsv != 0 {
		t.Errorf("reserved word 04h is %#x, want 0", rsv)
	}
	if fs := binary.LittleEndian.Uint64(b[0x08:]); fs != 1<<3|1<<0 {
		t.Errorf("GUEST_FIELD_SELECT is %#b, want MEASUREMENT (bit 3) and GUEST_POLICY (bit 0) only", fs)
	}
	if v := binary.LittleEndian.Uint32(b[0x10:]); v != 0 {
		t.Errorf("VMPL is %d, want 0", v)
	}
	if v := binary.LittleEndian.Uint32(b[0x14:]); v != 0 {
		t.Errorf("GUEST_SVN is %d, want 0 (not selected)", v)
	}
	if v := binary.LittleEndian.Uint64(b[0x18:]); v != 0 {
		t.Errorf("TCB_VERSION is %#x, want 0 (not selected)", v)
	}
}

// Each GUEST_FIELD_SELECT bit is the one ABI 1.54 table 18 gives its name, so a
// constant cannot drift to a neighbouring bit unnoticed.
func TestTheFieldSelectBitsAreTable18(t *testing.T) {
	for _, row := range []struct {
		name string
		got  uint64
		bit  uint
	}{
		{"GUEST_POLICY (table 18, bit 0)", fieldGuestPolicy, 0},
		{"IMAGE_ID (table 18, bit 1)", fieldImageID, 1},
		{"FAMILY_ID (table 18, bit 2)", fieldFamilyID, 2},
		{"MEASUREMENT (table 18, bit 3)", fieldMeasurement, 3},
		{"GUEST_SVN (table 18, bit 4)", fieldGuestSVN, 4},
		{"TCB_VERSION (table 18, bit 5)", fieldTCBVersion, 5},
	} {
		if row.got != 1<<row.bit {
			t.Errorf("%s is %#b, want bit %d", row.name, row.got, row.bit)
		}
	}
	if sealedKeyFields&^uint64(0x3F) != 0 {
		t.Error("the selection sets a bit table 18 reserves (63:6)")
	}
	if sealedKeyFields&fieldMeasurement == 0 || sealedKeyFields&fieldGuestPolicy == 0 {
		t.Error("the selection does not include both the measurement and the guest policy")
	}
}

// keyResponse is a MSG_KEY_RSP payload as ABI 1.54 table 19 lays it out.
func keyResponse(status uint32, key []byte) []byte {
	rsp := make([]byte, keyRspSize)
	binary.LittleEndian.PutUint32(rsp[0x00:], status)
	copy(rsp[0x20:], key)
	return rsp
}

func counting(n byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = n + byte(i)
	}
	return k
}

// The key is DERIVED_KEY, all 32 bytes from offset 20h.
func TestTheKeyIsReadFromOffset20h(t *testing.T) {
	key := counting(0x40)
	got, err := firmwareKeyFrom(keyResponse(0, key))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("read %x, want DERIVED_KEY %x", got, key)
	}
}

// Bytes 04h–1Fh are reserved, not "must be zero". A response with some of them
// set is still read for its key at 20h, and the offsets are noted once.
func TestReservedBytesDoNotDecideTheKey(t *testing.T) {
	key := counting(0x60)
	rsp := keyResponse(0, key)
	rsp[0x04], rsp[0x11], rsp[0x1F] = 0xFF, 0x01, 0x80

	var notes []string
	prev := noteReservedBytes
	noteReservedBytes = func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	reservedBytesNoted = sync.Once{}
	t.Cleanup(func() { noteReservedBytes = prev; reservedBytesNoted = sync.Once{} })

	for range 2 {
		got, err := firmwareKeyFrom(rsp)
		if err != nil {
			t.Fatalf("a response with reserved bytes set was refused: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Fatalf("read %x, want the key at 20h %x", got, key)
		}
	}
	if len(notes) != 1 {
		t.Fatalf("noted %d times over two responses, want once: %q", len(notes), notes)
	}
	if !strings.Contains(notes[0], "04h, 11h, 1Fh") {
		t.Errorf("the note does not name the offsets 04h, 11h and 1Fh: %q", notes[0])
	}
	if strings.Contains(notes[0], "ff") || strings.Contains(notes[0], "FF") {
		t.Errorf("the note carries a value: %q", notes[0])
	}
}

// A real key can begin with zero bytes. Only a key that is zero in all 32 bytes
// at 20h is refused, so a key that begins with zero bytes is read whole.
func TestAKeyThatBeginsWithZeroBytesIsAccepted(t *testing.T) {
	key := counting(0x40)
	copy(key[:4], []byte{0, 0, 0, 0})
	rsp := keyResponse(0, key)
	if len(rsp) != 64 {
		t.Fatalf("the response is %d bytes, want 64", len(rsp))
	}
	got, err := firmwareKeyFrom(rsp)
	if err != nil {
		t.Fatalf("a key beginning with zero bytes was refused: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("read %x, want %x", got, key)
	}
}

// Every answer that is not a key is refused, and none of them yields bytes.
func TestAMalformedKeyResponseIsRefused(t *testing.T) {
	good := keyResponse(0, counting(1))

	for _, c := range []struct {
		name string
		rsp  []byte
		says string
	}{
		{"short", good[:0x3F], "bytes"},
		{"long", append(append([]byte(nil), good...), 0), "bytes"},
		{"empty", nil, "bytes"},
		{"invalid parameters", keyResponse(fwStatusInvalidParam, counting(1)), "0x16"},
		{"invalid key selection", keyResponse(fwStatusInvalidKey, counting(1)), "0x27"},
		{"another status", keyResponse(0x5, counting(1)), "0x5"},
		{"all-zero key", keyResponse(0, make([]byte, 32)), "all-zero"},
	} {
		t.Run(c.name, func(t *testing.T) {
			key, err := firmwareKeyFrom(c.rsp)
			if err == nil {
				t.Fatalf("accepted as a key: %x", key)
			}
			if key != nil {
				t.Fatal("returned bytes alongside the refusal")
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("the refusal %q does not say %q", err, c.says)
			}
		})
	}
}

// standInFirmware answers MSG_KEY_REQ with key and records what it was asked.
func standInFirmware(t *testing.T, rsp []byte) *[]snpKeyRequest {
	t.Helper()
	var asked []snpKeyRequest
	prev := askFirmwareForKey
	askFirmwareForKey = func(req *snpKeyRequest) ([]byte, error) {
		asked = append(asked, *req)
		return append([]byte(nil), rsp...), nil
	}
	t.Cleanup(func() { askFirmwareForKey = prev })
	return &asked
}

// DeriveKey makes exactly the sealed request, once, and derives from the key
// at 20h.
func TestDeriveKeyMakesTheSealedRequestAndReadsDerivedKey(t *testing.T) {
	firmwareKey := counting(0x80)
	asked := standInFirmware(t, keyResponse(0, firmwareKey))

	got, err := DeriveKey("p")
	if err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 1 {
		t.Fatalf("the firmware was asked %d times, want once", len(*asked))
	}
	if (*asked)[0] != sealedKeyRequest() {
		t.Fatalf("the firmware was asked %+v, want %+v", (*asked)[0], sealedKeyRequest())
	}
	if want := deriveForPurpose(firmwareKey, "p"); !bytes.Equal(got, want) {
		t.Fatal("the key was not derived from DERIVED_KEY at 20h")
	}
}

// A different launch is a different firmware key, and DeriveKey carries that
// through: the same purpose gives a different key.
func TestADifferentLaunchDerivesADifferentKey(t *testing.T) {
	standInFirmware(t, keyResponse(0, counting(0x10)))
	this, err := DeriveKey("p")
	if err != nil {
		t.Fatal(err)
	}
	standInFirmware(t, keyResponse(0, counting(0x11)))
	other, err := DeriveKey("p")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(this, other) {
		t.Fatal("two different firmware keys gave one derived key")
	}
}

// A refused answer reaches the caller as an error, never as a key.
func TestDeriveKeyRefusesWhatTheFirmwareRefused(t *testing.T) {
	standInFirmware(t, keyResponse(fwStatusInvalidKey, nil))
	key, err := DeriveKey("p")
	if err == nil || key != nil {
		t.Fatalf("a refused derivation gave %x, %v", key, err)
	}
}
